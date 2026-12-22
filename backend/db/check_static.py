#!/usr/bin/env python3
"""Static checks for the draft role bootstrap 0000 (not a
migration), the draft migrations 0001, 0002, 0003,
0004, 0005, 0006, 0007, 0008, 0009, 0010, 0011, 0012, 0013,
0014, 0015, 0016, 0017, 0018, 0019 (grants), 0020
(account lock, the first append-after-grants slice) and
0021 (account recovery key attempts, the second
append-after-grants slice).

This script only reads the SQL files as text. It does not connect
to a database, does not parse SQL with a PostgreSQL parser, and
its success is not evidence that a migration applies cleanly.
That proof belongs to a later slice with a real PostgreSQL 17
instance. Slice 0001 (foundation) keeps its frozen inventories
and hashes exactly; slice 0002 (device registry) is checked by
its own inventories, hashes, markers and mutation fixtures
below, including a whitelist of exactly two ALTER TABLE ADD
CONSTRAINT composite foreign keys (leases and
owner_approval_consumptions to account_devices); slice 0003
(device-directive ledger) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0004
(account audit log) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0005
(space audit log) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0006
(account quota ledger) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0007
(space membership) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0008
(space configuration) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0009
(space item upload) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0010
(space item deletion) likewise carries its own inventories,
hashes, markers and fixtures and alters nothing; slice 0011
(account cloud connection) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0012 (account email change) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0013 (space cloud storage) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0014 (notification delivery) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0015 (account closure) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0016 (account vault backup) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0017 (space lifecycle) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing;
slice 0018 (account access tickets) likewise carries its own
inventories, hashes, markers and fixtures and alters nothing
-- every other ALTER is rejected in all eighteen files. Slice
0020 (account lock) is the first append-after-grants slice: it
likewise carries its own inventories, hashes, markers and
fixtures and alters nothing, and additionally its own
fail-closed preflight DO block (exact session and roles, the
exact 20 applied rows including its own, no pre-existing
account lock object) and its own ACL block, checked by parsed
grant/revoke matrices exact for its three tables and four
functions with the worker role granted nothing; slice 0021
(account recovery key attempts) is the second
append-after-grants slice in the same shape: its own
inventories, hashes, markers and fixtures, its own preflight
asserting the exact 21 applied rows including its own with no
pre-existing recovery key attempts object, and its own ACL
block checked by parsed grant/revoke matrices exact for its
two tables and three functions with the worker role granted
nothing; slice 0019 stays immutable and no slice loosens
another.
Bootstrap 0000 (four roles, sole membership, fail-closed drift
assert outside the future schemas app and migration -- including
no unknown grantee on the current database's datacl (only PUBLIC
and datdba) or on schema public's nspacl (only pg_database_owner
and PUBLIC, public owned by pg_database_owner), never revoked on
an unknown role's behalf -- database privileges -- CONNECT for
the three login roles, CREATE for
the owner alone -- public schema privileges, empty search_path
for all four roles) and slice 0019 (fail-closed preflight
asserting the 46-table/69-function inventory of 0001..0018 by
name/owner/asserted attributes plus definition hashes over
prosrc, trigger type, columns, constraints and index binding,
the exact migration state inventory and 19 applied rows, no
grant drift in or outside schemas app and migration, then the
exact least-privilege grant matrix with no grant on migration)
are checked by closed statement whitelists with parsed grant/revoke
matrices and frozen statement/file hashes. The executor-contract
constant STATE_INVENTORY_ASSERT_SQL in migration_runner.py (the
exact 0019 state inventory the future G1 executor must run under
the advisory lock before reading or trusting any state row, on
every run including resume; data only, nothing executes it here)
is likewise hash/marker-frozen, cross-checked fragment by
fragment against the 0019 preflight, and mutation-fixtured
against loosening. Neither loosens any
0001..0018 inventory or hash, and row-level security, SECURITY
DEFINER, password literals and broker/proxy/relay/readonly roles
are rejected in both.

Checks, all on SQL with comments stripped (string literals are
blanked for forbidden-construct scans, so a word inside a comment
or message cannot fake or trip a check; block comments nest by
depth exactly as PostgreSQL lexes them, so an object wrapped in
``/* /* */ ... -- */`` is comment text, never a live object).
Dollar-quoted function bodies are the exception that proves
the lexing: to PostgreSQL a body is one string literal ending
at the first occurrence of its
tag, even when that tag sits inside what looks like a comment or
string within the body, so bodies are extracted verbatim to their
true closing tag before any comment/string stripping, and only
the extracted body interior is stripped (in a separate pass) for
marker/forbidden scans. Anything after the true closing tag is
outer code, never body text. Body comments therefore enter the
frozen hashes below; comment-only noise outside a dollar-quoted
body is still stripped and accepted. Normalization is lex-aware
the same way (comment/string/quoted-identifier tokens inside a
body, comment and string literal verbatim, only code outside
them folded), so an apostrophe inside a body comment -- the
caller's side -- cannot shift string pairing and let a
case-flipped guard literal hash as unchanged:

- exact inventories: tables, columns (type + nullability),
  constraints, indexes, functions, triggers (timing/events/table/
  deferred/function). Every top-level statement must classify as
  BEGIN/COMMIT/CREATE SCHEMA/TABLE/INDEX/FUNCTION/TRIGGER and
  every table-body segment as a column or a named constraint,
  regardless of indentation, line breaks, keyword case or quoted
  identifiers, so nothing can hide between the columns or behind
  formatting.
- frozen normalized hashes (truncated SHA-256, drift detection
  only) of every table block, constraint body, function statement
  and body, index statement, trigger statement and the whole
  normalized migration. Normalization keeps comments and string
  literals verbatim, lowercases only code outside them and
  unquotes only simple lowercase quoted identifiers (a quoted
  identifier with any other case is a different PostgreSQL
  identifier and is preserved verbatim) and collapses
  whitespace, so reformatting passes but any semantic
  edit -- a widened
  ceiling, an added OR TRUE, a PK/UNIQUE/FK swapped under the
  same name, an FK retargeted, a widened enum/regex -- fails
  until the hashes are deliberately updated in review.
- semantic guard markers with exact occurrence counts, and exact
  counts for every numeric bound (ceilings, TTLs, digest floors,
  clock window).
- no dynamic execution: EXECUTE may appear only as the trigger
  EXECUTE FUNCTION clause; no early RETURN beyond the one frozen
  validator guard; no OR TRUE / AND FALSE tautologies.

Mutation fixtures at the end prove the checker itself rejects
weakened variants and accepts comment-only and reformat-only
noise.

Usage: python3 backend/db/check_static.py
Exit code 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import ast
import hashlib
import re
import sys
from collections.abc import Callable
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
MIGRATION = MIGRATIONS_DIR / "0001_foundation.sql"
MIGRATION_0002 = MIGRATIONS_DIR / "0002_device_registry.sql"
MIGRATION_0003 = MIGRATIONS_DIR / "0003_device_directive.sql"
MIGRATION_0004 = MIGRATIONS_DIR / "0004_account_audit_log.sql"
MIGRATION_0005 = MIGRATIONS_DIR / "0005_space_audit_log.sql"
MIGRATION_0006 = MIGRATIONS_DIR / "0006_account_quota_ledger.sql"
MIGRATION_0007 = MIGRATIONS_DIR / "0007_space_membership.sql"
MIGRATION_0008 = MIGRATIONS_DIR / "0008_space_configuration.sql"
MIGRATION_0009 = MIGRATIONS_DIR / "0009_space_item_upload.sql"
MIGRATION_0010 = MIGRATIONS_DIR / "0010_space_item_deletion.sql"
MIGRATION_0011 = MIGRATIONS_DIR / "0011_account_cloud_connection.sql"
MIGRATION_0012 = MIGRATIONS_DIR / "0012_account_email_change.sql"
MIGRATION_0013 = MIGRATIONS_DIR / "0013_space_cloud_storage.sql"
MIGRATION_0014 = MIGRATIONS_DIR / "0014_notification_delivery.sql"
MIGRATION_0015 = MIGRATIONS_DIR / "0015_account_closure.sql"
MIGRATION_0016 = MIGRATIONS_DIR / "0016_account_vault_backup.sql"
MIGRATION_0017 = MIGRATIONS_DIR / "0017_space_lifecycle.sql"
MIGRATION_0018 = MIGRATIONS_DIR / "0018_account_access_tickets.sql"
MIGRATION_0020 = MIGRATIONS_DIR / "0020_account_lock.sql"
MIGRATION_0021 = MIGRATIONS_DIR / "0021_account_recovery_key_attempts.sql"

# Exact column inventory: table -> [(column, type, not_null)].
EXPECTED_COLUMNS = {'account_operation_ledger_entries': [('account_id', 'uuid', True),
                                      ('operation_id', 'uuid', True),
                                      ('sequence', 'bigint', True),
                                      ('fingerprint', 'bytea', True),
                                      ('family', 'text', True),
                                      ('kind', 'text', True),
                                      ('outcome', 'text', True),
                                      ('resulting_generation', 'bigint', False),
                                      ('recorded_at', 'timestamptz', True)],
 'account_operation_ledgers': [('account_id', 'uuid', True),
                               ('generation', 'bigint', True),
                               ('entry_count', 'bigint', True),
                               ('next_sequence', 'bigint', True),
                               ('max_tracked_entries', 'bigint', True),
                               ('created_at', 'timestamptz', True),
                               ('updated_at', 'timestamptz', True)],
 'accounts': [('account_id', 'uuid', True),
              ('generation', 'bigint', True),
              ('created_at', 'timestamptz', True)],
 'lease_lineage': [('session_id', 'uuid', True),
                   ('lease_id', 'uuid', True),
                   ('lineage_position', 'bigint', True),
                   ('created_at', 'timestamptz', True)],
 'leases': [('lease_id', 'uuid', True),
            ('session_id', 'uuid', True),
            ('space_id', 'uuid', True),
            ('account_id', 'uuid', True),
            ('device_id', 'uuid', True),
            ('generation', 'bigint', True),
            ('state', 'text', True),
            ('access_mode', 'text', True),
            ('issued_at', 'timestamptz', True),
            ('expires_at', 'timestamptz', True),
            ('renew_after', 'timestamptz', True),
            ('absolute_deadline', 'timestamptz', True),
            ('epoch', 'bigint', True),
            ('policy_version', 'bigint', True),
            ('space_deadline', 'timestamptz', False),
            ('end_reason_code', 'text', False),
            ('created_at', 'timestamptz', True),
            ('updated_at', 'timestamptz', True)],
 'outbox_events': [('event_id', 'uuid', True),
                   ('dedupe_key', 'text', True),
                   ('aggregate_kind', 'text', True),
                   ('aggregate_id', 'uuid', True),
                   ('event_kind', 'text', True),
                   ('recipient_account_id', 'uuid', False),
                   ('payload', 'jsonb', True),
                   ('available_at', 'timestamptz', True),
                   ('attempts', 'integer', True),
                   ('claim_digest', 'bytea', False),
                   ('claim_expires_at', 'timestamptz', False),
                   ('delivered_at', 'timestamptz', False),
                   ('dead_lettered_at', 'timestamptz', False),
                   ('last_error_code', 'text', False),
                   ('created_at', 'timestamptz', True),
                   ('updated_at', 'timestamptz', True)],
 'owner_approval_consumptions': [('approval_id', 'uuid', True),
                                 ('session_id', 'uuid', True),
                                 ('space_id', 'uuid', True),
                                 ('account_id', 'uuid', True),
                                 ('device_id', 'uuid', True),
                                 ('approver_account_id', 'uuid', True),
                                 ('first_lease_id', 'uuid', True),
                                 ('observed_at', 'timestamptz', True),
                                 ('valid_until', 'timestamptz', True),
                                 ('consumed_at', 'timestamptz', True)],
 'space_invite_slots': [('space_id', 'uuid', True),
                        ('owner_account_id', 'uuid', True),
                        ('current_invite_id', 'uuid', False),
                        ('generation', 'bigint', True),
                        ('created_at', 'timestamptz', True),
                        ('updated_at', 'timestamptz', True)],
 'space_invites': [('invite_id', 'uuid', True),
                   ('space_id', 'uuid', True),
                   ('owner_account_id', 'uuid', True),
                   ('generation', 'bigint', True),
                   ('state', 'text', True),
                   ('code_digest', 'bytea', False),
                   ('created_at', 'timestamptz', True),
                   ('expires_at', 'timestamptz', True),
                   ('consumed_by_account_id', 'uuid', False),
                   ('join_attempt_id', 'uuid', False),
                   ('join_outcome', 'text', False),
                   ('updated_at', 'timestamptz', True)],
 'space_operation_ledger_entries': [('space_id', 'uuid', True),
                                    ('operation_id', 'uuid', True),
                                    ('sequence', 'bigint', True),
                                    ('fingerprint', 'bytea', True),
                                    ('family', 'text', True),
                                    ('kind', 'text', True),
                                    ('outcome', 'text', True),
                                    ('resulting_generation', 'bigint', True),
                                    ('recorded_at', 'timestamptz', True)],
 'space_operation_ledgers': [('space_id', 'uuid', True),
                             ('generation', 'bigint', True),
                             ('entry_count', 'bigint', True),
                             ('next_sequence', 'bigint', True),
                             ('max_tracked_entries', 'bigint', True),
                             ('created_at', 'timestamptz', True),
                             ('updated_at', 'timestamptz', True)],
 'spaces': [('space_id', 'uuid', True),
            ('owner_account_id', 'uuid', True),
            ('generation', 'bigint', True),
            ('epoch', 'bigint', True),
            ('policy_version', 'bigint', True),
            ('membership_version', 'bigint', True),
            ('manifest_version', 'bigint', True),
            ('created_at', 'timestamptz', True),
            ('updated_at', 'timestamptz', True)],
 'tombstones': [('scope_kind', 'text', True),
                ('scope_id', 'uuid', True),
                ('subject_kind', 'text', True),
                ('subject_digest', 'bytea', True),
                ('key_version', 'bigint', True),
                ('reason_code', 'text', True),
                ('deleted_at', 'timestamptz', True),
                ('retain_until', 'timestamptz', True)]}

# Exact constraint inventory per table, in declaration order.
EXPECTED_CONSTRAINTS = {'account_operation_ledger_entries': ['pk_account_operation_ledger_entries',
                                      'uq_account_operation_ledger_entries_sequence',
                                      'fk_account_operation_ledger_entries_ledger',
                                      'ck_account_operation_ledger_entries_ids_not_nil',
                                      'ck_account_operation_ledger_entries_sequence',
                                      'ck_account_operation_ledger_entries_fingerprint_length',
                                      'ck_account_operation_ledger_entries_fingerprint_nonzero',
                                      'ck_account_operation_ledger_entries_family',
                                      'ck_account_operation_ledger_entries_kind',
                                      'ck_account_operation_ledger_entries_outcome',
                                      'ck_account_operation_ledger_entries_resulting_generation'],
 'account_operation_ledgers': ['pk_account_operation_ledgers',
                               'fk_account_operation_ledgers_account',
                               'ck_account_operation_ledgers_account_id_not_nil',
                               'ck_account_operation_ledgers_generation',
                               'ck_account_operation_ledgers_entry_count',
                               'ck_account_operation_ledgers_max_tracked_entries',
                               'ck_account_operation_ledgers_entry_count_within_max',
                               'ck_account_operation_ledgers_generation_entry_count',
                               'ck_account_operation_ledgers_next_sequence',
                               'ck_account_operation_ledgers_sequence_count',
                               'ck_account_operation_ledgers_updated_after_created'],
 'accounts': ['pk_accounts', 'ck_accounts_account_id_not_nil', 'ck_accounts_generation'],
 'lease_lineage': ['pk_lease_lineage',
                   'uq_lease_lineage_session_position',
                   'fk_lease_lineage_lease',
                   'ck_lease_lineage_ids_not_nil',
                   'ck_lease_lineage_position'],
 'leases': ['pk_leases',
            'uq_leases_lease_session',
            'fk_leases_space',
            'fk_leases_account',
            'ck_leases_ids_not_nil',
            'ck_leases_generation',
            'ck_leases_state',
            'ck_leases_access_mode',
            'ck_leases_epoch',
            'ck_leases_policy_version',
            'ck_leases_expires_after_issued',
            'ck_leases_ttl_cap',
            'ck_leases_absolute_not_before_expires',
            'ck_leases_renew_window',
            'ck_leases_space_deadline',
            'ck_leases_end_reason_mapping',
            'ck_leases_updated_after_created'],
 'outbox_events': ['pk_outbox_events',
                   'uq_outbox_events_dedupe_key',
                   'fk_outbox_events_recipient_account',
                   'ck_outbox_events_ids_not_nil',
                   'ck_outbox_events_dedupe_key',
                   'ck_outbox_events_dedupe_namespace',
                   'ck_outbox_events_aggregate_kind',
                   'ck_outbox_events_event_kind',
                   'ck_outbox_events_payload_object',
                   'ck_outbox_events_payload_size',
                   'ck_outbox_events_available_after_created',
                   'ck_outbox_events_attempts',
                   'ck_outbox_events_claim_digest',
                   'ck_outbox_events_claim_pair',
                   'ck_outbox_events_claim_expiry',
                   'ck_outbox_events_terminal_exclusive',
                   'ck_outbox_events_terminal_unclaimed',
                   'ck_outbox_events_terminal_after_created',
                   'ck_outbox_events_last_error_code',
                   'ck_outbox_events_error_needs_attempt',
                   'ck_outbox_events_dead_letter_reason',
                   'ck_outbox_events_updated_after_created'],
 'owner_approval_consumptions': ['pk_owner_approval_consumptions',
                                 'uq_owner_approval_consumptions_session',
                                 'fk_owner_approval_consumptions_space',
                                 'fk_owner_approval_consumptions_account',
                                 'fk_owner_approval_consumptions_approver',
                                 'fk_owner_approval_consumptions_first_lease',
                                 'ck_owner_approval_consumptions_ids_not_nil',
                                 'ck_owner_approval_consumptions_approver_differs',
                                 'ck_owner_approval_consumptions_window',
                                 'ck_owner_approval_consumptions_window_cap'],
 'space_invite_slots': ['pk_space_invite_slots',
                        'uq_space_invite_slots_current_invite',
                        'fk_space_invite_slots_space_owner',
                        'fk_space_invite_slots_owner_account',
                        'fk_space_invite_slots_current_invite',
                        'ck_space_invite_slots_ids_not_nil',
                        'ck_space_invite_slots_generation',
                        'ck_space_invite_slots_updated_after_created'],
 'space_invites': ['pk_space_invites',
                   'uq_space_invites_invite_space_owner',
                   'fk_space_invites_space',
                   'fk_space_invites_owner_account',
                   'fk_space_invites_consumed_by_account',
                   'ck_space_invites_ids_not_nil',
                   'ck_space_invites_generation',
                   'ck_space_invites_state',
                   'ck_space_invites_code_digest',
                   'ck_space_invites_digest_state',
                   'ck_space_invites_expires_after_created',
                   'ck_space_invites_ttl_cap',
                   'ck_space_invites_join_outcome',
                   'ck_space_invites_consumed_triple',
                   'ck_space_invites_updated_after_created'],
 'space_operation_ledger_entries': ['pk_space_operation_ledger_entries',
                                    'uq_space_operation_ledger_entries_sequence',
                                    'fk_space_operation_ledger_entries_ledger',
                                    'ck_space_operation_ledger_entries_ids_not_nil',
                                    'ck_space_operation_ledger_entries_sequence',
                                    'ck_space_operation_ledger_entries_fingerprint_length',
                                    'ck_space_operation_ledger_entries_fingerprint_nonzero',
                                    'ck_space_operation_ledger_entries_family',
                                    'ck_space_operation_ledger_entries_kind',
                                    'ck_space_operation_ledger_entries_outcome',
                                    'ck_space_operation_ledger_entries_resulting_generation'],
 'space_operation_ledgers': ['pk_space_operation_ledgers',
                             'fk_space_operation_ledgers_space',
                             'ck_space_operation_ledgers_space_id_not_nil',
                             'ck_space_operation_ledgers_generation',
                             'ck_space_operation_ledgers_entry_count',
                             'ck_space_operation_ledgers_max_tracked_entries',
                             'ck_space_operation_ledgers_entry_count_within_max',
                             'ck_space_operation_ledgers_generation_entry_count',
                             'ck_space_operation_ledgers_next_sequence',
                             'ck_space_operation_ledgers_sequence_count',
                             'ck_space_operation_ledgers_updated_after_created'],
 'spaces': ['pk_spaces',
            'uq_spaces_space_owner',
            'fk_spaces_owner_account',
            'ck_spaces_ids_not_nil',
            'ck_spaces_generation',
            'ck_spaces_epoch',
            'ck_spaces_policy_version',
            'ck_spaces_membership_version',
            'ck_spaces_manifest_version',
            'ck_spaces_updated_after_created'],
 'tombstones': ['pk_tombstones',
                'ck_tombstones_scope_kind',
                'ck_tombstones_scope_id_not_nil',
                'ck_tombstones_subject_kind',
                'ck_tombstones_subject_digest_length',
                'ck_tombstones_key_version',
                'ck_tombstones_reason_code',
                'ck_tombstones_retention']}

EXPECTED_TABLES = set(EXPECTED_COLUMNS)
GENERATION_TABLES = {
    "accounts", "spaces", "leases", "space_invites",
    "space_invite_slots", "account_operation_ledgers",
    "space_operation_ledgers",
}
EXPECTED_INDEXES = set(['ix_lease_lineage_lease',
 'ix_leases_account_history',
 'ix_leases_active_by_account',
 'ix_leases_active_by_device',
 'ix_leases_active_by_space',
 'ix_leases_session_history',
 'ix_leases_space_history',
 'ix_outbox_events_aggregate',
 'ix_outbox_events_pending',
 'ix_outbox_events_recipient_account',
 'ix_outbox_events_recipient_pending',
 'ix_owner_approval_consumptions_account',
 'ix_owner_approval_consumptions_approver',
 'ix_owner_approval_consumptions_first_lease',
 'ix_owner_approval_consumptions_space',
 'ix_space_invite_slots_owner_account',
 'ix_space_invites_consumed_by',
 'ix_space_invites_owner_account',
 'ix_space_invites_space_history',
 'ix_spaces_owner_account',
 'ix_tombstones_retain_until',
 'uq_leases_one_active_per_session',
 'uq_space_invites_active_code_digest',
 'uq_space_invites_one_active_per_space'])
EXPECTED_FUNCTIONS = ['reject_ledger_mutation',
 'guard_fail',
 'guard_accounts',
 'guard_spaces',
 'guard_leases',
 'guard_lease_lineage',
 'guard_owner_approval_consumptions',
 'guard_space_invites',
 'guard_space_invite_slots',
 'guard_account_operation_ledgers',
 'guard_space_operation_ledgers',
 'guard_account_operation_ledger_entries',
 'guard_space_operation_ledger_entries',
 'guard_outbox_events',
 'guard_tombstones',
 'validate_invite_slot',
 'validate_account_ledger',
 'validate_space_ledger',
 'validate_lease_session']
# trigger -> (is_constraint_trigger, timing/events, table,
#             deferrable_initially_deferred, function)
EXPECTED_TRIGGERS = {'trg_account_operation_ledger_entries_guard': (False,
                                                'BEFORE INSERT',
                                                'account_operation_ledger_entries',
                                                False,
                                                'guard_account_operation_ledger_entries'),
 'trg_account_operation_ledger_entries_immutable': (False,
                                                    'BEFORE UPDATE OR DELETE',
                                                    'account_operation_ledger_entries',
                                                    False,
                                                    'reject_ledger_mutation'),
 'trg_account_operation_ledger_entries_valid': (True,
                                                'AFTER INSERT',
                                                'account_operation_ledger_entries',
                                                True,
                                                'validate_account_ledger'),
 'trg_account_operation_ledgers_guard': (False,
                                         'BEFORE INSERT OR UPDATE OR DELETE',
                                         'account_operation_ledgers',
                                         False,
                                         'guard_account_operation_ledgers'),
 'trg_account_operation_ledgers_valid': (True,
                                         'AFTER INSERT OR UPDATE',
                                         'account_operation_ledgers',
                                         True,
                                         'validate_account_ledger'),
 'trg_accounts_guard': (False,
                        'BEFORE INSERT OR UPDATE OR DELETE',
                        'accounts',
                        False,
                        'guard_accounts'),
 'trg_accounts_ledger_valid': (True, 'AFTER INSERT', 'accounts', True, 'validate_account_ledger'),
 'trg_lease_lineage_guard': (False,
                             'BEFORE INSERT OR UPDATE OR DELETE',
                             'lease_lineage',
                             False,
                             'guard_lease_lineage'),
 'trg_lease_lineage_session_valid': (True,
                                     'AFTER INSERT',
                                     'lease_lineage',
                                     True,
                                     'validate_lease_session'),
 'trg_leases_guard': (False, 'BEFORE INSERT OR UPDATE OR DELETE', 'leases', False, 'guard_leases'),
 'trg_leases_session_valid': (True, 'AFTER INSERT', 'leases', True, 'validate_lease_session'),
 'trg_outbox_events_guard': (False,
                             'BEFORE INSERT OR UPDATE OR DELETE',
                             'outbox_events',
                             False,
                             'guard_outbox_events'),
 'trg_owner_approval_consumptions_guard': (False,
                                           'BEFORE INSERT OR UPDATE OR DELETE',
                                           'owner_approval_consumptions',
                                           False,
                                           'guard_owner_approval_consumptions'),
 'trg_space_invite_slots_guard': (False,
                                  'BEFORE INSERT OR UPDATE OR DELETE',
                                  'space_invite_slots',
                                  False,
                                  'guard_space_invite_slots'),
 'trg_space_invite_slots_valid': (True,
                                  'AFTER INSERT OR UPDATE',
                                  'space_invite_slots',
                                  True,
                                  'validate_invite_slot'),
 'trg_space_invites_guard': (False,
                             'BEFORE INSERT OR UPDATE OR DELETE',
                             'space_invites',
                             False,
                             'guard_space_invites'),
 'trg_space_invites_slot_valid': (True,
                                  'AFTER INSERT OR UPDATE',
                                  'space_invites',
                                  True,
                                  'validate_invite_slot'),
 'trg_space_operation_ledger_entries_guard': (False,
                                              'BEFORE INSERT',
                                              'space_operation_ledger_entries',
                                              False,
                                              'guard_space_operation_ledger_entries'),
 'trg_space_operation_ledger_entries_immutable': (False,
                                                  'BEFORE UPDATE OR DELETE',
                                                  'space_operation_ledger_entries',
                                                  False,
                                                  'reject_ledger_mutation'),
 'trg_space_operation_ledger_entries_valid': (True,
                                              'AFTER INSERT',
                                              'space_operation_ledger_entries',
                                              True,
                                              'validate_space_ledger'),
 'trg_space_operation_ledgers_guard': (False,
                                       'BEFORE INSERT OR UPDATE OR DELETE',
                                       'space_operation_ledgers',
                                       False,
                                       'guard_space_operation_ledgers'),
 'trg_space_operation_ledgers_valid': (True,
                                       'AFTER INSERT OR UPDATE',
                                       'space_operation_ledgers',
                                       True,
                                       'validate_space_ledger'),
 'trg_spaces_guard': (False, 'BEFORE INSERT OR UPDATE OR DELETE', 'spaces', False, 'guard_spaces'),
 'trg_spaces_invite_slot_valid': (True,
                                  'AFTER INSERT OR UPDATE',
                                  'spaces',
                                  True,
                                  'validate_invite_slot'),
 'trg_spaces_ledger_valid': (True, 'AFTER INSERT', 'spaces', True, 'validate_space_ledger'),
 'trg_tombstones_guard': (False,
                          'BEFORE INSERT OR UPDATE OR DELETE',
                          'tombstones',
                          False,
                          'guard_tombstones')}


# Constructs that must never appear in code (comments and string
# literals stripped, identifiers unquoted, whitespace collapsed,
# so newline/quoted variants cannot evade the scan).
FORBIDDEN_WORDS = [
    "alter", "disable", "rule", "grant", "revoke", "drop",
    "truncate", "cascade", "password", "token", "secret",
    "plaintext", "email", "filename", "default", "copy", "call",
    "loop", "while", "exit", "continue",
]
FORBIDDEN_PHRASES = [
    "on conflict", "gen_random_uuid", "create type", "as enum",
    "create role", "create policy", "create extension",
    "create view", "create sequence", "security definer",
    "create schema if not exists", "if not exists",
    "create or replace", "format(", "quote_ident", "quote_literal",
]
FORBIDDEN_PATTERNS = [
    (r"\bor\s+true\b", "OR TRUE tautology"),
    (r"\band\s+false\b", "AND FALSE tautology"),
    (r"\btrue\s+or\b", "TRUE OR tautology"),
    (r"\b1\s*=\s*1\b", "1 = 1 tautology"),
]

SNAKE_CASE = re.compile(r"^[a-z][a-z0-9_]*$")
NAMED_OBJECT = re.compile(r"^(pk|uq|ck|fk|ix|trg)_[a-z0-9_]+$")
COLUMN_SEGMENT = re.compile(
    r'^"?([a-z][a-z0-9_]*)"?\s+'
    r"(uuid|bigint|text|bytea|timestamptz|jsonb|integer|boolean|numeric)"
    r"(\s+not\s+null)?$",
    re.IGNORECASE,
)
CONSTRAINT_SEGMENT = re.compile(
    r'^constraint\s+"?([a-z][a-z0-9_]*)"?\s+(.*)$',
    re.IGNORECASE | re.DOTALL,
)
TABLE_STMT = re.compile(
    r'^create\s+table\s+"?app"?\s*\.\s*"?([a-z][a-z0-9_]*)"?\s*\(',
    re.IGNORECASE,
)
INDEX_STMT = re.compile(
    r'^create\s+(unique\s+)?index\s+(?:"?app"?\s*\.\s*)?'
    r'"?([a-z][a-z0-9_]*)"?\s+on\s+"?app"?\s*\.\s*'
    r'"?([a-z][a-z0-9_]*)"?\b',
    re.IGNORECASE,
)
FUNCTION_STMT = re.compile(
    r'^create\s+function\s+"?app"?\s*\.\s*"?([a-z][a-z0-9_]*)"?\s*\(\s*\)',
    re.IGNORECASE,
)
TRIGGER_STMT = re.compile(
    r'^create\s+(constraint\s+)?trigger\s+"?([a-z][a-z0-9_]*)"?\s+'
    r'(.*?)\s+on\s+"?app"?\s*\.\s*"?([a-z][a-z0-9_]*)"?\b(.*?)'
    r'\s+for\s+each\s+row\s+execute\s+function\s+"?app"?\s*\.\s*'
    r'"?([a-z][a-z0-9_]*)"?\s*\(\s*\)$',
    re.IGNORECASE | re.DOTALL,
)

ALTER_STMT = re.compile(
    r'^alter\s+table\s+"?app"?\s*\.\s*"?([a-z][a-z0-9_]*)"?\s+'
    r'add\s+constraint\s+"?([a-z][a-z0-9_]*)"?\s+(.*)$',
    re.IGNORECASE | re.DOTALL,
)

# Frozen truncated SHA-256 of each normalized object (see module
# docstring). Update only in reviewed changes to the migration.
# The slice-0013 dollar-quote lexing fix re-froze only the
# function/function-body/migration hashes whose bodies carry
# comments (now verbatim frozen text) across slices 0001-0013;
# every inventory and every other hash is unchanged, and the
# interior-stripped semantic text still hashes to the old values.
# The follow-up lex-aware normalize() fix (an apostrophe inside
# a body comment no longer shifts string pairing, so a
# case-flipped guard literal after it hashes differently)
# likewise re-froze exactly those 67 hashes -- the 27
# comment-carrying bodies, their 27 function statements and the
# 13 migration hashes -- and no other hash in any slice.
# The slice-0014 nested-block-comment lexing fix (_scan_comment
# now nests /* */ by depth as PostgreSQL does, shared by
# strip_sql and _lex_sql) re-froze nothing in slices 0001-0013:
# no migration in any slice carries a /* at all, and every
# object hash of 0001-0013 was verified identical before and
# after the fix, inventories unchanged.
EXPECTED_HASHES = {'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_family': '9c504258778a510a',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_fingerprint_length': 'cb7c6d940cf38a64',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_fingerprint_nonzero': '7aa1e360ea0f2c88',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_ids_not_nil': '62b2fc2c90b589ae',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_kind': '2bf5c4642eb83e9f',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_outcome': '6fb8ae7928689b08',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_resulting_generation': '223d6c8d2c99281b',
 'constraint:account_operation_ledger_entries.ck_account_operation_ledger_entries_sequence': '1964a1c3893e115d',
 'constraint:account_operation_ledger_entries.fk_account_operation_ledger_entries_ledger': 'fc6b8ca67e6702b3',
 'constraint:account_operation_ledger_entries.pk_account_operation_ledger_entries': '7ce110f40cb0cf42',
 'constraint:account_operation_ledger_entries.uq_account_operation_ledger_entries_sequence': '4f530768dcb64fb4',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_account_id_not_nil': '281b2b62eae629fd',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_entry_count': 'e6b5ff17c8d8040b',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_entry_count_within_max': 'b4d5b7251f8fb046',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_generation': '52d5d2162b3e837b',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_generation_entry_count': '49bba2959765d377',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_max_tracked_entries': '4a098e0b59f142bf',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_next_sequence': '2b4a13fdab3d5a79',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_sequence_count': '63a82946cc3a087d',
 'constraint:account_operation_ledgers.ck_account_operation_ledgers_updated_after_created': 'e53fa4b56d368950',
 'constraint:account_operation_ledgers.fk_account_operation_ledgers_account': '8c40457e2c05e71d',
 'constraint:account_operation_ledgers.pk_account_operation_ledgers': 'cf35dbf74d80160d',
 'constraint:accounts.ck_accounts_account_id_not_nil': 'bf255a53c901a273',
 'constraint:accounts.ck_accounts_generation': '5cd134b85b89b075',
 'constraint:accounts.pk_accounts': '0b0d7464826e5c00',
 'constraint:lease_lineage.ck_lease_lineage_ids_not_nil': '2aed131b492c4b67',
 'constraint:lease_lineage.ck_lease_lineage_position': '11fb396a99bf9663',
 'constraint:lease_lineage.fk_lease_lineage_lease': '581c08c1d5928432',
 'constraint:lease_lineage.pk_lease_lineage': '53982d49d3600837',
 'constraint:lease_lineage.uq_lease_lineage_session_position': '54e4a5a9de060791',
 'constraint:leases.ck_leases_absolute_not_before_expires': 'fd7db957a032c157',
 'constraint:leases.ck_leases_access_mode': 'c02bce91cb1fd97d',
 'constraint:leases.ck_leases_end_reason_mapping': '003505a8d4fda349',
 'constraint:leases.ck_leases_epoch': '75168118d3d08ff2',
 'constraint:leases.ck_leases_expires_after_issued': 'c52a5dea2bb7c3e7',
 'constraint:leases.ck_leases_generation': '3d5478b25683c1c1',
 'constraint:leases.ck_leases_ids_not_nil': '79bbc28593018fb5',
 'constraint:leases.ck_leases_policy_version': 'f917976c4e7a0c7c',
 'constraint:leases.ck_leases_renew_window': '8515e99d6fe94c57',
 'constraint:leases.ck_leases_space_deadline': 'bc01a927d557c73c',
 'constraint:leases.ck_leases_state': '30989dfd587d5416',
 'constraint:leases.ck_leases_ttl_cap': 'f66703fcdf9a1cc4',
 'constraint:leases.ck_leases_updated_after_created': '79fe4a005b50299b',
 'constraint:leases.fk_leases_account': '6aa3f0a36d8b291f',
 'constraint:leases.fk_leases_space': 'bc4b56a9a164dd6b',
 'constraint:leases.pk_leases': '2883fd06d53799da',
 'constraint:leases.uq_leases_lease_session': '947b2b3549a2d2f4',
 'constraint:outbox_events.ck_outbox_events_aggregate_kind': 'c4b87ba64d963be4',
 'constraint:outbox_events.ck_outbox_events_attempts': 'ea5eb71cdd520819',
 'constraint:outbox_events.ck_outbox_events_available_after_created': '8ebdff87d9f7c677',
 'constraint:outbox_events.ck_outbox_events_claim_digest': '1d2df26ef45fa99d',
 'constraint:outbox_events.ck_outbox_events_claim_expiry': '061d8e09667ad374',
 'constraint:outbox_events.ck_outbox_events_claim_pair': '56ffeb39b19bc3a3',
 'constraint:outbox_events.ck_outbox_events_dead_letter_reason': '85179c0fb295beae',
 'constraint:outbox_events.ck_outbox_events_dedupe_key': 'e33296b981866659',
 'constraint:outbox_events.ck_outbox_events_dedupe_namespace': '26e5c49e5a126122',
 'constraint:outbox_events.ck_outbox_events_error_needs_attempt': '14a7fb343476faa7',
 'constraint:outbox_events.ck_outbox_events_event_kind': '55918f464c33f14e',
 'constraint:outbox_events.ck_outbox_events_ids_not_nil': '92cfb44d9eea52ed',
 'constraint:outbox_events.ck_outbox_events_last_error_code': 'eb94beff2c0c1eec',
 'constraint:outbox_events.ck_outbox_events_payload_object': '5e7ad49145264257',
 'constraint:outbox_events.ck_outbox_events_payload_size': '200e3122b0706f07',
 'constraint:outbox_events.ck_outbox_events_terminal_after_created': '3def19b9bcdba65b',
 'constraint:outbox_events.ck_outbox_events_terminal_exclusive': '5d21d69a55a0d81b',
 'constraint:outbox_events.ck_outbox_events_terminal_unclaimed': '761eaee566e0748e',
 'constraint:outbox_events.ck_outbox_events_updated_after_created': 'ed246cd828df595a',
 'constraint:outbox_events.fk_outbox_events_recipient_account': '757c27b9e44461dc',
 'constraint:outbox_events.pk_outbox_events': '578a31d38357f979',
 'constraint:outbox_events.uq_outbox_events_dedupe_key': '1519dba7c302d98a',
 'constraint:owner_approval_consumptions.ck_owner_approval_consumptions_approver_differs': '06aa2dfddad2d4ce',
 'constraint:owner_approval_consumptions.ck_owner_approval_consumptions_ids_not_nil': 'f227255c43c28532',
 'constraint:owner_approval_consumptions.ck_owner_approval_consumptions_window': 'b4e7d4961d0267e2',
 'constraint:owner_approval_consumptions.ck_owner_approval_consumptions_window_cap': 'db6492c014e51e41',
 'constraint:owner_approval_consumptions.fk_owner_approval_consumptions_account': '68a3696dbd82d96e',
 'constraint:owner_approval_consumptions.fk_owner_approval_consumptions_approver': 'b41c4e4bd6e33f63',
 'constraint:owner_approval_consumptions.fk_owner_approval_consumptions_first_lease': 'c6284ab6557d97dd',
 'constraint:owner_approval_consumptions.fk_owner_approval_consumptions_space': '34d42ad344d3a445',
 'constraint:owner_approval_consumptions.pk_owner_approval_consumptions': 'dd6c65e321a713a7',
 'constraint:owner_approval_consumptions.uq_owner_approval_consumptions_session': '8087f70981c22914',
 'constraint:space_invite_slots.ck_space_invite_slots_generation': '3640a059c2399101',
 'constraint:space_invite_slots.ck_space_invite_slots_ids_not_nil': 'c747bc05f8b1dd6c',
 'constraint:space_invite_slots.ck_space_invite_slots_updated_after_created': 'd3d3a8b3471d4457',
 'constraint:space_invite_slots.fk_space_invite_slots_current_invite': '29c6c6cb83e5d9c0',
 'constraint:space_invite_slots.fk_space_invite_slots_owner_account': '92e7ab026caa78a0',
 'constraint:space_invite_slots.fk_space_invite_slots_space_owner': '91e1ddc99f77d932',
 'constraint:space_invite_slots.pk_space_invite_slots': '1bf55256872a5692',
 'constraint:space_invite_slots.uq_space_invite_slots_current_invite': 'c530b77d958ede0e',
 'constraint:space_invites.ck_space_invites_code_digest': 'e1f1fabcd7fa750b',
 'constraint:space_invites.ck_space_invites_consumed_triple': '09568b32c421d2c7',
 'constraint:space_invites.ck_space_invites_digest_state': '6ddae00fe8b3a0f1',
 'constraint:space_invites.ck_space_invites_expires_after_created': '2b968c3ea63d0ace',
 'constraint:space_invites.ck_space_invites_generation': '8bc9d313db2d09a5',
 'constraint:space_invites.ck_space_invites_ids_not_nil': '0298675118a878f1',
 'constraint:space_invites.ck_space_invites_join_outcome': '44e5057ab08f9055',
 'constraint:space_invites.ck_space_invites_state': '66a2899bc76a6f22',
 'constraint:space_invites.ck_space_invites_ttl_cap': '783bc02aa5ef3ad4',
 'constraint:space_invites.ck_space_invites_updated_after_created': 'aa8402ab1830115c',
 'constraint:space_invites.fk_space_invites_consumed_by_account': '4adc48504fe46227',
 'constraint:space_invites.fk_space_invites_owner_account': 'aac625ec43068f1f',
 'constraint:space_invites.fk_space_invites_space': '0da6798bda499352',
 'constraint:space_invites.pk_space_invites': '6368061b617811f8',
 'constraint:space_invites.uq_space_invites_invite_space_owner': '6494ee118bc98ffa',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_family': 'abe865392333f1cf',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_fingerprint_length': '6cee5f96d8ba24a0',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_fingerprint_nonzero': 'a84c38f258978aaf',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_ids_not_nil': 'e4c030e6e664f768',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_kind': 'edcdb82957ed6bc1',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_outcome': '8a39f64b5fe39b15',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_resulting_generation': '9fe9e3108aeaad93',
 'constraint:space_operation_ledger_entries.ck_space_operation_ledger_entries_sequence': '5af57b183bc74816',
 'constraint:space_operation_ledger_entries.fk_space_operation_ledger_entries_ledger': 'e2bc0d05664265b6',
 'constraint:space_operation_ledger_entries.pk_space_operation_ledger_entries': 'bf6bcb042adf1dc1',
 'constraint:space_operation_ledger_entries.uq_space_operation_ledger_entries_sequence': '4fe3db1d46e18134',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_entry_count': '2deeb0734c937d45',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_entry_count_within_max': '09b00909530685d1',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_generation': 'df6457b1f5971409',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_generation_entry_count': '39acd3ff0be2828c',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_max_tracked_entries': 'c4b19f26781823dd',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_next_sequence': 'd2fb8b059deac18a',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_sequence_count': 'e5b4ef5252286d1e',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_space_id_not_nil': '4728ba6cfcc95b78',
 'constraint:space_operation_ledgers.ck_space_operation_ledgers_updated_after_created': '7f7c37ee6e287c46',
 'constraint:space_operation_ledgers.fk_space_operation_ledgers_space': '7e9635dcf886f4df',
 'constraint:space_operation_ledgers.pk_space_operation_ledgers': '3912497f60680af6',
 'constraint:spaces.ck_spaces_epoch': '17c2695faa13f01c',
 'constraint:spaces.ck_spaces_generation': 'c1b4689596465877',
 'constraint:spaces.ck_spaces_ids_not_nil': '2da970643832e498',
 'constraint:spaces.ck_spaces_manifest_version': 'f098d8fef0b73cf0',
 'constraint:spaces.ck_spaces_membership_version': '6dcfda1b17370d39',
 'constraint:spaces.ck_spaces_policy_version': 'fbc62cc9a9ab58eb',
 'constraint:spaces.ck_spaces_updated_after_created': '826d65be0d5e992a',
 'constraint:spaces.fk_spaces_owner_account': 'dc0c7114f632df07',
 'constraint:spaces.pk_spaces': '99289e2ae3dc0eb8',
 'constraint:spaces.uq_spaces_space_owner': 'c0ec768ba46e2173',
 'constraint:tombstones.ck_tombstones_key_version': '75047b4c9a345893',
 'constraint:tombstones.ck_tombstones_reason_code': 'd0dc7fb48869424c',
 'constraint:tombstones.ck_tombstones_retention': '808644bd6a9a864d',
 'constraint:tombstones.ck_tombstones_scope_id_not_nil': '8b8e81f4d0653f07',
 'constraint:tombstones.ck_tombstones_scope_kind': 'a8c371418bd3934e',
 'constraint:tombstones.ck_tombstones_subject_digest_length': '138e22684f9bcfc4',
 'constraint:tombstones.ck_tombstones_subject_kind': '0ac29408c3461271',
 'constraint:tombstones.pk_tombstones': '1e6fa6f236ef20b2',
 'function-body:guard_account_operation_ledger_entries': '83d154e69e92d548',
 'function-body:guard_account_operation_ledgers': '92266698660b658a',
 'function-body:guard_accounts': '21379dfa5b84d2dc',
 'function-body:guard_fail': '700ea5c18516d1b0',
 'function-body:guard_lease_lineage': '817738cc40f63c8f',
 'function-body:guard_leases': '220e1ef244b10f08',
 'function-body:guard_outbox_events': '12ebfd7560c94301',
 'function-body:guard_owner_approval_consumptions': '85c8c4301c9a08d5',
 'function-body:guard_space_invite_slots': '6827a995988aa094',
 'function-body:guard_space_invites': '357ed41f5d4becc8',
 'function-body:guard_space_operation_ledger_entries': '13381b02d5d025b0',
 'function-body:guard_space_operation_ledgers': 'bb637c5c31201bbb',
 'function-body:guard_spaces': 'f0c1c8f8b184554a',
 'function-body:guard_tombstones': '58392614546d4818',
 'function-body:reject_ledger_mutation': '700ea5c18516d1b0',
 'function-body:validate_account_ledger': '4624cec80008022a',
 'function-body:validate_invite_slot': 'd68d95e4e31e0241',
 'function-body:validate_lease_session': '009925f13c96e884',
 'function-body:validate_space_ledger': '611b7e3e37b5e7a8',
 'function:guard_account_operation_ledger_entries': 'fc341f55ef5fff3e',
 'function:guard_account_operation_ledgers': '137188473646ada6',
 'function:guard_accounts': '774b5985bf4b6c3d',
 'function:guard_fail': '04757a0cf01cfb2c',
 'function:guard_lease_lineage': '85a03d16e625a785',
 'function:guard_leases': 'bb943dc1f3b944f4',
 'function:guard_outbox_events': 'c737bb12869c3ab0',
 'function:guard_owner_approval_consumptions': 'b2ae7b122d3da6c1',
 'function:guard_space_invite_slots': 'bde2ab2af21cea57',
 'function:guard_space_invites': '2814f48d6d97794a',
 'function:guard_space_operation_ledger_entries': 'b7ec0197cb4eed65',
 'function:guard_space_operation_ledgers': '776273329ce98890',
 'function:guard_spaces': '7e353cb081046a47',
 'function:guard_tombstones': '490f82c174db18fb',
 'function:reject_ledger_mutation': 'c8521a2085aaf444',
 'function:validate_account_ledger': 'af4d7467e5cc5029',
 'function:validate_invite_slot': '9542975407019027',
 'function:validate_lease_session': '13649de069667b43',
 'function:validate_space_ledger': 'bfbd9ae70dd63eba',
 'index:ix_lease_lineage_lease': '54bcbf6c5e563262',
 'index:ix_leases_account_history': '802e6ae46e871ca3',
 'index:ix_leases_active_by_account': '8c38d63d939124a1',
 'index:ix_leases_active_by_device': 'bf4d92aec05cb98c',
 'index:ix_leases_active_by_space': '500856e30107c3f6',
 'index:ix_leases_session_history': '5c32de229cc30579',
 'index:ix_leases_space_history': 'a2f2d2b351c1ece9',
 'index:ix_outbox_events_aggregate': '45f95ab4824bd967',
 'index:ix_outbox_events_pending': '3850a91327c5316d',
 'index:ix_outbox_events_recipient_account': '1dd9609d6fd1fc91',
 'index:ix_outbox_events_recipient_pending': '0f6e92f8c17445a1',
 'index:ix_owner_approval_consumptions_account': '632ce7b5e880f105',
 'index:ix_owner_approval_consumptions_approver': '9c73444b4f747037',
 'index:ix_owner_approval_consumptions_first_lease': 'dd2416bb3a98920c',
 'index:ix_owner_approval_consumptions_space': 'd71923b3a43d11f0',
 'index:ix_space_invite_slots_owner_account': '31474af6758db51c',
 'index:ix_space_invites_consumed_by': 'fddf7124d6cea8fb',
 'index:ix_space_invites_owner_account': 'e9b27237993d7a86',
 'index:ix_space_invites_space_history': 'e462b45fdc2cb114',
 'index:ix_spaces_owner_account': 'a2e0b0170ffd941d',
 'index:ix_tombstones_retain_until': '299107b3beb8b381',
 'index:uq_leases_one_active_per_session': 'cf2feb4949f31f9c',
 'index:uq_space_invites_active_code_digest': '0dce82588e182cd3',
 'index:uq_space_invites_one_active_per_space': 'c7e212b3614293c2',
 'migration:normalized': '918be96426582346',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'statement:create-schema-app': 'a76ed893c646c572',
 'table:account_operation_ledger_entries': '53ad7ad4ab399fb3',
 'table:account_operation_ledgers': '96c3c7e068ea4718',
 'table:accounts': '86cc2637d4637d5a',
 'table:lease_lineage': '64e42e7767128490',
 'table:leases': 'e10908523d434e26',
 'table:outbox_events': '4a8834b61a8e50d5',
 'table:owner_approval_consumptions': 'cef10a4ac03b2d32',
 'table:space_invite_slots': '9e28901bf85d6b3d',
 'table:space_invites': 'c3c04d7df518b073',
 'table:space_operation_ledger_entries': 'aa0d614f9ba1f52b',
 'table:space_operation_ledgers': 'ab0a0123156d3462',
 'table:spaces': '5842a4e4a95df589',
 'table:tombstones': '9cde9eb9ae73b339',
 'trigger:trg_account_operation_ledger_entries_guard': '9341cfb9ed3eb375',
 'trigger:trg_account_operation_ledger_entries_immutable': 'd4a9c46df1bb67c6',
 'trigger:trg_account_operation_ledger_entries_valid': '84c8caae46455466',
 'trigger:trg_account_operation_ledgers_guard': 'c4e406cb5367f7ec',
 'trigger:trg_account_operation_ledgers_valid': 'ab21de2f3ef0b24f',
 'trigger:trg_accounts_guard': '7151e8f5d814a538',
 'trigger:trg_accounts_ledger_valid': 'f29115251b7ee236',
 'trigger:trg_lease_lineage_guard': 'ffbced56b670a204',
 'trigger:trg_lease_lineage_session_valid': 'ef6e8ed440f151b0',
 'trigger:trg_leases_guard': '6ad83b83bb79c0b0',
 'trigger:trg_leases_session_valid': '7a2cf7c8d4c1b2e2',
 'trigger:trg_outbox_events_guard': 'b53a9f4f31b73916',
 'trigger:trg_owner_approval_consumptions_guard': 'b65adbe27ed09c0a',
 'trigger:trg_space_invite_slots_guard': '389f530e5c0c9bf9',
 'trigger:trg_space_invite_slots_valid': 'aa0d9fae128eb575',
 'trigger:trg_space_invites_guard': '0dfcab48a6fad0fd',
 'trigger:trg_space_invites_slot_valid': '7875714e4f10d272',
 'trigger:trg_space_operation_ledger_entries_guard': 'bbdc9301e1c55cc1',
 'trigger:trg_space_operation_ledger_entries_immutable': 'a8e1c1c6b9471195',
 'trigger:trg_space_operation_ledger_entries_valid': '8b368fa3d6919c07',
 'trigger:trg_space_operation_ledgers_guard': '180c25f6dba1fd5c',
 'trigger:trg_space_operation_ledgers_valid': '2a499ca0a6d6f790',
 'trigger:trg_spaces_guard': 'dc2e3b2593895046',
 'trigger:trg_spaces_invite_slot_valid': 'ce8f30b25b8a14fe',
 'trigger:trg_spaces_ledger_valid': 'b89fd34d9f8b89e3',
 'trigger:trg_tombstones_guard': 'a80fe87b2458c9e6'}

# Exact RETURN count per function; the only non-final RETURN in
# the slice is validate_invite_slot's missing-space guard.
EXPECTED_RETURN_COUNTS = {'guard_account_operation_ledger_entries': 1,
 'guard_account_operation_ledgers': 1,
 'guard_accounts': 1,
 'guard_fail': 0,
 'guard_lease_lineage': 1,
 'guard_leases': 1,
 'guard_outbox_events': 1,
 'guard_owner_approval_consumptions': 1,
 'guard_space_invite_slots': 1,
 'guard_space_invites': 1,
 'guard_space_operation_ledger_entries': 1,
 'guard_space_operation_ledgers': 1,
 'guard_spaces': 1,
 'guard_tombstones': 1,
 'reject_ledger_mutation': 0,
 'validate_account_ledger': 1,
 'validate_invite_slot': 2,
 'validate_lease_session': 1,
 'validate_space_ledger': 1}

# Guard markers with exact occurrence counts in whitespace-
# collapsed code.
MARKERS = [('accounts genesis generation 1', 'NEW.generation <> 1', 5),
 ('generation exactly +1 on update', 'NEW.generation <> OLD.generation + 1', 7),
 ('spaces genesis fences all 1', 'NEW.epoch <> 1 OR NEW.policy_version <> 1', 1),
 ('space fences monotone', 'NEW.epoch < OLD.epoch OR NEW.policy_version < OLD.policy_version', 1),
 ('owner transfer advances both fences',
  '(NEW.owner_account_id <> OLD.owner_account_id AND (NEW.epoch <= OLD.epoch OR NEW.policy_version '
  '<= OLD.policy_version))',
  1),
 ('updated_at never goes backwards', 'NEW.updated_at < OLD.updated_at', 7),
 ('supplied instants bounded ahead of database clock',
  "clock_timestamp() + interval '60 seconds'",
  20),
 ('supplied instants bounded behind database clock (backdating)',
  "clock_timestamp() - interval '300 seconds'",
  20),
 ('lease genesis active', "NEW.state <> 'active'", 2),
 ('lease closed transition matrix, terminal no exit',
  "OLD.state <> 'active' OR NEW.state NOT IN ('superseded', 'revoked', 'ended', 'expired')",
  1),
 ('lease expired only at/after expiry',
  "NEW.state = 'expired' AND NEW.updated_at < OLD.expires_at",
  2),
 ('invite genesis active with digest', 'NEW.code_digest IS NULL', 1),
 ('invite closed transition matrix',
  "NEW.state NOT IN ('consumed', 'cancelled', 'superseded', 'expired')",
  1),
 ('invite consumption enters pending',
  "NEW.state = 'consumed' AND NEW.join_outcome <> 'pending'",
  1),
 ('invite consumed strictly before expiry, expired at/after expiry',
  "(NEW.state = 'consumed' AND NEW.updated_at >= OLD.expires_at) OR (NEW.state = 'expired' AND "
  'NEW.updated_at < OLD.expires_at)',
  1),
 ('invite outcome recorded once from pending', "OLD.join_outcome = 'pending'", 1),
 ('slot genesis empty', 'NEW.current_invite_id IS NOT NULL', 1),
 ('delete rejected in guards', "TG_OP = 'DELETE'", 8),
 ('insert-only guards', "TG_OP <> 'INSERT'", 3),
 ('lease fence snapshot equals space fence',
  'space_epoch <> NEW.epoch OR space_policy <> NEW.policy_version',
  1),
 ('space row share-locked for snapshot/owner checks',
  'FROM app.spaces WHERE space_id = NEW.space_id FOR SHARE',
  3),
 ('active invite owner is current owner', 'NEW.owner_account_id <> current_owner', 1),
 ('approval approver is current owner', 'NEW.approver_account_id <> current_owner', 1),
 ('approval matches first lease tuple',
  'NEW.space_id <> first_space OR NEW.account_id <> first_account OR NEW.device_id <> first_device',
  1),
 ('approval window caps first lease', 'first_expires > NEW.valid_until', 1),
 ('approval caps every lease already in session', 'expires_at > NEW.valid_until', 1),
 ('renewal lease expires at or before approval valid_until',
  'NEW.expires_at > approval_valid_until',
  1),
 ('approval valid_until ceiling 24h', "valid_until <= observed_at + interval '24 hours'", 1),
 ('lineage position is next in session', 'NEW.lineage_position <> existing_count + 1', 1),
 ('slot current equals sole active invite or both empty',
  'slot_current IS NULL AND active_count <> 0',
  1),
 ('slot owner is current space owner', 'slot_owner <> space_owner', 1),
 ('account ledger exact genesis',
  'NEW.generation <> 2 OR NEW.entry_count <> 1 OR NEW.next_sequence <> 2',
  1),
 ('space ledger exact genesis',
  'NEW.generation <> 3 OR NEW.entry_count <> 2 OR NEW.next_sequence <> 3',
  1),
 ('ledger head +1/+1/+1',
  'NEW.entry_count <> OLD.entry_count + 1 OR NEW.next_sequence <> OLD.next_sequence + 1',
  2),
 ('ledger cap immutable', 'NEW.max_tracked_entries <> OLD.max_tracked_entries', 2),
 ('entry sequence equals locked head next_sequence', 'NEW.sequence = head_next', 2),
 ('entry insert locks account head',
  'FROM app.account_operation_ledgers WHERE account_id = NEW.account_id FOR UPDATE',
  1),
 ('entry insert locks space head',
  'FROM app.space_operation_ledgers WHERE space_id = NEW.space_id FOR UPDATE',
  1),
 ('deferred ledger count/max validation',
  'actual_count <> head_count OR actual_max <> head_count',
  2),
 ('outbox genesis unclaimed, attempts 0', 'NEW.attempts <> 0 OR NEW.claim_digest IS NOT NULL', 1),
 ('outbox effect immutable', 'NEW.payload <> OLD.payload', 1),
 ('claim only when unclaimed or expired', 'OLD.claim_expires_at > NEW.updated_at', 1),
 ('claim lifetime ceiling 300s',
  "NEW.claim_expires_at > NEW.updated_at + interval '300 seconds'",
  1),
 ('attempts +1 on failure/reclaim/dead', 'NEW.attempts <> OLD.attempts + 1', 3),
 ('terminal outbox never updates',
  'OLD.delivered_at IS NOT NULL OR OLD.dead_lettered_at IS NOT NULL',
  1),
 ('dedupe namespace derivation',
  "starts_with( dedupe_key, aggregate_kind || ':' || event_kind || ':' )",
  1),
 ('invite terminal code_digest null',
  "(state = 'active' AND code_digest IS NOT NULL) OR (state <> 'active' AND code_digest IS NULL)",
  1),
 ('session tuple uniform across leases', 'a.absolute_deadline <> b.absolute_deadline', 1),
 ('only latest lineage position may be active', 'x.lineage_position <> max_position', 1),
 ('updated_at at or after created_at (CHECK)', 'CHECK (updated_at >= created_at)', 7)]

# Numeric bounds with exact occurrence counts (regex, count).
BOUND_MARKERS = [('generation ceiling 1000000000', 'generation BETWEEN 1 AND 1000000000', 8),
 ('epoch ceiling 4294967295', 'epoch BETWEEN 1 AND 4294967295', 2),
 ('policy_version ceiling', 'policy_version BETWEEN 1 AND 1000000000', 2),
 ('membership_version ceiling', 'membership_version BETWEEN 1 AND 1000000000', 1),
 ('manifest_version ceiling', 'manifest_version BETWEEN 1 AND 1000000000', 1),
 ('lineage_position ceiling 1000000', 'lineage_position BETWEEN 1 AND 1000000', 1),
 ('key_version ceiling', 'key_version BETWEEN 1 AND 1000000000', 1),
 ('account entry_count 1..200000', 'entry_count BETWEEN 1 AND 200000', 1),
 ('space entry_count 2..200000', 'entry_count BETWEEN 2 AND 200000', 1),
 ('max_tracked_entries ceilings', 'max_tracked_entries BETWEEN [12] AND 200000', 2),
 ('sequence ceiling 200000', 'sequence BETWEEN 1 AND 200000', 2),
 ('attempts sanity 0..1000', 'attempts BETWEEN 0 AND 1000', 1),
 ('payload size ceiling 4096', '<= 4096', 1),
 ('fingerprint exactly 32 bytes', 'octet_length\\(fingerprint\\) = 32', 2),
 ('code_digest floor 32', 'octet_length\\(code_digest\\) BETWEEN 32 AND 64', 1),
 ('claim_digest floor 32', 'octet_length\\(claim_digest\\) BETWEEN 32 AND 64', 1),
 ('subject_digest floor 32', 'octet_length\\(subject_digest\\) BETWEEN 32 AND 64', 1),
 ('account resulting_generation bound',
  'resulting_generation IS NULL OR resulting_generation BETWEEN 1 AND 1000000000',
  1),
 ('space resulting_generation bound', 'resulting_generation BETWEEN 0 AND 1000000000', 1),
 ('lease TTL cap 300s', "expires_at <= issued_at \\+ interval '300 seconds'", 1),
 ('lease renew window 150s', "expires_at - interval '150 seconds'", 1),
 ('invite TTL cap 72h', "expires_at <= created_at \\+ interval '72 hours'", 1),
 ('approval window cap 24h', "interval '24 hours'", 1),
 ('tombstone retention 4320h', "retain_until >= deleted_at \\+ interval '4320 hours'", 1),
 ('clock future bound 60s', "clock_timestamp\\(\\) \\+ interval '60 seconds'", 20),
 ('clock backdating bound 300s', "clock_timestamp\\(\\) - interval '300 seconds'", 20),
 ('claim lifetime cap 300s',
  "NEW\\.claim_expires_at > NEW\\.updated_at \\+ interval '300 seconds'",
  1),
 ('dedupe_key length pattern', '\\{15,255\\}', 1),
 ('snake pattern length cap', '\\{0,63\\}', 11),
 ('dedupe namespace suffix floor', '\\+ 34', 1),
 ('ledger head arithmetic generation', 'CHECK \\(generation = entry_count \\+ 1\\)', 2),
 ('ledger head arithmetic sequence', 'CHECK \\(next_sequence = entry_count \\+ 1\\)', 2),
 ('fingerprint nonzero checks', '_fingerprint_nonzero', 2),
 ('nil uuid literal', '00000000-0000-0000-0000-000000000000', 35)]


_DOLLAR_TAG = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")


def _is_escape_string(text: str, i: int) -> bool:
    """True when the quote at ``i`` opens an E'...' literal."""
    return i > 0 and text[i - 1] in "eE" and (
        i < 2 or not (text[i - 2].isalnum() or text[i - 2] == "_"))


def _scan_string(text: str, i: int, escape: bool) -> int:
    """End index (exclusive) of the '...' literal opening at
    ``i``: '' doubling always, backslash escapes only with
    ``escape`` (E'...' in strip_sql/_lex_sql; the statement and
    segment splitters pass False, as they always have). An
    unterminated literal scans to the end of the text, or one
    past it when a trailing backslash escape overshoots."""
    j, n = i + 1, len(text)
    while j < n:
        if escape and text[j] == "\\":
            j += 2
            continue
        if text[j] == "'":
            if j + 1 < n and text[j + 1] == "'":
                j += 2
                continue
            j += 1
            break
        j += 1
    return j


def _scan_comment(text: str, i: int) -> int:
    """End index (exclusive) of the comment opening at ``i``:
    -- to the newline (not consumed), /* */ nested by depth
    exactly as PostgreSQL lexes it -- an inner /* raises the
    depth and only the */ that returns it to zero closes the
    comment, so ``/* /* */ <object> -- */`` is one comment
    hiding the object, never a closed comment followed by the
    object and a line comment. A -- inside a block comment is
    comment text and ends nothing. Unterminated comments scan
    to the end of the text."""
    if text.startswith("--", i):
        end = text.find("\n", i)
        return len(text) if end == -1 else end
    depth, j, n = 1, i + 2, len(text)
    while j < n:
        if text.startswith("/*", j):
            depth += 1
            j += 2
        elif text.startswith("*/", j):
            depth -= 1
            j += 2
            if depth == 0:
                return j
        else:
            j += 1
    return n


def strip_sql(sql: str, strip_strings: bool,
              strip_dollar_interior: bool = False,
              blank_quoted_idents: bool | None = None) -> str:
    """Remove -- and /* */ comments; optionally blank '...' and
    "..." literals. ``blank_quoted_idents`` defaults to
    ``strip_strings``; the forbidden-scan text passes False so a
    forbidden word inside a quoted identifier stays visible to
    normalize()'s unquoting instead of being blanked away.

    A dollar-quoted body is a single string literal to
    PostgreSQL: it ends at the first occurrence of its tag, even
    when that tag appears inside what looks like a comment or a
    string within the body (``-- $$; DROP ...; SELECT $$`` ends
    the body at the comment's ``$$`` and the DROP is outer code).
    The body is therefore copied verbatim to its true closing
    tag; comments/strings are never stripped across that
    boundary, so nothing after the tag can hide as body text and
    body comments enter the frozen hashes.

    ``strip_dollar_interior`` is only for derived scan/flat/bare
    texts: the body is still extracted verbatim to its true
    closing tag first, then a separate pass strips comments (and,
    with ``strip_strings``, literals) inside that extracted body
    alone, so plpgsql comment text cannot fake or trip a marker
    or forbidden-construct count while outer code after the tag
    stays fully visible."""
    if blank_quoted_idents is None:
        blank_quoted_idents = strip_strings
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        if sql.startswith(("--", "/*"), i):
            if sql.startswith("/*", i):
                out.append(" ")
            i = _scan_comment(sql, i)
        elif sql[i] == "'":
            j = _scan_string(sql, i, _is_escape_string(sql, i))
            out.append("''" if strip_strings else sql[i:j])
            i = j
        elif sql[i] == '"':
            j = sql.find('"', i + 1)
            j = n if j == -1 else j + 1
            out.append('""' if blank_quoted_idents else sql[i:j])
            i = j
        elif sql[i] == "$" and (match := _DOLLAR_TAG.match(sql, i)):
            tag = match.group(0)
            end = sql.find(tag, match.end())
            if end == -1:
                # Unterminated dollar quote: copy the rest
                # verbatim; statement classification, the hash
                # freeze and the dollar-marker balance reject it.
                out.append(sql[i:])
                break
            body = sql[match.end():end]
            if strip_dollar_interior:
                body = strip_sql(
                    body, strip_strings, strip_dollar_interior=True,
                    blank_quoted_idents=blank_quoted_idents)
            out.append(tag)
            out.append(body)
            out.append(tag)
            i = end + len(tag)
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


_ASCII_LOWER = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_UPPER = str.maketrans(
    "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
# PostgreSQL whitespace only: a non-breaking space or vertical
# tab is an identifier character there, never a separator, and
# Unicode lowercasing (Kelvin sign to k) would equate distinct
# identifiers, so neither may fold in normalization.
_PG_WHITESPACE = re.compile(r"[ \t\n\r\f]+")


def norm(text: str) -> str:
    return _PG_WHITESPACE.sub(" ", text)


def _lex_sql(text: str):
    """Yield (kind, start, end) tokens with strip_sql's lexing
    boundaries: ``comment`` (-- to end of line, /* */ nested
    by depth as PostgreSQL lexes it, via the shared
    _scan_comment), ``string`` ('...' with '' doubling, plus
    backslash escapes in E'...' exactly as strip_sql detects
    them), ``quoted_ident`` ("..." with "" doubling),
    ``dollar`` (a dollar-quoted segment to the first repeat of
    its tag, unterminated to end of text) and maximal ``code``
    runs of everything else. An apostrophe inside a comment or
    quoted identifier is part of that token and can never open
    a string, so it cannot shift the pairing of the literals
    that follow it."""
    i, n = 0, len(text)
    while i < n:
        if text.startswith(("--", "/*"), i):
            end = _scan_comment(text, i)
            yield "comment", i, end
            i = end
        elif text[i] == "'":
            j = _scan_string(text, i, _is_escape_string(text, i))
            yield "string", i, min(j, n)
            i = j
        elif text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            yield "quoted_ident", i, j
            i = j
        elif text[i] == "$" and (match := _DOLLAR_TAG.match(text, i)):
            tag = match.group(0)
            end = text.find(tag, match.end())
            end = n if end == -1 else end + len(tag)
            yield "dollar", i, end
            i = end
        else:
            j = i + 1
            while j < n:
                if (text.startswith(("--", "/*"), j)
                        or text[j] in "'\""):
                    break
                if text[j] == "$" and _DOLLAR_TAG.match(text, j):
                    break
                j += 1
            yield "code", i, j
            i = j


def normalize(text: str) -> str:
    """Canonical form for hashing, lex-aware like strip_sql:
    comments and string literals verbatim (body comments are
    frozen text, and an apostrophe inside one -- ``caller's``
    -- is comment text, never a string opener that shifts the
    pairing of later literals and lets a case-flipped guard
    literal such as 'idle' -> 'IDLE' hash as unchanged); only
    code outside them is ASCII-lowercased, with PostgreSQL
    whitespace collapsed (never Unicode whitespace or case
    folding, which PostgreSQL treats as identifier characters)
    and punctuation tightened. A dollar-quoted segment after AS
    (a function body) or DO is tokenized the same way inside,
    so its comments/strings stay verbatim while its code folds;
    a dollar-quoted segment anywhere else is a string literal
    and stays verbatim whole. Only simple lowercase quoted
    identifiers unquote; a quoted identifier that is not simple
    lowercase (``"Status"``, ``"ACCOUNT_DEVICES"``) is a
    different identifier in PostgreSQL, so it is preserved
    verbatim and hashes differently. Reformatting (indent,
    line breaks, keyword case, simple quoted identifiers) is
    invariant; any semantic token change is not."""
    out = []
    # Last code token seen (comments do not reset it, so
    # AS /* note */ $$ still reads as a body; a string, quoted
    # identifier or dollar segment does). The AS/DO must be in
    # that code token, never in a preceding comment.
    prev_code = ""
    for kind, start, end in _lex_sql(text):
        token = text[start:end]
        if kind in ("comment", "string"):
            out.append(token)
            if kind == "string":
                prev_code = ""
        elif kind == "quoted_ident":
            inner = (token[1:-1] if len(token) >= 2
                     and token.endswith('"') else token[1:])
            out.append(inner if re.fullmatch(
                r"[a-z][a-z0-9_]*", inner) else token)
            prev_code = ""
        elif kind == "dollar":
            tag = _DOLLAR_TAG.match(text, start).group(0)
            closed = (len(token) >= 2 * len(tag)
                      and token.endswith(tag))
            body = (token[len(tag):-len(tag)] if closed
                    else token[len(tag):])
            if re.search(r"(?<![A-Za-z0-9_])(?:as|do)"
                         r"[ \t\n\r\f]*$", prev_code,
                         re.IGNORECASE):
                inner = normalize(body)
                # Preserve the body's edge spacing as one space
                # where the pre-lex-aware form had it, so a body
                # without comments hashes exactly as before; the
                # trailing space is dropped after punctuation,
                # whose tightening already ate it.
                lead = (" " if inner and body[:1]
                        and body[0] in " \t\n\r\f" else "")
                trail = (" " if inner and body[-1:]
                         and body[-1] in " \t\n\r\f"
                         and inner[-1] not in "(),;." else "")
                if not inner and body and not body.strip(
                        " \t\n\r\f"):
                    lead = " "
                out.append(tag + lead + inner + trail
                           + (tag if closed else ""))
            else:
                out.append(token)
            prev_code = ""
        else:
            segment = token.translate(_ASCII_LOWER)
            segment = _PG_WHITESPACE.sub(" ", segment)
            # Punctuation tightening and the final strip must
            # fold PostgreSQL whitespace only: Python \s and
            # str.strip() also fold Unicode whitespace (NBSP,
            # vertical tab, em space, ...), which would equate
            # e.g. "guard_fail()\u00a0;" with the frozen text
            # even though PostgreSQL does not treat that
            # character as a separator.
            segment = re.sub(r"[ \t\n\r\f]*([(),;.])[ \t\n\r\f]*",
                             r"\1", segment)
            segment = re.sub(r"[ \t\n\r\f]*::[ \t\n\r\f]*",
                             "::", segment)
            out.append(segment)
            prev_code = token
    return "".join(out).strip(" \t\n\r\f")


def digest(text: str) -> str:
    return hashlib.sha256(normalize(text).encode()).hexdigest()[:16]


def split_statements(code: str) -> list[str]:
    """Top-level statements split on ';' outside string literals,
    quoted identifiers and dollar-quoted bodies. Inside a
    dollar-quoted body only the closing tag is significant (a
    quote or comment marker there cannot extend the body past
    the tag PostgreSQL would close it at)."""
    statements, buf = [], []
    i, n = 0, len(code)
    dollar = None
    while i < n:
        if dollar is not None:
            if code.startswith(dollar, i):
                buf.append(dollar)
                i += len(dollar)
                dollar = None
            else:
                buf.append(code[i])
                i += 1
        elif code[i] == "'":
            j = _scan_string(code, i, escape=False)
            buf.append(code[i:j])
            i = j
        elif code[i] == '"':
            j = code.find('"', i + 1)
            j = n if j == -1 else j + 1
            buf.append(code[i:j])
            i = j
        elif code[i] == "$" and (match := _DOLLAR_TAG.match(code, i)):
            dollar = match.group(0)
            buf.append(dollar)
            i += len(dollar)
        elif code[i] == ";":
            statements.append("".join(buf))
            buf = []
            i += 1
        else:
            buf.append(code[i])
            i += 1
    # Edge stripping folds PostgreSQL whitespace only
    # (space/tab/LF/CR/FF): Python str.strip() also folds
    # Unicode whitespace (NBSP, NEL, LS, EM space, ...), which
    # PostgreSQL does not treat as a separator, so a statement
    # edged with such a character must stay visibly different
    # and fail classification instead of hashing as the frozen
    # text. Existing files use ASCII whitespace only, so no
    # 0001..0018 statement or hash changes.
    tail = "".join(buf).strip(" \t\n\r\f")
    if tail:
        statements.append(tail)
    return [stmt for stmt in
            (part.strip(" \t\n\r\f") for part in statements)
            if stmt]


def split_segments(body: str) -> list[str]:
    """Table-body segments split on top-level commas."""
    segments, buf = [], []
    depth, i, n = 0, 0, len(body)
    while i < n:
        char = body[i]
        if char == "'":
            j = _scan_string(body, i, escape=False)
            buf.append(body[i:j])
            i = j
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            segments.append("".join(buf))
            buf = []
        else:
            buf.append(char)
        i += 1
    if "".join(buf).strip():
        segments.append("".join(buf))
    return [s.strip() for s in segments if s.strip()]


def classify(code: str):
    """Classify every statement; return (objects, failures) where
    objects maps hash keys to statement/segment text, plus parsed
    inventories. Unclassifiable statements are failures, never
    silently skipped. Append-after-grants slices (0020 on) also
    classify their one preflight DO block and their own
    GRANT/REVOKE statements, hash-frozen by position; slices
    0001..0018 carry none of those statements, so their kinds
    and hashes are unchanged."""
    objects: dict[str, str] = {}
    failures: list[str] = []
    tables: dict[str, str] = {}
    indexes: dict[str, str] = {}
    functions: list[str] = []
    function_bodies: dict[str, str] = {}
    triggers: dict[str, tuple] = {}
    alters: dict[str, tuple] = {}
    kinds: list[str] = []
    for stmt in split_statements(code):
        flat_stmt = norm(stmt)
        low = flat_stmt.lower()
        if low in ("begin", "commit"):
            kinds.append(low)
            objects[f"statement:{low}"] = stmt
        elif re.fullmatch(r'create\s+schema\s+"?app"?', flat_stmt, re.I):
            kinds.append("schema")
            objects["statement:create-schema-app"] = stmt
        elif (m := TABLE_STMT.match(stmt)):
            name = m.group(1).lower()
            kinds.append("table")
            if name in tables:
                failures.append(f"duplicate table {name}")
            tables[name] = stmt
            objects[f"table:{name}"] = stmt
            body = stmt[m.end():]
            if not body.rstrip().endswith(")"):
                failures.append(f"table {name} body not parenthesized")
                continue
            for segment in split_segments(body.rstrip()[:-1]):
                cm = CONSTRAINT_SEGMENT.match(segment)
                if cm:
                    key = f"constraint:{name}.{cm.group(1).lower()}"
                    if key in objects:
                        failures.append(f"duplicate {key}")
                    objects[key] = segment
        elif (m := INDEX_STMT.match(stmt)):
            name = m.group(2).lower()
            kinds.append("index")
            if name in indexes:
                failures.append(f"duplicate index {name}")
            indexes[name] = stmt
            objects[f"index:{name}"] = stmt
        elif (m := FUNCTION_STMT.match(stmt)):
            name = m.group(1).lower()
            kinds.append("function")
            functions.append(name)
            objects[f"function:{name}"] = stmt
            # The body ends at the first repeat of its opening
            # tag, exactly where PostgreSQL closes it; a later
            # tag in the statement is outer code, not body text.
            opening = _DOLLAR_TAG.search(stmt)
            closing = (stmt.find(opening.group(0), opening.end())
                       if opening else -1)
            if opening and closing != -1:
                body = stmt[opening.end():closing]
            else:
                body = ""
                failures.append(f"function {name} body not dollar-quoted")
            function_bodies[name] = body
            objects[f"function-body:{name}"] = body
        elif (m := TRIGGER_STMT.match(stmt)):
            name = m.group(2).lower()
            kinds.append("trigger")
            if name in triggers:
                failures.append(f"duplicate trigger {name}")
            triggers[name] = (
                bool(m.group(1)),
                norm(m.group(3)).strip().upper(),
                m.group(4).lower(),
                "deferrable initially deferred" in norm(m.group(5)).lower(),
                m.group(6).lower(),
            )
            objects[f"trigger:{name}"] = stmt
        elif (m := ALTER_STMT.match(stmt)):
            name = m.group(2).lower()
            kinds.append("alter")
            if name in alters:
                failures.append(f"duplicate alter {name}")
            alters[name] = (m.group(1).lower(), norm(m.group(3)))
            objects[f"alter:{name}"] = stmt
        elif re.match(r'do\s+\$\$', flat_stmt, re.I):
            kinds.append("do")
            key = f"statement:do:{kinds.count('do') - 1}"
            objects[key] = stmt
        elif re.match(r'(grant|revoke)\s', flat_stmt, re.I):
            verb = flat_stmt.split(None, 1)[0].lower()
            kinds.append(verb)
            key = f"statement:{verb}:{kinds.count(verb) - 1}"
            objects[key] = stmt
        else:
            failures.append(
                f"unclassified statement: {flat_stmt[:80]!r}")
    objects["migration:normalized"] = code
    return (objects, failures, tables, indexes, functions,
            function_bodies, triggers, kinds, alters)


def object_hashes(code: str) -> dict[str, str]:
    objects, *_ = classify(code)
    return {key: digest(text) for key, text in sorted(objects.items())}


# ---------------------------------------------------------------------
# Shared validation machinery for all slices. Each helper runs
# exactly the checks the per-slice validators ran inline before,
# in the same order and with the same labels (``prefix`` is ""
# for slice 0001 and "0002 " for slice 0002; the few labels that
# differ by more than the prefix are passed in verbatim), so
# check counts and failure labels are unchanged. Slice-specific
# checks stay inline in validate()/validate_0002() at their
# original positions between these shared blocks.
# ---------------------------------------------------------------------
Check = Callable[[bool, str], None]


class _Checker:
    """Counts checks and collects failure labels."""

    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []

    def check(self, condition: bool, label: str) -> None:
        self.checks += 1
        if not condition:
            self.failures.append(label)


def _prepare(sql: str):
    """Derived scan texts plus the classify() inventories.

    ``verbatim`` (outer comments stripped, dollar-quoted bodies
    byte-for-byte to their true closing tag) feeds statement
    classification and the frozen hashes, so a body comment is
    frozen text and code after a tag hidden in a body comment
    classifies as the outer statement PostgreSQL would run.
    ``code``/``bare``/``scan``/``flat`` are the semantic texts:
    the same extraction, then a separate pass strips comments
    (and literals for ``bare``) inside each extracted body, so
    plpgsql comment text cannot fake or trip a count."""
    lower = sql.lower()
    verbatim = strip_sql(sql, strip_strings=False)
    code = strip_sql(sql, strip_strings=False,
                     strip_dollar_interior=True)
    bare = strip_sql(sql, strip_strings=True,
                     strip_dollar_interior=True)
    # Forbidden-scan text: string literals blanked lex-aware
    # (never a naive quote-pairing regex, which an apostrophe
    # could shift), quoted identifiers kept for normalize() to
    # unquote, whitespace collapsed, code lowercased.
    scan = normalize(strip_sql(
        sql, strip_strings=True, strip_dollar_interior=True,
        blank_quoted_idents=False))
    flat = norm(code)
    return lower, code, bare, scan, flat, classify(verbatim)


def _check_header(check: Check, lower: str, prefix: str) -> None:
    check("draft" in lower, f"{prefix}header marks the file as DRAFT")
    check("not applied" in lower, f"{prefix}header says NOT APPLIED")
    check("not parser-verified" in lower,
          f"{prefix}header says NOT PARSER-VERIFIED")
    check("postgresql 17" in lower,
          f"{prefix}header names PostgreSQL 17 target")


def _check_guard_markers(check: Check, sql: str, slice_label: str,
                         markers: tuple) -> None:
    for marker in markers:
        check(sql.count(marker) == 1,
              f"{slice_label} guard marker {marker} exactly once "
              f"(found {sql.count(marker)})")


def _check_hashes(check: Check, objects: dict, expected: dict,
                  prefix: str) -> None:
    found_hashes = {key: digest(text) for key, text in objects.items()}
    differing = sorted(
        k for k in expected
        if k in found_hashes and found_hashes[k] != expected[k])
    check(found_hashes == expected,
          f"{prefix}frozen object hashes match "
          f"(differing {differing[:6]}, "
          f"missing {sorted(set(expected) - set(found_hashes))[:6]}, "
          f"extra {sorted(set(found_hashes) - set(expected))[:6]})")


def _check_tables(check: Check, tables: dict, expected_tables: set,
                  expected_columns: dict, expected_constraints: dict,
                  prefix: str, table_set_label: str) -> None:
    check(set(tables) == expected_tables, table_set_label)
    for table in sorted(expected_tables):
        stmt = tables.get(table, "")
        match = TABLE_STMT.match(stmt)
        body = stmt[match.end():].rstrip()[:-1] if match else ""
        columns, constraints, stray = [], [], []
        for segment in split_segments(body):
            cm = CONSTRAINT_SEGMENT.match(segment)
            km = COLUMN_SEGMENT.match(norm(segment))
            if cm:
                constraints.append(cm.group(1).lower())
            elif km:
                columns.append((km.group(1).lower(),
                                km.group(2).lower(),
                                bool(km.group(3))))
            else:
                stray.append(norm(segment)[:60])
        check(columns == expected_columns[table],
              f"{prefix}{table} exact column inventory "
              f"(found {columns})")
        check(not stray,
              f"{prefix}{table} has no stray body segments {stray}")
        check(constraints == expected_constraints[table],
              f"{prefix}{table} exact constraint inventory")
        check("00000000-0000-0000-0000-000000000000" in body,
              f"{prefix}{table} rejects the nil uuid")


def _check_functions(check: Check, flat: str, code: str,
                     functions: list, expected_functions: list,
                     prefix: str, set_label: str) -> None:
    check(functions == expected_functions,
          f"{prefix}function inventory exact (found {functions})")
    check(flat.count("SET search_path = ''") == len(expected_functions),
          f"{prefix}every function sets search_path = ''")
    check(len(re.findall(r"\bSET\b", code)) == len(expected_functions),
          set_label)


def _check_guard_errors(check: Check, flat: str, code: str,
                        slice_label: str,
                        guard_fail_count: int) -> None:
    check(flat.count("RAISE EXCEPTION") == 0
          and flat.count("PERFORM app.guard_fail()")
          == guard_fail_count,
          f"{slice_label} guard errors reuse the one generic "
          "guard_fail")
    check("DETAIL" not in code,
          f"{slice_label} no DETAIL in guard errors")


def _check_triggers(check: Check, triggers: dict, expected: dict,
                    prefix: str, include_differing: bool = False) -> None:
    label = (f"{prefix}trigger inventory exact "
             f"(missing {sorted(set(expected) - set(triggers))}, "
             f"extra {sorted(set(triggers) - set(expected))}")
    if include_differing:
        differing = sorted(
            k for k in expected
            if k in triggers and triggers[k] != expected[k])
        label += f", differing {differing}"
    check(triggers == expected, label + ")")


def _check_execute_and_returns(
        check: Check, scan: str, function_bodies: dict,
        expected_functions: list, expected_return_counts: dict,
        expected_execute_count: int,
        prefix: str, execute_label: str,
        early_return_function: str | None = None,
        early_return_marker: str | None = None,
        early_label_suffix: str = "",
        return_label_with_expected: bool = False) -> None:
    # No dynamic execution and no early RETURN. EXECUTE may only
    # be the trigger clause; a dynamic EXECUTE 'GRANT ...' inside
    # a body still shows the keyword after strings are blanked.
    check(len(re.findall(r"\bexecute\b", scan))
          == expected_execute_count
          and scan.count("execute function app.")
          == expected_execute_count,
          execute_label)
    for name in expected_functions:
        # Bodies arrive verbatim (comments included); strip the
        # extracted body's own comments/literals in this separate
        # pass so a RETURN in a comment or message cannot count.
        body_scan = normalize(strip_sql(
            function_bodies.get(name, ""), strip_strings=True,
            strip_dollar_interior=True))
        returns = len(re.findall(r"\breturn\b", body_scan))
        if return_label_with_expected:
            return_label = (
                f"{prefix}{name} RETURN count frozen "
                f"({returns} != {expected_return_counts.get(name)})")
        else:
            return_label = (
                f"{prefix}{name} RETURN count frozen ({returns})")
        check(returns == expected_return_counts.get(name), return_label)
        tail = re.sub(r"return (new|null|result_row); ?end; ?$", "end;", body_scan)
        early = len(re.findall(r"\breturn\b", tail))
        allowed = 1 if name == early_return_function else 0
        check(early == allowed
              and (allowed == 0 or early_return_marker in tail),
              f"{prefix}{name} has no early RETURN{early_label_suffix}")


def _check_markers(check: Check, flat: str, markers: list,
                   bound_markers: list, prefix: str) -> None:
    for label, marker, count in markers:
        check(flat.count(marker) == count,
              f"{prefix}marker x{count}: {label} "
              f"(found {flat.count(marker)})")
    for label, pattern, count in bound_markers:
        found = len(re.findall(pattern, flat))
        check(found == count,
              f"{prefix}bound x{count}: {label} (found {found})")


def _check_references_and_instants(
        check: Check, scan: str, prefix: str,
        expected_references: int | None = None) -> None:
    references = scan.count("references app.")
    check((references > 0 if expected_references is None
           else references == expected_references)
          and scan.count("on delete restrict on update no action")
          == references,
          f"{prefix}all {references} foreign keys are ON DELETE "
          "RESTRICT ON UPDATE NO ACTION")
    check(re.search(r"\btimestamp\b", scan) is None
          and "timestamptz" in scan,
          f"{prefix}instants are timestamptz, never bare timestamp")


def _check_forbidden(check: Check, scan: str, words: list,
                     prefix: str) -> None:
    for word in words:
        check(re.search(rf"\b{word}\b", scan) is None,
              f"{prefix}absent in code: {word!r}")
    for phrase in FORBIDDEN_PHRASES:
        check(phrase not in scan, f"{prefix}absent in code: {phrase!r}")
    for pattern, label in FORBIDDEN_PATTERNS:
        check(re.search(pattern, scan) is None,
              f"{prefix}absent in code: {label}")


def _check_naming(check: Check, expected_constraints: dict,
                  expected_indexes: set, expected_triggers: dict,
                  expected_tables: set, expected_functions: list,
                  names_label: str, identifiers_label: str,
                  prefix: str, extra_named=()) -> None:
    named = [name for names in expected_constraints.values()
             for name in names]
    named += sorted(expected_indexes) + list(expected_triggers)
    named += list(extra_named)
    check(all(NAMED_OBJECT.match(name) for name in named), names_label)
    check(all(len(name) <= 63
              for name in named + list(expected_tables)
              + expected_functions),
          identifiers_label)
    check(all(SNAKE_CASE.match(name)
              for name in list(expected_tables) + expected_functions),
          f"{prefix}table/function names are snake_case")


def _check_balance(check: Check, bare: str,
                   expected_functions: list, prefix: str,
                   dollar_label: str) -> None:
    depth, balanced = 0, True
    for char in bare:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            balanced = False
            break
    check(balanced and depth == 0,
          f"{prefix}parentheses are balanced")
    check(bare.count("$$") == 2 * len(expected_functions), dollar_label)


def _fixture_once(sql: str, prefix: str = ""):
    """Replace the first occurrence; the anchor must exist."""
    def once(old: str, new: str) -> str:
        assert old in sql, f"{prefix}fixture anchor missing: {old[:60]}"
        return sql.replace(old, new, 1)
    return once


def _fixture_nth(sql: str, prefix: str = ""):
    """Replace the n-th occurrence (1-based); it must exist."""
    def nth(old: str, new: str, n: int) -> str:
        parts = sql.split(old)
        assert len(parts) > n, f"{prefix}fixture anchor x{n}: {old[:60]}"
        return old.join(parts[:n]) + new + old.join(parts[n:])
    return nth


def _assert_fixtures_mutated(sql: str, fixtures: list,
                             prefix: str = "") -> None:
    for label, mutated, _ in fixtures:
        assert mutated != sql, f"{prefix}fixture did not mutate: {label}"


def _dollar_quote_comment_fixtures(
        sql: str, prefix: str = "") -> list[tuple[str, str, bool]]:
    """Dollar-quote lexing fixtures shared by every slice.

    PostgreSQL ends a dollar-quoted body at the first ``$$``,
    even inside what looks like a comment in the body, so a
    line/block comment carrying ``$$; DROP ...; SELECT $$``
    after ``END;`` or mid-body puts the DROP in outer code and
    must be rejected (the checker once stripped that comment
    and saw an unchanged body). The same ``$$`` and forbidden
    words in a comment outside any dollar-quoted body are pure
    comment noise and stay accepted."""
    drop = "DROP TABLE app.accounts"
    end_head, end_sep, end_tail = sql.rpartition("\nEND;\n$$;")
    begin_head, begin_sep, begin_tail = sql.rpartition("\nBEGIN\n")
    commit_head, commit_sep, commit_tail = sql.rpartition(
        "\nCOMMIT;")
    assert end_sep and begin_sep and commit_sep, (
        f"{prefix}fixture anchor missing: dollar-quote body")
    variants = [
        ("line comment after END hiding DROP rejected",
         end_head + f"\nEND;\n-- $$; {drop}; SELECT $$\n$$;"
         + end_tail, True),
        ("block comment after END hiding DROP rejected",
         end_head + f"\nEND;\n/* $$; {drop}; SELECT $$ */\n$$;"
         + end_tail, True),
        ("line comment mid-body hiding DROP rejected",
         begin_head + f"\nBEGIN\n-- $$; {drop}; SELECT $$\n"
         + begin_tail, True),
        ("block comment mid-body hiding DROP rejected",
         begin_head + f"\nBEGIN\n/* $$; {drop}; SELECT $$ */\n"
         + begin_tail, True),
        ("dollar tag and forbidden words in comment outside "
         "dollar-quote accepted",
         commit_head + "\n-- $$ drop grant token\n"
         "/* $$ drop grant token */\nCOMMIT;" + commit_tail,
         False),
    ]
    return [(f"{prefix}dollar-quote {label}", mutated, rejected)
            for label, mutated, rejected in variants]


def _apostrophe_comment_case_flip_fixtures(
        sql: str, prefix: str = "") -> list[tuple[str, str, bool]]:
    """Case-flip fixture shared by every slice whose body
    carries an apostrophe comment.

    A body comment with an odd number of apostrophes (the
    caller's side) once shifted the naive string pairing in
    normalize(), so the next guard literal in that body could
    be case-flipped ('idle' -> 'IDLE') and still hash as
    unchanged. Flip the first closed-set literal after such a
    comment, inside the same dollar-quoted body, and require
    rejection. Slices with no such comment/literal pair return
    no fixture: inserting an apostrophe comment would change
    the frozen body comment itself, so it could not isolate
    the literal flip."""
    for kind, start, end in _lex_sql(sql):
        if kind != "dollar":
            continue
        tag = _DOLLAR_TAG.match(sql, start).group(0)
        if (end - start < 2 * len(tag)
                or not sql[start:end].endswith(tag)):
            continue
        body_start = start + len(tag)
        body = sql[body_start:end - len(tag)]
        pairing_shifted = False
        for bkind, bstart, bend in _lex_sql(body):
            token = body[bstart:bend]
            if bkind == "comment" and token.count("'") % 2 == 1:
                pairing_shifted = not pairing_shifted
            elif (pairing_shifted and bkind == "string"
                    and re.fullmatch(r"'[a-z][a-z0-9_]*'", token)):
                flipped = token.translate(_ASCII_UPPER)
                mutated = (sql[:body_start + bstart] + flipped
                           + sql[body_start + bend:])
                return [(f"{prefix}case-flipped literal after "
                         "apostrophe body comment rejected",
                         mutated, True)]
    return []


def validate(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for one SQL text."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"no ALTER in slice 0001 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    # Header honesty (raw text: the header is a comment).
    _check_header(check, lower, "")

    # Transaction wrapper and statement-kind inventory.
    check(kinds[:2] == ["begin", "schema"] and kinds[-1:] == ["commit"]
          and kinds.count("begin") == 1 and kinds.count("commit") == 1
          and kinds.count("schema") == 1,
          f"exactly one BEGIN/CREATE SCHEMA/COMMIT, in order ({kinds[:3]}...)")
    check(kinds.count("table") == len(EXPECTED_TABLES)
          and kinds.count("index") == len(EXPECTED_INDEXES)
          and kinds.count("function") == len(EXPECTED_FUNCTIONS)
          and kinds.count("trigger") == len(EXPECTED_TRIGGERS),
          "statement-kind counts match inventories")

    # Frozen normalized hash of every object and the whole file.
    _check_hashes(check, objects, EXPECTED_HASHES, "")

    # Exact table / column / constraint inventories, parsed from
    # body segments regardless of indent/line-break/quoting.
    _check_tables(
        check, tables, EXPECTED_TABLES, EXPECTED_COLUMNS,
        EXPECTED_CONSTRAINTS, "",
        f"table set is exactly the {len(EXPECTED_TABLES)} foundation "
        f"tables (found {sorted(tables)})")

    # Exact index/function/trigger inventories.
    check(set(indexes) == EXPECTED_INDEXES,
          f"index set matches expectation (found {sorted(indexes)})")
    for label, pattern in [
        ("uq_leases_one_active_per_session partial predicate",
         r"CREATE UNIQUE INDEX uq_leases_one_active_per_session "
         r"ON app\.leases \(session_id\) WHERE state = 'active';"),
        ("uq_space_invites_one_active_per_space partial predicate",
         r"CREATE UNIQUE INDEX uq_space_invites_one_active_per_space "
         r"ON app\.space_invites \(space_id\) WHERE state = 'active';"),
        ("uq_space_invites_active_code_digest partial predicate",
         r"CREATE UNIQUE INDEX uq_space_invites_active_code_digest "
         r"ON app\.space_invites \(code_digest\) "
         r"WHERE state = 'active' AND code_digest IS NOT NULL;"),
        ("ix_outbox_events_pending partial predicate",
         r"CREATE INDEX ix_outbox_events_pending .*?WHERE "
         r"delivered_at IS NULL AND dead_lettered_at IS NULL;"),
        ("ix_outbox_events_recipient_account partial predicate",
         r"CREATE INDEX ix_outbox_events_recipient_account "
         r"ON app\.outbox_events \(recipient_account_id, created_at, "
         r"event_id\) WHERE recipient_account_id IS NOT NULL;"),
        ("ix_outbox_events_recipient_pending partial predicate",
         r"CREATE INDEX ix_outbox_events_recipient_pending .*?WHERE "
         r"delivered_at IS NULL AND dead_lettered_at IS NULL "
         r"AND recipient_account_id IS NOT NULL;"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS, "",
        "no SET other than the function search_path pins")
    check(flat.count("RAISE EXCEPTION 'state guard violation'") == 2,
          "guard errors are the one generic message, no row values")
    check("DETAIL" not in code, "no DETAIL in guard errors")
    _check_triggers(check, triggers, EXPECTED_TRIGGERS, "",
                    include_differing=True)
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 13,
          "deferred: 2 slot FKs + 11 constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS,
        EXPECTED_RETURN_COUNTS, len(EXPECTED_TRIGGERS), "",
        "EXECUTE only as trigger EXECUTE FUNCTION (no dynamic SQL)",
        early_return_function="validate_invite_slot",
        early_return_marker=("if space_owner is null then "
                             "return null;end if;"),
        early_label_suffix=" beyond the frozen guard",
        return_label_with_expected=True)

    # Guard markers and numeric bounds, exact counts.
    _check_markers(check, flat, MARKERS, BOUND_MARKERS, "")
    check("BETWEEN 16 AND 64" not in flat, "no 16-byte digest floor left")

    # Retained value rules from the foundation slice.
    check("CONSTRAINT uq_outbox_events_dedupe_key UNIQUE (dedupe_key)"
          in tables.get("outbox_events", ""),
          "outbox dedupe_key is UNIQUE")
    _check_references_and_instants(check, scan, "")

    # Forbidden constructs in stripped, unquoted, collapsed code.
    _check_forbidden(check, scan, FORBIDDEN_WORDS, "")

    # Naming convention and identifier length.
    _check_naming(
        check, EXPECTED_CONSTRAINTS, EXPECTED_INDEXES,
        EXPECTED_TRIGGERS, EXPECTED_TABLES, EXPECTED_FUNCTIONS,
        "constraint/index/trigger names use pk_/uq_/ck_/fk_/ix_/trg_",
        "all identifiers fit the 63-byte PostgreSQL limit", "")

    # Balance on stripped code.
    _check_balance(check, bare, EXPECTED_FUNCTIONS, "",
                   "dollar-quote markers pair with the "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected). Each mutation must
    actually change the text, or the fixture itself is broken."""
    once = _fixture_once(sql)

    fixtures = [
        ("extra column rejected",
         once("    account_id uuid NOT NULL,\n",
              "    account_id uuid NOT NULL,\n    extra_col text,\n"), True),
        ("extra column at weird indent rejected",
         once("    account_id uuid NOT NULL,\n",
              "    account_id uuid NOT NULL,\n        extra_col text,\n"),
         True),
        ("extra column split across lines rejected",
         once("    account_id uuid NOT NULL,\n",
              "    account_id uuid NOT NULL,\n    extra_col\n        text,\n"),
         True),
        ("extra quoted column rejected",
         once("    account_id uuid NOT NULL,\n",
              '    account_id uuid NOT NULL,\n    "extra_col" text,\n'),
         True),
        ("column type change rejected",
         once("    generation bigint NOT NULL,",
              "    generation integer NOT NULL,"), True),
        ("column nullability change rejected",
         once("    code_digest bytea,", "    code_digest bytea NOT NULL,"),
         True),
        ("renamed constraint rejected",
         once("ck_accounts_generation", "ck_accounts_gen"), True),
        ("ceiling x10 rejected",
         once("generation BETWEEN 1 AND 1000000000",
              "generation BETWEEN 1 AND 10000000000"), True),
        ("OR TRUE in CHECK rejected",
         once("CHECK (generation BETWEEN 1 AND 1000000000)",
              "CHECK (generation BETWEEN 1 AND 1000000000 OR TRUE)"), True),
        ("OR TRUE in guard rejected",
         once("IF NEW.generation <> 1\n"
              "            OR NEW.created_at > clock_timestamp()",
              "IF TRUE OR NEW.generation <> 1\n"
              "            OR NEW.created_at > clock_timestamp()"), True),
        ("PK swapped to UNIQUE under same name rejected",
         once("CONSTRAINT pk_accounts PRIMARY KEY (account_id)",
              "CONSTRAINT pk_accounts UNIQUE (account_id)"), True),
        ("UNIQUE swapped to CHECK under same name rejected",
         once("CONSTRAINT uq_spaces_space_owner UNIQUE (space_id, owner_account_id)",
              "CONSTRAINT uq_spaces_space_owner CHECK (space_id <> owner_account_id)"),
         True),
        ("FK swapped to CHECK under same name rejected",
         once("CONSTRAINT fk_spaces_owner_account\n"
              "        FOREIGN KEY (owner_account_id)\n"
              "        REFERENCES app.accounts (account_id)\n"
              "        ON DELETE RESTRICT ON UPDATE NO ACTION,",
              "CONSTRAINT fk_spaces_owner_account\n"
              "        CHECK (owner_account_id IS NOT NULL),"), True),
        ("FK retargeted under same name rejected",
         once("CONSTRAINT fk_spaces_owner_account\n"
              "        FOREIGN KEY (owner_account_id)\n"
              "        REFERENCES app.accounts (account_id)",
              "CONSTRAINT fk_spaces_owner_account\n"
              "        FOREIGN KEY (owner_account_id)\n"
              "        REFERENCES app.spaces (space_id)"), True),
        ("enum widened rejected",
         once("state IN ('active', 'superseded', 'revoked', 'ended', 'expired')",
              "state IN ('active', 'superseded', 'revoked', 'ended', "
              "'expired', 'archived')"), True),
        ("regex length widened rejected",
         once("'^[a-z][a-z0-9_]{0,63}$'", "'^[a-z][a-z0-9_]{0,255}$'"),
         True),
        ("regex class widened rejected",
         once("'^[a-z][a-z0-9_]{0,63}$'", "'^[a-zA-Z][a-zA-Z0-9_]{0,63}$'"),
         True),
        ("transition matrix weakened rejected",
         once("('superseded', 'revoked', 'ended', 'expired')",
              "('superseded', 'revoked', 'ended', 'expired', 'active')"),
         True),
        ("early RETURN in guard rejected",
         once("CREATE FUNCTION app.guard_leases() RETURNS trigger\n"
              "    LANGUAGE plpgsql\n"
              "    SET search_path = ''\n"
              "AS $$\n"
              "DECLARE",
              "CREATE FUNCTION app.guard_leases() RETURNS trigger\n"
              "    LANGUAGE plpgsql\n"
              "    SET search_path = ''\n"
              "AS $$\n"
              "BEGIN\n"
              "    RETURN NEW;\n"
              "DECLARE"), True),
        ("early RETURN in validator rejected",
         once("    target_account := NEW.account_id;",
              "    RETURN NULL;\n    target_account := NEW.account_id;"),
         True),
        ("dynamic GRANT via EXECUTE rejected",
         once("    RETURN NEW;\nEND;\n$$;\n\nCREATE TRIGGER trg_spaces_guard",
              "    EXECUTE 'GRANT SELECT ON app.spaces TO public';\n"
              "    RETURN NEW;\nEND;\n$$;\n\nCREATE TRIGGER trg_spaces_guard"),
         True),
        ("grant appended rejected",
         once("\nCOMMIT;", "\nGRANT SELECT ON app.leases TO public;"
              "\n\nCOMMIT;"), True),
        ("alter/disable appended rejected",
         once("\nCOMMIT;", "\nALTER TABLE app.leases DISABLE TRIGGER "
              "trg_leases_guard;\n\nCOMMIT;"), True),
        ("rule appended rejected",
         once("\nCOMMIT;", "\nCREATE RULE r AS ON DELETE TO app.leases "
              "DO INSTEAD NOTHING;\n\nCOMMIT;"), True),
        ("extra table rejected",
         once("\nCOMMIT;", "\nCREATE TABLE app.extra ("
              "extra_id uuid NOT NULL);\n\nCOMMIT;"), True),
        ("extra quoted table rejected",
         once("\nCOMMIT;", '\nCREATE TABLE app."extra" ('
              "extra_id uuid NOT NULL);\n\nCOMMIT;"), True),
        ("extra table across lines rejected",
         once("\nCOMMIT;", "\ncreate\n    table\n    app.extra (\n"
              "        extra_id uuid NOT NULL\n    );\n\nCOMMIT;"), True),
        ("removed guard trigger rejected",
         once("CREATE TRIGGER trg_leases_guard\n"
              "    BEFORE INSERT OR UPDATE OR DELETE ON app.leases\n"
              "    FOR EACH ROW EXECUTE FUNCTION app.guard_leases();\n",
              ""), True),
        ("renamed guard function rejected",
         once("CREATE FUNCTION app.guard_leases()",
              "CREATE FUNCTION app.guard_leases_x()"), True),
        ("deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("digest floor weakened rejected",
         once("octet_length(code_digest) BETWEEN 32 AND 64",
              "octet_length(code_digest) BETWEEN 16 AND 64"), True),
        ("search_path pin removed rejected",
         once("    SET search_path = ''\n", ""), True),
        ("owner-transfer fence weakened to allow equal epoch rejected",
         once("NEW.epoch <= OLD.epoch", "NEW.epoch < OLD.epoch"), True),
        ("invite consumed-after-expiry allowed rejected",
         once("NEW.updated_at >= OLD.expires_at",
              "NEW.updated_at >= OLD.created_at"), True),
        ("renewal approval cap altered rejected",
         once("NEW.expires_at > approval_valid_until",
              "NEW.expires_at > approval_valid_until "
              "+ interval '1 day'"), True),
        ("backdating window widened rejected",
         once("NEW.created_at < clock_timestamp() - interval '300 seconds'",
              "NEW.created_at < clock_timestamp() - interval '86400 seconds'"),
         True),
        ("recipient index partial predicate dropped rejected",
         once("CREATE INDEX ix_outbox_events_recipient_account\n"
              "    ON app.outbox_events (recipient_account_id, created_at, event_id)\n"
              "    WHERE recipient_account_id IS NOT NULL;",
              "CREATE INDEX ix_outbox_events_recipient_account\n"
              "    ON app.outbox_events (recipient_account_id, created_at, event_id);"),
         True),
        ("string literal change rejected (hash freeze)",
         once("'^[a-z][a-z0-9_.]{0,63}$'", "'alter grant token'"), True),
        ("forbidden words in comment accepted",
         once("\nCOMMIT;", "\n-- alter grant disable rule token password\n"
              "\nCOMMIT;"), False),
        ("reformat-only (indent/quoted/case/newline) accepted",
         once("CREATE TABLE app.accounts (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app"."accounts" (\n'
              '        "account_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql)
    fixtures += _apostrophe_comment_case_flip_fixtures(sql)
    _assert_fixtures_mutated(sql, fixtures)
    return fixtures


# ---------------------------------------------------------------------
# Slice 0002: trusted-device registry. Separate inventories,
# hashes, markers and fixtures; slice 0001 above is untouched.
# The only ALTER statements allowed in either file are the two
# whitelisted composite foreign keys below.
# ---------------------------------------------------------------------
EXPECTED_COLUMNS_0002 = {'account_device_registries': [('account_id', 'uuid', True),
                               ('primary_device_id', 'uuid', True),
                               ('generation', 'bigint', True),
                               ('created_at', 'timestamptz', True),
                               ('last_event_at', 'timestamptz', True),
                               ('last_operation_id', 'uuid', False),
                               ('last_operation_kind', 'text', False),
                               ('last_operation_recorded_at',
                                'timestamptz',
                                False),
                               ('last_operation_resulting_primary_device_id',
                                'uuid',
                                False),
                               ('last_operation_target_device_id',
                                'uuid',
                                False),
                               ('last_operation_from_device_id',
                                'uuid',
                                False),
                               ('last_operation_actor_device_id',
                                'uuid',
                                False),
                               ('last_operation_enrollment_method',
                                'text',
                                False),
                               ('last_operation_reauth_method',
                                'text',
                                False),
                               ('last_operation_transfer_path',
                                'text',
                                False),
                               ('last_operation_was_primary',
                                'boolean',
                                False),
                               ('last_operation_vault_snapshot_id',
                                'uuid',
                                False)],
 'account_devices': [('account_id', 'uuid', True),
                     ('device_id', 'uuid', True),
                     ('status', 'text', True),
                     ('enrolled_at', 'timestamptz', True),
                     ('revoked_at', 'timestamptz', False)]}
EXPECTED_CONSTRAINTS_0002 = {'account_device_registries': ['pk_account_device_registries',
                               'fk_account_device_registries_account',
                               'ck_account_device_registries_ids_not_nil',
                               'ck_account_device_registries_generation',
                               'ck_account_device_registries_last_event_after_created',
                               'ck_account_device_registries_last_operation_kind',
                               'ck_account_device_registries_enrollment_method',
                               'ck_account_device_registries_reauth_method',
                               'ck_account_device_registries_transfer_path',
                               'ck_account_device_registries_last_operation_matrix'],
 'account_devices': ['pk_account_devices',
                     'uq_account_devices_device_id',
                     'fk_account_devices_registry',
                     'ck_account_devices_ids_not_nil',
                     'ck_account_devices_status',
                     'ck_account_devices_revoked_at']}
EXPECTED_TABLES_0002 = set(EXPECTED_COLUMNS_0002)
EXPECTED_INDEXES_0002 = set(['ix_account_devices_active',
 'ix_account_devices_enrolled',
 'ix_leases_account_device',
 'ix_owner_approval_consumptions_account_device'])
EXPECTED_FUNCTIONS_0002 = ['guard_account_device_registries',
 'guard_account_devices',
 'validate_account_device_registry']
EXPECTED_TRIGGERS_0002 = {'trg_account_device_registries_guard': (False,
                                         'BEFORE INSERT OR UPDATE OR '
                                         'DELETE',
                                         'account_device_registries',
                                         False,
                                         'guard_account_device_registries'),
 'trg_account_device_registries_valid': (True,
                                         'AFTER INSERT OR UPDATE',
                                         'account_device_registries',
                                         True,
                                         'validate_account_device_registry'),
 'trg_account_devices_guard': (False,
                               'BEFORE INSERT OR UPDATE OR DELETE',
                               'account_devices',
                               False,
                               'guard_account_devices'),
 'trg_account_devices_valid': (True,
                               'AFTER INSERT OR UPDATE',
                               'account_devices',
                               True,
                               'validate_account_device_registry')}
EXPECTED_HASHES_0002 = {'alter:fk_leases_account_device': 'd001bb0351d67ea8',
 'alter:fk_owner_approval_consumptions_account_device': '6818c925acfe08f6',
 'constraint:account_device_registries.ck_account_device_registries_enrollment_method': '1b837b5e0aad6c31',
 'constraint:account_device_registries.ck_account_device_registries_generation': '4bb55ea23fc9f0b1',
 'constraint:account_device_registries.ck_account_device_registries_ids_not_nil': 'f274b443985f6cad',
 'constraint:account_device_registries.ck_account_device_registries_last_event_after_created': '6f9dfe16841fc11d',
 'constraint:account_device_registries.ck_account_device_registries_last_operation_kind': '57a6d57f552d5f60',
 'constraint:account_device_registries.ck_account_device_registries_last_operation_matrix': 'ea38a3c679d54856',
 'constraint:account_device_registries.ck_account_device_registries_reauth_method': 'a232e058bc4ff1e5',
 'constraint:account_device_registries.ck_account_device_registries_transfer_path': '588769f977e4b27b',
 'constraint:account_device_registries.fk_account_device_registries_account': '92cfc5bf2cd36851',
 'constraint:account_device_registries.pk_account_device_registries': '7d41e8e8f8b67283',
 'constraint:account_devices.ck_account_devices_ids_not_nil': 'dc8b3fd5c0642ff7',
 'constraint:account_devices.ck_account_devices_revoked_at': '2af472a051369218',
 'constraint:account_devices.ck_account_devices_status': '33fea3b9a31b330d',
 'constraint:account_devices.fk_account_devices_registry': '525f905eeb77ebdf',
 'constraint:account_devices.pk_account_devices': 'fae9703f668d9ccb',
 'constraint:account_devices.uq_account_devices_device_id': '015491596ef2acc2',
 'function-body:guard_account_device_registries': 'bbe13b98a72f7650',
 'function-body:guard_account_devices': '8e70894ea97e1974',
 'function-body:validate_account_device_registry': '62c212f8e2c21b26',
 'function:guard_account_device_registries': '6e9d4f17a3c51652',
 'function:guard_account_devices': '00ddd38a7492267a',
 'function:validate_account_device_registry': '7b3e61c3ffa96f20',
 'index:ix_account_devices_active': '7b1703948fe23560',
 'index:ix_account_devices_enrolled': 'ac4e8472df52ac67',
 'index:ix_leases_account_device': '96b2e2c6b570bf8b',
 'index:ix_owner_approval_consumptions_account_device': '8214920ebcab200d',
 'migration:normalized': 'dbfbdd683119f303',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_device_registries': '7f71f942059fea4e',
 'table:account_devices': 'c1b30d9011abdce2',
 'trigger:trg_account_device_registries_guard': '77db11b6b8995558',
 'trigger:trg_account_device_registries_valid': '67cce1e9fe60c911',
 'trigger:trg_account_devices_guard': 'a1db9b8fe72cc448',
 'trigger:trg_account_devices_valid': 'ead0b2159f8f5ecf'}
EXPECTED_KINDS_0002 = [
    "begin", "table", "table", "index", "index", "alter", "alter",
    "index", "index", "function", "trigger", "function", "trigger",
    "function", "trigger", "trigger", "commit",
]
# Whitelist: alter constraint -> (table, normalized body). Any
# other ALTER, in either migration, is a failure.
EXPECTED_ALTERS_0002 = {
    "fk_leases_account_device": (
        "leases",
        "FOREIGN KEY (account_id, device_id) REFERENCES "
        "app.account_devices (account_id, device_id) "
        "ON DELETE RESTRICT ON UPDATE NO ACTION",
    ),
    "fk_owner_approval_consumptions_account_device": (
        "owner_approval_consumptions",
        "FOREIGN KEY (account_id, device_id) REFERENCES "
        "app.account_devices (account_id, device_id) "
        "ON DELETE RESTRICT ON UPDATE NO ACTION",
    ),
}
EXPECTED_RETURN_COUNTS_0002 = {
    "guard_account_device_registries": 1,
    "guard_account_devices": 1,
    "validate_account_device_registry": 1,
}
# Slice 0002 forbids the 0001 list minus "alter" (whitelisted
# above) plus the device-profile / credential-material axes this
# slice must never grow columns for.
FORBIDDEN_WORDS_0002 = [
    word for word in FORBIDDEN_WORDS if word != "alter"
] + [
    "name", "digest", "wipe", "attestation", "assertion",
    "role", "model", "platform", "push", "public",
]
MARKERS_0002 = [
    ("D-B4 genesis head generation 1", "NEW.generation <> 1", 1),
    ("D-B4 CAS head exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("D-B4 last_event monotone",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("D-B4 resulting primary is current pointer",
     "NEW.last_operation_resulting_primary_device_id "
     "<> NEW.primary_device_id", 1),
    ("D-B4 fresh operation identifier on head update",
     "NEW.last_operation_id IS NOT DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("D-B4 enroll/revoke keep pointer",
     "(NEW.last_operation_kind IN ('enroll', 'revoke') "
     "AND NEW.primary_device_id <> OLD.primary_device_id)", 1),
    ("D-B4 promote moves pointer from old pointer",
     "OLD.primary_device_id "
     "<> NEW.last_operation_from_device_id", 1),
    ("D-B4 enroll target must not exist yet",
     "(NEW.last_operation_kind = 'enroll' "
     "AND target_status IS NOT NULL)", 1),
    ("D-B4 backup-restore source revoked before promote",
     "NEW.last_operation_transfer_path = 'backup_restore' "
     "AND from_status <> 'revoked'", 1),
    ("D-B4 actor active only for enroll/revoke",
     "(NEW.last_operation_kind IN ('enroll', 'revoke') "
     "AND NEW.last_operation_actor_device_id IS NOT NULL "
     "AND actor_status IS DISTINCT FROM 'active')", 1),
    ("D-B5 entry born active",
     "NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL", 1),
    ("D-B5 single active-to-revoked transition",
     "OLD.status <> 'active' OR NEW.status <> 'revoked'", 1),
    ("D-B5 delete rejected in both guards", "TG_OP = 'DELETE'", 2),
    ("D-B3 entry guard locks head before counting",
     "FROM app.account_device_registries "
     "WHERE account_id = NEW.account_id FOR UPDATE", 2),
    ("D-B3 half-open enrollment window",
     "enrolled_at > NEW.enrolled_at - interval '24 hours' "
     "AND enrolled_at <= NEW.enrolled_at", 1),
    ("D-B3 genesis milestone excluded once",
     "window_count := window_count - 1", 1),
    ("D-B3 enrollment ceiling 3 per window",
     "window_count >= 3", 1),
    ("D-B1 head implies at least one entry", "entry_count < 1", 1),
    ("D-B1 genesis exactly one entry", "OR entry_count <> 1", 1),
    ("D-B4 previous bundle complete before next operation",
     "prev_target_revoked IS DISTINCT FROM "
     "OLD.last_operation_recorded_at", 1),
    ("D-B4 genesis instant equals account creation instant",
     "account_created IS DISTINCT FROM NEW.created_at", 1),
    ("D-B4 operation identifier never reused (ledger)",
     "FROM app.account_operation_ledger_entries "
     "WHERE account_id = NEW.account_id "
     "AND operation_id = NEW.last_operation_id", 1),
    ("D-B4 previous operation ledger entry complete before "
     "next operation",
     "operation_id = OLD.last_operation_id", 1),
    ("D-B1 last operation ledger entry exists at commit",
     "operation_id = head_operation_id", 1),
    ("D-B2 active ceiling 10 immediate at enroll insert",
     "active_count >= 10", 1),
    ("D-B1 primary pointer names an entry",
     "primary_enrolled IS NULL", 1),
    ("D-B2 active ceiling 10 deferred", "active_count > 10", 1),
    ("D-B2 at least one active entry", "active_count < 1", 1),
    ("D-B1 generation arithmetic floor",
     "head_generation - entry_count "
     "< revoked_count + min_promotes", 1),
    ("D-B6 supplied instants bounded ahead of database clock",
     "clock_timestamp() + interval '60 seconds'", 4),
    ("D-B6 supplied instants bounded behind database clock",
     "clock_timestamp() - interval '300 seconds'", 4),
    ("nullability matrix reauth NOT NULL on revoke and promote",
     "last_operation_reauth_method IS NOT NULL", 2),
    ("D-B1 validator reauth absent on genesis and enroll",
     "head_reauth_method IS NOT NULL", 2),
    ("D-B1 validator reauth vault/biometric on revoke and "
     "direct promote, NULL rejected",
     "head_reauth_method IS NULL "
     "OR head_reauth_method NOT IN "
     "( 'vault_password', 'biometric_current_set' )", 2),
    ("D-B1 validator backup-restore reauth is recovery_key",
     "head_reauth_method IS DISTINCT FROM 'recovery_key'", 1),
]
BOUND_MARKERS_0002 = [
    ("generation ceiling 1000000000",
     "generation BETWEEN 1 AND 1000000000", 1),
    ("active ceiling 10", "active_count > 10", 1),
    ("enrollment ceiling 3", "window_count >= 3", 1),
    ("enrollment window 24h", "interval '24 hours'", 2),
    ("clock future bound 60s",
     "clock_timestamp\\(\\) \\+ interval '60 seconds'", 4),
    ("clock backdating bound 300s",
     "clock_timestamp\\(\\) - interval '300 seconds'", 4),
    ("nil uuid literal", "00000000-0000-0000-0000-000000000000", 10),
]


def validate_0002(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0002."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0002 ")
    check("after slice 0001" in lower,
          "0002 header states the slice 0001 dependency")
    for marker in ("D-B1", "D-B2", "D-B3", "D-B4", "D-B5", "D-B6"):
        check(marker in sql, f"0002 guard marker {marker} present")

    check(kinds == EXPECTED_KINDS_0002,
          f"0002 statement-kind sequence exact ({kinds})")
    check(alters == EXPECTED_ALTERS_0002,
          "0002 ALTER whitelist exact: two composite FKs to "
          f"account_devices (found {sorted(alters)})")

    _check_hashes(check, objects, EXPECTED_HASHES_0002, "0002 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0002, EXPECTED_COLUMNS_0002,
        EXPECTED_CONSTRAINTS_0002, "0002 ",
        f"0002 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0002 has no updated_at column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0002,
          f"0002 index set exact (found {sorted(indexes)})")
    check(re.search(
        r"CREATE INDEX ix_account_devices_active "
        r"ON app\.account_devices \(account_id, device_id\) "
        r"WHERE status = 'active';", flat) is not None,
        "0002 active-entry partial index predicate")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0002,
        "0002 ", "0002 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0002", 22)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0002, "0002 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0002 deferred: 2 bundle-validator constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0002,
        EXPECTED_RETURN_COUNTS_0002, len(EXPECTED_TRIGGERS_0002),
        "0002 ", "0002 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0002, BOUND_MARKERS_0002,
                   "0002 ")

    _check_references_and_instants(check, scan, "0002 ",
                                   expected_references=4)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0002, "0002 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0002, EXPECTED_INDEXES_0002,
        EXPECTED_TRIGGERS_0002, EXPECTED_TABLES_0002,
        EXPECTED_FUNCTIONS_0002,
        "0002 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0002 identifiers fit the 63-byte PostgreSQL limit", "0002 ",
        extra_named=EXPECTED_ALTERS_0002)

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0002, "0002 ",
                   "0002 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0002(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0002."""
    once = _fixture_once(sql, "0002 ")
    nth = _fixture_nth(sql, "0002 ")

    fixtures = [
        ("0002 dropped leases composite FK rejected",
         once("ALTER TABLE app.leases\n"
              "    ADD CONSTRAINT fk_leases_account_device\n"
              "    FOREIGN KEY (account_id, device_id)\n"
              "    REFERENCES app.account_devices "
              "(account_id, device_id)\n"
              "    ON DELETE RESTRICT ON UPDATE NO ACTION;\n", ""),
         True),
        ("0002 composite FK retargeted rejected",
         once("REFERENCES app.account_devices (account_id, device_id)",
              "REFERENCES app.accounts (account_id, device_id)"),
         True),
        ("0002 active ceiling 10 widened to 100 rejected",
         once("active_count > 10", "active_count > 100"), True),
        ("0002 enrollment window widened to 48h rejected",
         once("NEW.enrolled_at - interval '24 hours'",
              "NEW.enrolled_at - interval '48 hours'"), True),
        ("0002 enrollment ceiling widened rejected",
         once("window_count >= 3", "window_count >= 30"), True),
        ("0002 revoked-to-active transition allowed rejected",
         once("OLD.status <> 'active' OR NEW.status <> 'revoked'",
              "OLD.status NOT IN ('active', 'revoked') "
              "OR NEW.status NOT IN ('revoked', 'active')"), True),
        ("0002 pointer change without promote allowed rejected",
         once("(NEW.last_operation_kind IN ('enroll', 'revoke')\n"
              "                AND NEW.primary_device_id "
              "<> OLD.primary_device_id)",
              "(NEW.last_operation_kind IN ('enroll', 'revoke')\n"
              "                AND NEW.primary_device_id "
              "= OLD.primary_device_id)"), True),
        ("0002 entry DELETE guard removed rejected",
         nth("IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();\n"
             "    ELSIF TG_OP = 'INSERT' THEN",
             "IF TG_OP = 'INSERT' THEN", 2), True),
        ("0002 token column rejected",
         once("    status text NOT NULL,\n",
              "    status text NOT NULL,\n    token text,\n"), True),
        ("0002 email column rejected",
         once("    status text NOT NULL,\n",
              "    status text NOT NULL,\n    email text,\n"), True),
        ("0002 name column rejected",
         once("    status text NOT NULL,\n",
              "    status text NOT NULL,\n    name text,\n"), True),
        ("0002 nullability matrix widened rejected",
         once("= 'recovery_key'\n"
              "                            AND "
              "last_operation_actor_device_id IS NULL",
              "= 'recovery_key'"), True),
        ("0002 revoke reauth IS NOT NULL removed rejected",
         once("AND last_operation_reauth_method IS NOT NULL\n"
              "                    AND last_operation_reauth_method "
              "IN (\n"
              "                        'vault_password', "
              "'biometric_current_set'\n"
              "                    )",
              "AND last_operation_reauth_method IN (\n"
              "                        'vault_password', "
              "'biometric_current_set'\n"
              "                    )"), True),
        ("0002 promote reauth IS NOT NULL removed rejected",
         once("AND last_operation_was_primary IS NULL\n"
              "                    AND last_operation_reauth_method "
              "IS NOT NULL\n",
              "AND last_operation_was_primary IS NULL\n"), True),
        ("0002 ALTER outside whitelist rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.leases ADD CONSTRAINT "
              "ck_leases_extra CHECK (generation >= 1);\n"
              "\nCOMMIT;"), True),
        ("0002 ALTER add column rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_devices "
              "ADD COLUMN extra_col text;\n\nCOMMIT;"), True),
        ("0002 direct-promote revoked source blocked rejected",
         once("OR (NEW.last_operation_kind IN ('enroll', 'revoke')\n"
              "                AND NEW.last_operation_actor_device_id "
              "IS NOT NULL",
              "OR (NEW.last_operation_actor_device_id IS NOT NULL"),
         True),
        ("0002 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0002 backdating window widened rejected",
         once("NEW.enrolled_at\n"
              "                < clock_timestamp() "
              "- interval '300 seconds'",
              "NEW.enrolled_at\n"
              "                < clock_timestamp() "
              "- interval '86400 seconds'"), True),
        ("0002 previous-bundle completeness weakened rejected",
         once("prev_target_revoked\n"
              "                        IS DISTINCT FROM\n"
              "                            "
              "OLD.last_operation_recorded_at",
              "prev_target_revoked\n"
              "                        IS NOT DISTINCT FROM\n"
              "                            "
              "OLD.last_operation_recorded_at"), True),
        ("0002 late-genesis instant equality weakened rejected",
         once("account_created IS DISTINCT FROM NEW.created_at",
              "account_created IS NOT DISTINCT FROM "
              "NEW.created_at"), True),
        ("0002 operation-identifier ledger reuse allowed "
         "rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"), True),
        ("0002 immediate active ceiling widened rejected",
         once("active_count >= 10", "active_count >= 100"), True),
        ("0002 last-operation ledger entry requirement "
         "weakened rejected",
         once("AND operation_id = head_operation_id",
              "AND operation_id <> head_operation_id"), True),
        ("0002 previous-operation ledger completeness "
         "weakened rejected",
         once("AND operation_id = OLD.last_operation_id",
              "AND operation_id <> OLD.last_operation_id"), True),
        ("0002 quoted mixed-case identifier rejected",
         once("    status text NOT NULL,\n",
              '    "Status" text NOT NULL,\n'), True),
        ("0002 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name digest wipe\n"
              "\nCOMMIT;"), False),
        ("0002 reformat-only accepted",
         once("CREATE TABLE app.account_devices (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app"."account_devices" (\n'
              '        "account_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0002 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0002 ")
    _assert_fixtures_mutated(sql, fixtures, "0002 ")
    return fixtures


# ---------------------------------------------------------------------
# Slice 0003 (device-directive ledger). Same machinery as slices
# 0001 and 0002, its own frozen inventories and hashes, and no
# ALTER at all: the slice only adds its two tables, indexes,
# guard functions and triggers on top of slices 0001 and 0002.
# ---------------------------------------------------------------------
EXPECTED_COLUMNS_0003 = {'account_device_directive_entries': [('account_id', 'uuid', True),
                                      ('sequence', 'bigint', True),
                                      ('directive_id', 'uuid', True),
                                      ('device_id', 'uuid', True),
                                      ('kind', 'text', True),
                                      ('space_id', 'uuid', False),
                                      ('item_id', 'uuid', False),
                                      ('source', 'text', True),
                                      ('source_operation_uuid', 'uuid', True),
                                      ('cause_code', 'text', True),
                                      ('enqueued_at', 'timestamptz', True),
                                      ('state', 'text', True),
                                      ('delivered_count', 'bigint', True),
                                      ('last_delivered_at', 'timestamptz', False),
                                      ('last_delivered_generation',
                                       'bigint',
                                       False),
                                      ('acknowledged_at', 'timestamptz', False)],
 'account_device_directive_ledgers': [('account_id', 'uuid', True),
                                      ('max_tracked_entries', 'bigint', True),
                                      ('terminal_retention_seconds', 'bigint', True),
                                      ('max_assertion_window_seconds', 'bigint', True),
                                      ('generation', 'bigint', True),
                                      ('created_at', 'timestamptz', True),
                                      ('last_event_at', 'timestamptz', True),
                                      ('last_sequence', 'bigint', True),
                                      ('purged_count', 'bigint', True),
                                      ('last_operation_kind', 'text', False),
                                      ('last_operation_recorded_at',
                                       'timestamptz',
                                       False),
                                      ('last_operation_device_id', 'uuid', False),
                                      ('last_operation_directive_id', 'uuid', False),
                                      ('last_operation_purged_count', 'bigint', False),
                                      ('last_operation_delivered_total',
                                       'bigint',
                                       False)]}
EXPECTED_CONSTRAINTS_0003 = {'account_device_directive_entries': ['pk_account_device_directive_entries',
                                      'uq_account_device_directive_entries_directive',
                                      'fk_account_device_directive_entries_ledger',
                                      'fk_account_device_directive_entries_device',
                                      'fk_account_device_directive_entries_space',
                                      'ck_account_device_directive_entries_ids_not_nil',
                                      'ck_account_device_directive_entries_sequence',
                                      'ck_account_device_directive_entries_kind',
                                      'ck_account_device_directive_entries_scope',
                                      'ck_account_device_directive_entries_source',
                                      'ck_account_device_directive_entries_axes_matrix',
                                      'ck_account_device_directive_entries_ids_distinct',
                                      'ck_account_device_directive_entries_state',
                                      'ck_account_device_directive_entries_delivery'],
 'account_device_directive_ledgers': ['pk_account_device_directive_ledgers',
                                      'fk_account_device_directive_ledgers_account',
                                      'ck_account_device_directive_ledgers_ids_not_nil',
                                      'ck_account_device_directive_ledgers_policy',
                                      'ck_account_device_directive_ledgers_generation',
                                      'ck_account_device_directive_ledgers_last_event',
                                      'ck_account_device_directive_ledgers_sequences',
                                      'ck_account_device_directive_ledgers_operation_kind',
                                      'ck_account_device_directive_ledgers_operation_matrix']}
EXPECTED_TABLES_0003 = set(EXPECTED_COLUMNS_0003)
EXPECTED_INDEXES_0003 = set(['ix_account_device_directive_entries_delivery',
 'ix_account_device_directive_entries_device',
 'ix_account_device_directive_entries_purge',
 'ix_account_device_directive_entries_space',
 'uq_account_device_directive_entries_pending_axis',
 'uq_account_device_directive_entries_source_tuple'])
EXPECTED_FUNCTIONS_0003 = ['guard_account_device_directive_ledgers',
 'guard_account_device_directive_entries',
 'validate_account_device_directive_ledger']
EXPECTED_TRIGGERS_0003 = {'trg_account_device_directive_entries_guard': (False,
                                                'BEFORE INSERT OR UPDATE OR DELETE',
                                                'account_device_directive_entries',
                                                False,
                                                'guard_account_device_directive_entries'),
 'trg_account_device_directive_entries_valid': (True,
                                                'AFTER INSERT OR UPDATE OR DELETE',
                                                'account_device_directive_entries',
                                                True,
                                                'validate_account_device_directive_ledger'),
 'trg_account_device_directive_ledgers_guard': (False,
                                                'BEFORE INSERT OR UPDATE OR DELETE',
                                                'account_device_directive_ledgers',
                                                False,
                                                'guard_account_device_directive_ledgers'),
 'trg_account_device_directive_ledgers_valid': (True,
                                                'AFTER INSERT OR UPDATE',
                                                'account_device_directive_ledgers',
                                                True,
                                                'validate_account_device_directive_ledger')}
EXPECTED_HASHES_0003 = {'constraint:account_device_directive_entries.ck_account_device_directive_entries_axes_matrix': '802a4069f7a027e8',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_delivery': '6d71fb4db4f8e505',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_ids_distinct': '8090d8a0ef01c16b',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_ids_not_nil': '1bdda0bb08532838',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_kind': 'd8fc09190b71766f',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_scope': '7d988c00dd4da6f2',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_sequence': 'eee970969449d554',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_source': '0b8cbf6a8aeb988d',
 'constraint:account_device_directive_entries.ck_account_device_directive_entries_state': 'b1e4350186fa35e8',
 'constraint:account_device_directive_entries.fk_account_device_directive_entries_device': '4560b773a15c0cfa',
 'constraint:account_device_directive_entries.fk_account_device_directive_entries_ledger': 'f0df7ccc6fea5c19',
 'constraint:account_device_directive_entries.fk_account_device_directive_entries_space': '26fd073c983209d5',
 'constraint:account_device_directive_entries.pk_account_device_directive_entries': '90fb8ccdfa9f7493',
 'constraint:account_device_directive_entries.uq_account_device_directive_entries_directive': '920de78ec570538c',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_generation': '8ac50fa52e1d529a',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_ids_not_nil': '69b22ab112e5fc33',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_last_event': '15f07b683083f70e',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_operation_kind': '21de457838e6865d',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_operation_matrix': '592942d0706b82c8',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_policy': '7be28b29ce3f0d60',
 'constraint:account_device_directive_ledgers.ck_account_device_directive_ledgers_sequences': '6843b0bd26568dc8',
 'constraint:account_device_directive_ledgers.fk_account_device_directive_ledgers_account': '9959a9a12eccc76e',
 'constraint:account_device_directive_ledgers.pk_account_device_directive_ledgers': 'cc34f05a65aa81a1',
 'function-body:guard_account_device_directive_entries': '9476eec18708f14b',
 'function-body:guard_account_device_directive_ledgers': '706402b643dcf005',
 'function-body:validate_account_device_directive_ledger': 'fee0997e47d8838e',
 'function:guard_account_device_directive_entries': '6f95f9a1bf9758d4',
 'function:guard_account_device_directive_ledgers': '6f72c1fe6a363c1b',
 'function:validate_account_device_directive_ledger': '0d36d351241848d2',
 'index:ix_account_device_directive_entries_delivery': 'b7edff30425ec143',
 'index:ix_account_device_directive_entries_device': 'c978ef4f0d8a8d67',
 'index:ix_account_device_directive_entries_purge': '4a1e6fc0e62e281b',
 'index:ix_account_device_directive_entries_space': 'a86839218390f636',
 'index:uq_account_device_directive_entries_pending_axis': '3e08f85b6bec3e4e',
 'index:uq_account_device_directive_entries_source_tuple': '2b2da3c2552f7ee0',
 'migration:normalized': '36b3d59e94998adc',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_device_directive_entries': '05cdf8f20b3e9280',
 'table:account_device_directive_ledgers': 'fc1ed7ae9a1b21e5',
 'trigger:trg_account_device_directive_entries_guard': 'aacd5ca6e7a669a8',
 'trigger:trg_account_device_directive_entries_valid': 'e27b29ce7d4ac4b7',
 'trigger:trg_account_device_directive_ledgers_guard': '3ffa7c4be6fd9c97',
 'trigger:trg_account_device_directive_ledgers_valid': 'd0ace6b885a372a9'}
EXPECTED_KINDS_0003 = [
    "begin", "table", "table", "index", "index", "index", "index",
    "index", "index", "function", "trigger", "function", "trigger",
    "function", "trigger", "trigger", "commit",
]
EXPECTED_RETURN_COUNTS_0003 = {
    "guard_account_device_directive_ledgers": 1,
    # The entry guard returns OLD on the lawful purge DELETE and
    # NEW otherwise: exactly two RETURNs, the early one frozen
    # to the DELETE branch below.
    "guard_account_device_directive_entries": 2,
    "validate_account_device_directive_ledger": 1,
}
# Slice 0003 forbids the 0001 list (including "alter": this slice
# alters nothing) plus the content, credential and profile axes
# this slice must never grow columns for. The wipe kind survives
# only as a string literal, which the scan blanks.
FORBIDDEN_WORDS_0003 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "wipe",
]
MARKERS_0003 = [
    ("DD-B1 genesis head generation 1", "NEW.generation <> 1", 1),
    ("DD-B1 genesis last sequence zero",
     "NEW.last_sequence <> 0", 1),
    ("DD-B1 CAS head exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("DD-B1 policy immutable",
     "NEW.max_tracked_entries <> OLD.max_tracked_entries", 1),
    ("DD-B1 record issues exactly one sequence",
     "NEW.last_sequence <> OLD.last_sequence + 1", 1),
    ("DD-B1 purged delta exact per kind",
     "NEW.purged_count <> OLD.purged_count", 3),
    ("DD-B1 previous bundle count equation",
     "entry_total + OLD.purged_count <> OLD.last_sequence", 1),
    ("DD-B1 deliver expected total is sum plus count, numeric",
     "COALESCE(sum(delivered_count::numeric), 0) + count(*)", 1),
    ("DD-B1 deliver delivered-total axis exact precondition",
     "NEW.last_operation_delivered_total::numeric "
     "IS DISTINCT FROM expected_delivered_total", 1),
    ("DD-B1 previous deliver bundle delivered total exact",
     "OLD.last_operation_delivered_total::numeric", 1),
    ("DD-B1 previous deliver bundle stamp exact per entry",
     "last_delivered_generation IS DISTINCT FROM OLD.generation",
     1),
    ("delivered-total sums numeric at all three lock points",
     "sum(delivered_count::numeric)", 3),
    ("DD-B1 genesis instant equals account creation instant",
     "account_created IS DISTINCT FROM NEW.created_at", 1),
    ("DD-B1 head and entry DELETE guards",
     "TG_OP = 'DELETE'", 3),
    ("DD-B2 entry born pending", "NEW.state <> 'pending'", 1),
    ("DD-B2 entry born without delivery stamp",
     "NEW.last_delivered_generation IS NOT NULL", 1),
    ("DD-B2 insert matches recorded record operation",
     "head_kind IS DISTINCT FROM 'record'", 1),
    ("DD-B2 directive/source identifier cross-reuse rejected",
     "source_operation_uuid = NEW.directive_id", 1),
    ("DD-B2 item under pending space rejected",
     "NEW.kind = 'clear_item_cache'", 1),
    ("DD-B2 wipe exempt from the ceiling",
     "IF NEW.kind <> 'wipe_vault' THEN", 1),
    ("DD-B2 non-wipe ceiling immediate at insert",
     "non_wipe_total >= head_max_tracked", 1),
    ("DD-B3 delivery from pending or delivered only",
     "OLD.state NOT IN ('pending', 'delivered')", 1),
    ("DD-B3 delivery count exactly +1",
     "NEW.delivered_count <> OLD.delivered_count + 1", 1),
    ("DD-B3 delivery old stamp differs from bundle generation",
     "OLD.last_delivered_generation "
     "IS NOT DISTINCT FROM head_generation", 1),
    ("DD-B3 delivery stamps entry with bundle generation",
     "NEW.last_delivered_generation "
     "IS DISTINCT FROM head_generation", 1),
    ("DD-B3 acknowledgement keeps the delivery stamp",
     "NEW.last_delivered_generation "
     "IS DISTINCT FROM OLD.last_delivered_generation", 1),
    ("DD-B3 acknowledgement only from delivered",
     "OLD.state <> 'delivered'", 1),
    ("DD-B3 entry axes immutable",
     "NEW.cause_code <> OLD.cause_code", 1),
    ("DD-B4 delete only acknowledged entries",
     "OLD.state <> 'acknowledged'", 1),
    ("DD-B4 delete only under a recorded purge",
     "head_kind IS DISTINCT FROM 'purge'", 1),
    ("DD-B4 delete only past retention",
     "< head_retention", 1),
    ("DD-B5 validator count equation",
     "entry_total + head_purged_count <> head_last_sequence", 1),
    ("DD-B5 validator non-wipe ceiling",
     "non_wipe_total > head_max_tracked", 1),
    ("DD-B5 validator generation floor",
     "head_generation < head_last_sequence + 1", 1),
    ("DD-B5 validator deliver delivered total exact",
     "IS DISTINCT FROM head_delivered_total::numeric", 1),
    ("DD-B5 validator deliver stamp exact per entry",
     "head_recorded OR last_delivered_generation "
     "IS DISTINCT FROM head_generation", 1),
    ("DD-B5 validator stamp never ahead of head generation",
     "last_delivered_generation > head_generation", 1),
    ("DD-B6 supplied instants bounded ahead of database clock",
     "clock_timestamp() + interval '60 seconds'", 5),
    ("DD-B6 supplied instants bounded behind database clock",
     "clock_timestamp() - interval '300 seconds'", 5),
    ("last-operation matrix device axis NOT NULL per kind",
     "last_operation_device_id IS NOT NULL", 4),
    ("last-operation matrix directive axis NOT NULL per kind",
     "last_operation_directive_id IS NOT NULL", 3),
    ("last-operation matrix purged axis NOT NULL on purge",
     "last_operation_purged_count IS NOT NULL", 2),
    ("last-operation delivered-total axis NOT NULL "
     "(deliver matrix + genesis guard)",
     "last_operation_delivered_total IS NOT NULL", 2),
    ("last-operation delivered-total axis null off deliver "
     "(genesis/record/acknowledge/purge matrix)",
     "last_operation_delivered_total IS NULL", 4),
    ("delivery matrix stamp NOT NULL delivered/acknowledged "
     "plus insert guard",
     "last_delivered_generation IS NOT NULL", 3),
    ("delivery matrix stamp null while pending",
     "last_delivered_generation IS NULL", 1),
]
BOUND_MARKERS_0003 = [
    ("tracked-entry ceiling 50000",
     "max_tracked_entries BETWEEN 1 AND 50000", 1),
    ("assertion-window ceiling 900",
     "max_assertion_window_seconds BETWEEN 1 AND 900", 1),
    ("retention positive, no ceiling or default",
     "terminal_retention_seconds > 0", 1),
    ("generation ceiling 1000000000",
     "generation BETWEEN 1 AND 1000000000", 1),
    ("entry sequence ceiling 1000000000",
     "sequence BETWEEN 1 AND 1000000000", 1),
    ("head sequence range",
     "last_sequence BETWEEN 0 AND 1000000000", 1),
    ("clock future bound 60s",
     "clock_timestamp\\(\\) \\+ interval '60 seconds'", 5),
    ("clock backdating bound 300s",
     "clock_timestamp\\(\\) - interval '300 seconds'", 5),
    ("nulls-not-distinct unique indexes",
     "NULLS NOT DISTINCT", 2),
    ("lifecycle cause codes", "'lifecycle_[a-z_]+'", 12),
    ("nil uuid literal", "00000000-0000-0000-0000-000000000000", 9),
    ("delivered-total axis at least 1 on deliver",
     "last_operation_delivered_total >= 1", 1),
    ("delivery stamp generation range delivered/acknowledged",
     "last_delivered_generation BETWEEN 2 AND 1000000000", 2),
]


def validate_0003(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0003."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0003 no ALTER in slice 0003 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0003 ")
    check("after slice 0001" in lower and "after slice 0002" in lower,
          "0003 header states the slice 0001 and 0002 dependencies")
    _check_guard_markers(
        check, sql, "0003",
        ("DD-B1", "DD-B2", "DD-B3", "DD-B4", "DD-B5",
         "DD-B6"))

    check(kinds == EXPECTED_KINDS_0003,
          f"0003 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0003, "0003 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0003, EXPECTED_COLUMNS_0003,
        EXPECTED_CONSTRAINTS_0003, "0003 ",
        f"0003 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0003 has no updated_at column or axis")
    check("scope_kind" not in scan,
          "0003 has no scope_kind axis (scope is space/item)")

    check(set(indexes) == EXPECTED_INDEXES_0003,
          f"0003 index set exact (found {sorted(indexes)})")
    for label, pattern in [
        ("0003 source-tuple unique index is NULLS NOT DISTINCT",
         r"CREATE UNIQUE INDEX "
         r"uq_account_device_directive_entries_source_tuple "
         r"ON app\.account_device_directive_entries \( account_id, "
         r"source, source_operation_uuid, device_id, kind, "
         r"space_id, item_id \) NULLS NOT DISTINCT;"),
        ("0003 pending-axis unique partial index predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_account_device_directive_entries_pending_axis "
         r"ON app\.account_device_directive_entries \( account_id, "
         r"device_id, kind, space_id, item_id \) "
         r"NULLS NOT DISTINCT WHERE state = 'pending';"),
        ("0003 delivery partial index predicate",
         r"CREATE INDEX ix_account_device_directive_entries_delivery "
         r"ON app\.account_device_directive_entries \( account_id, "
         r"device_id, sequence \) WHERE state <> 'acknowledged';"),
        ("0003 purge partial index predicate",
         r"CREATE INDEX ix_account_device_directive_entries_purge "
         r"ON app\.account_device_directive_entries \( account_id, "
         r"acknowledged_at \) WHERE state = 'acknowledged';"),
        ("0003 space foreign-key partial index predicate",
         r"CREATE INDEX ix_account_device_directive_entries_space "
         r"ON app\.account_device_directive_entries \(space_id\) "
         r"WHERE space_id IS NOT NULL;"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0003,
        "0003 ", "0003 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0003", 23)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0003, "0003 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0003 deferred: 2 bundle-validator constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0003,
        EXPECTED_RETURN_COUNTS_0003, len(EXPECTED_TRIGGERS_0003),
        "0003 ", "0003 EXECUTE only as trigger EXECUTE FUNCTION",
        early_return_function="guard_account_device_directive_entries",
        early_return_marker="return old;",
        early_label_suffix=" beyond the purge DELETE return")

    _check_markers(check, flat, MARKERS_0003, BOUND_MARKERS_0003,
                   "0003 ")

    _check_references_and_instants(check, scan, "0003 ",
                                   expected_references=4)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0003, "0003 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0003, EXPECTED_INDEXES_0003,
        EXPECTED_TRIGGERS_0003, EXPECTED_TABLES_0003,
        EXPECTED_FUNCTIONS_0003,
        "0003 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0003 identifiers fit the 63-byte PostgreSQL limit", "0003 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0003, "0003 ",
                   "0003 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0003(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0003."""
    once = _fixture_once(sql, "0003 ")

    fixtures = [
        ("0003 tracked-entry ceiling 50000 widened rejected",
         once("max_tracked_entries BETWEEN 1 AND 50000",
              "max_tracked_entries BETWEEN 1 AND 500000"), True),
        ("0003 assertion-window ceiling 900 widened rejected",
         once("max_assertion_window_seconds BETWEEN 1 AND 900",
              "max_assertion_window_seconds BETWEEN 1 AND 3600"),
         True),
        ("0003 pending-axis partial predicate dropped rejected",
         once("    ) NULLS NOT DISTINCT\n"
              "    WHERE state = 'pending';",
              "    ) NULLS NOT DISTINCT;"), True),
        ("0003 pending-to-acknowledged allowed rejected",
         once("OR OLD.state <> 'delivered'",
              "OR OLD.state NOT IN ('delivered', 'pending')"),
         True),
        ("0003 acknowledged entry update allowed rejected",
         once("OR OLD.state NOT IN ('pending', 'delivered')",
              "OR OLD.state NOT IN "
              "('pending', 'delivered', 'acknowledged')"), True),
        ("0003 pending entry DELETE allowed rejected",
         once("OR OLD.state <> 'acknowledged'",
              "OR OLD.state = 'delivered'"), True),
        ("0003 acknowledged DELETE inside retention rejected",
         once("                < head_retention",
              "                < 0"), True),
        ("0003 wipe counted against the ceiling rejected",
         once("        IF NEW.kind <> 'wipe_vault' THEN",
              "        IF NEW.kind IS NOT NULL THEN"), True),
        ("0003 non-wipe exempt from the ceiling rejected",
         once("                    AND kind <> 'wipe_vault';",
              "                    AND kind = 'wipe_vault';"), True),
        ("0003 source/cause outside the matrix rejected",
         once("            AND source = 'space_config'\n"
              "            AND cause_code = 'cache_disabled'",
              "            AND source = 'lifecycle'\n"
              "            AND cause_code = 'cache_disabled'"),
         True),
        ("0003 scope nullability widened rejected",
         once("            kind = 'wipe_vault'\n"
              "            AND space_id IS NULL\n"
              "            AND item_id IS NULL\n"
              "        )\n"
              "        OR (\n"
              "            kind = 'clear_space_cache'",
              "            kind = 'wipe_vault'\n"
              "            AND item_id IS NULL\n"
              "        )\n"
              "        OR (\n"
              "            kind = 'clear_space_cache'"),
         True),
        ("0003 composite device FK retargeted rejected",
         once("        REFERENCES app.account_devices "
              "(account_id, device_id)",
              "        REFERENCES app.accounts "
              "(account_id, device_id)"), True),
        ("0003 composite device FK dropped rejected",
         once("    CONSTRAINT fk_account_device_directive_entries_device\n"
              "        FOREIGN KEY (account_id, device_id)\n"
              "        REFERENCES app.account_devices "
              "(account_id, device_id)\n"
              "        ON DELETE RESTRICT ON UPDATE NO ACTION,\n",
              ""), True),
        ("0003 source-tuple NULLS NOT DISTINCT dropped rejected",
         once("        kind, space_id, item_id\n"
              "    ) NULLS NOT DISTINCT;",
              "        kind, space_id, item_id\n"
              "    );"), True),
        ("0003 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0003 policy mutation allowed rejected",
         once("            OR NEW.max_tracked_entries "
              "<> OLD.max_tracked_entries\n", ""), True),
        ("0003 genesis sequence nonzero allowed rejected",
         once("OR NEW.last_sequence <> 0",
              "OR NEW.last_sequence < 0"), True),
        ("0003 last-operation matrix widened rejected",
         once("                        AND last_operation_device_id "
              "IS NULL\n"
              "                        AND "
              "last_operation_directive_id IS NULL\n",
              "                        AND last_operation_device_id "
              "IS NULL\n"), True),
        ("0003 deliver delivered-total precondition "
         "equality loosened rejected",
         once("                OR NEW.last_operation_delivered_total"
              "::numeric\n"
              "                    IS DISTINCT FROM "
              "expected_delivered_total",
              "                OR NEW.last_operation_delivered_total"
              "::numeric\n"
              "                    > expected_delivered_total"),
         True),
        ("0003 previous deliver bundle delivered-total "
         "equality loosened rejected",
         once("                    ) IS DISTINCT FROM\n"
              "                        "
              "OLD.last_operation_delivered_total::numeric",
              "                    ) >\n"
              "                        "
              "OLD.last_operation_delivered_total::numeric"),
         True),
        ("0003 validator deliver delivered-total "
         "equality loosened rejected",
         once("            ) IS DISTINCT FROM "
              "head_delivered_total::numeric",
              "            ) > head_delivered_total::numeric"),
         True),
        ("0003 deliver delivered-total NOT NULL dropped "
         "rejected",
         once("                        AND "
              "last_operation_delivered_total IS NOT NULL\n"
              "                        AND "
              "last_operation_delivered_total >= 1",
              "                        AND "
              "last_operation_delivered_total >= 1"), True),
        ("0003 non-deliver delivered-total nullability "
         "widened rejected",
         once("                        AND purged_count\n"
              "                            "
              ">= last_operation_purged_count\n"
              "                        AND "
              "last_operation_delivered_total IS NULL",
              "                        AND purged_count\n"
              "                            "
              ">= last_operation_purged_count"), True),
        ("0003 delivery stamp column dropped rejected",
         once("    last_delivered_generation bigint,\n", ""), True),
        ("0003 delivery matrix stamp nullability widened rejected",
         once("                AND last_delivered_generation IS NULL\n"
              "                AND acknowledged_at IS NULL",
              "                AND acknowledged_at IS NULL"), True),
        ("0003 entry born with delivery stamp allowed rejected",
         once("            OR NEW.last_delivered_generation "
              "IS NOT NULL\n", ""), True),
        ("0003 deliver guard old-stamp check dropped rejected",
         once("                OR OLD.last_delivered_generation\n"
              "                    IS NOT DISTINCT FROM "
              "head_generation\n", ""), True),
        ("0003 deliver guard stamp assignment loosened rejected",
         once("                OR NEW.last_delivered_generation\n"
              "                    IS DISTINCT FROM "
              "head_generation\n", ""), True),
        ("0003 acknowledge stamp change allowed rejected",
         once("                OR NEW.last_delivered_generation\n"
              "                    IS DISTINCT FROM "
              "OLD.last_delivered_generation\n", ""), True),
        ("0003 previous deliver bundle stamp check loosened "
         "rejected",
         once("                                OR "
              "last_delivered_generation\n"
              "                                    "
              "IS DISTINCT FROM OLD.generation)\n",
              "                                )\n"), True),
        ("0003 validator deliver stamp check loosened rejected",
         once("                        OR last_delivered_generation\n"
              "                            IS DISTINCT FROM "
              "head_generation)\n",
              "                        )\n"), True),
        ("0003 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0003 backdating window widened rejected",
         once("OR NEW.enqueued_at\n"
              "                < clock_timestamp() "
              "- interval '300 seconds'",
              "OR NEW.enqueued_at\n"
              "                < clock_timestamp() "
              "- interval '86400 seconds'"), True),
        ("0003 email column rejected",
         once("    state text NOT NULL,\n",
              "    state text NOT NULL,\n    email text,\n"), True),
        ("0003 token column rejected",
         once("    state text NOT NULL,\n",
              "    state text NOT NULL,\n    token text,\n"), True),
        ("0003 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_device_directive_entries "
              "ADD COLUMN extra_col text;\n\nCOMMIT;"), True),
        ("0003 quoted mixed-case identifier rejected",
         once("    state text NOT NULL,\n",
              '    "State" text NOT NULL,\n'), True),
        ("0003 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name digest wipe\n"
              "\nCOMMIT;"), False),
        ("0003 reformat-only accepted",
         once("CREATE TABLE app.account_device_directive_entries (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_device_directive_entries" (\n'
              '        "account_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0003 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0003 ")
    _assert_fixtures_mutated(sql, fixtures, "0003 ")
    return fixtures


EXPECTED_COLUMNS_0004 = {'account_audit_log_entries': [('account_id', 'uuid', True),
                               ('sequence', 'bigint', True),
                               ('source_kind', 'text', True),
                               ('source_operation_id', 'uuid', True),
                               ('kind', 'text', True),
                               ('enrollment_method', 'text', False),
                               ('was_primary', 'boolean', False),
                               ('transfer_path', 'text', False),
                               ('cancellation_channel', 'text', False),
                               ('transfer_channel', 'text', False),
                               ('failure_cause', 'text', False),
                               ('actor_kind', 'text', True),
                               ('actor_device_id', 'uuid', False),
                               ('subject_kind', 'text', True),
                               ('subject_id', 'uuid', False),
                               ('occurred_at', 'timestamptz', True)],
 'account_audit_logs': [('account_id', 'uuid', True),
                        ('phase', 'text', True),
                        ('max_tracked_entries', 'bigint', True),
                        ('retention_seconds', 'bigint', True),
                        ('generation', 'bigint', True),
                        ('first_sequence', 'bigint', True),
                        ('last_sequence', 'bigint', True),
                        ('purged_count', 'bigint', True),
                        ('created_at', 'timestamptz', True),
                        ('last_occurred_at', 'timestamptz', True),
                        ('last_operation_kind', 'text', True),
                        ('last_operation_id', 'uuid', True),
                        ('last_operation_recorded_at',
                         'timestamptz',
                         True),
                        ('last_operation_source_kind', 'text', False),
                        ('last_operation_entry_kind', 'text', False),
                        ('last_operation_enrollment_method',
                         'text',
                         False),
                        ('last_operation_was_primary',
                         'boolean',
                         False),
                        ('last_operation_transfer_path', 'text', False),
                        ('last_operation_cancellation_channel',
                         'text',
                         False),
                        ('last_operation_transfer_channel',
                         'text',
                         False),
                        ('last_operation_failure_cause', 'text', False),
                        ('last_operation_actor_kind', 'text', False),
                        ('last_operation_actor_device_id',
                         'uuid',
                         False),
                        ('last_operation_subject_kind', 'text', False),
                        ('last_operation_subject_id', 'uuid', False),
                        ('last_operation_sequence', 'bigint', False),
                        ('last_operation_purged_count',
                         'bigint',
                         False),
                        ('last_operation_through_sequence',
                         'bigint',
                         False)]}
EXPECTED_CONSTRAINTS_0004 = {'account_audit_log_entries': ['pk_account_audit_log_entries',
                               'uq_account_audit_log_entries_source_operation',
                               'fk_account_audit_log_entries_log',
                               'fk_account_audit_log_entries_actor_device',
                               'ck_account_audit_log_entries_ids_not_nil',
                               'ck_account_audit_log_entries_sequence',
                               'ck_account_audit_log_entries_source_kind',
                               'ck_account_audit_log_entries_kind',
                               'ck_account_audit_log_entries_enrollment',
                               'ck_account_audit_log_entries_transfer_path',
                               'ck_account_audit_log_entries_cancellation',
                               'ck_account_audit_log_entries_transfer_channel',
                               'ck_account_audit_log_entries_failure_cause',
                               'ck_account_audit_log_entries_actor_kind',
                               'ck_account_audit_log_entries_subject_kind',
                               'ck_account_audit_log_entries_sub_axes',
                               'ck_account_audit_log_entries_subject_id',
                               'ck_account_audit_log_entries_ids_distinct',
                               'ck_account_audit_log_entries_genesis_sequence',
                               'ck_account_audit_log_entries_axes_matrix'],
 'account_audit_logs': ['pk_account_audit_logs',
                        'fk_account_audit_logs_account',
                        'ck_account_audit_logs_ids_not_nil',
                        'ck_account_audit_logs_phase',
                        'ck_account_audit_logs_policy',
                        'ck_account_audit_logs_generation',
                        'ck_account_audit_logs_sequences',
                        'ck_account_audit_logs_last_occurred',
                        'ck_account_audit_logs_phase_emptiness',
                        'ck_account_audit_logs_operation_kind',
                        'ck_account_audit_logs_operation_ids_distinct',
                        'ck_account_audit_logs_operation_source_kind',
                        'ck_account_audit_logs_operation_entry_kind',
                        'ck_account_audit_logs_operation_enrollment',
                        'ck_account_audit_logs_operation_transfer_path',
                        'ck_account_audit_logs_operation_cancellation',
                        'ck_account_audit_logs_operation_transfer_channel',
                        'ck_account_audit_logs_operation_failure_cause',
                        'ck_account_audit_logs_operation_actor_kind',
                        'ck_account_audit_logs_operation_subject_kind',
                        'ck_account_audit_logs_operation_sub_axes',
                        'ck_account_audit_logs_operation_matrix']}
EXPECTED_TABLES_0004 = set(EXPECTED_COLUMNS_0004)
EXPECTED_INDEXES_0004 = set(['ix_account_audit_log_entries_actor_device',
 'ix_account_audit_log_entries_subject_device',
 'uq_account_audit_log_entries_account_closed',
 'uq_account_audit_log_entries_deletion_finished'])
EXPECTED_FUNCTIONS_0004 = ['guard_account_audit_logs',
 'guard_account_audit_log_entries',
 'validate_account_audit_log']
EXPECTED_TRIGGERS_0004 = {'trg_account_audit_log_entries_guard': (False,
                                         'BEFORE INSERT OR UPDATE OR '
                                         'DELETE',
                                         'account_audit_log_entries',
                                         False,
                                         'guard_account_audit_log_entries'),
 'trg_account_audit_log_entries_valid': (True,
                                         'AFTER INSERT OR UPDATE OR '
                                         'DELETE',
                                         'account_audit_log_entries',
                                         True,
                                         'validate_account_audit_log'),
 'trg_account_audit_logs_guard': (False,
                                  'BEFORE INSERT OR UPDATE OR DELETE',
                                  'account_audit_logs',
                                  False,
                                  'guard_account_audit_logs'),
 'trg_account_audit_logs_valid': (True,
                                  'AFTER INSERT OR UPDATE',
                                  'account_audit_logs',
                                  True,
                                  'validate_account_audit_log')}
EXPECTED_HASHES_0004 = {'constraint:account_audit_log_entries.ck_account_audit_log_entries_actor_kind': '820f54f87b8993d7',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_axes_matrix': '7ed7eb1f08c090e6',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_cancellation': 'bd96230951edc128',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_enrollment': '4896ee27f7132043',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_failure_cause': 'f7348d52cd5008b8',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_genesis_sequence': 'aa3a9493662961e4',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_ids_distinct': '9a8c890e5c0c135c',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_ids_not_nil': 'f77c92ef0e3c9ba5',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_kind': 'bb4de3145980fe05',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_sequence': '45da4cc79f7a1dce',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_source_kind': '2fc5e6e7aae994a3',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_sub_axes': 'c694d3fbd2a5067a',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_subject_id': '65e26ecae227f968',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_subject_kind': '338be1f7914e6d62',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_transfer_channel': '78eee92936092371',
 'constraint:account_audit_log_entries.ck_account_audit_log_entries_transfer_path': '42ddc89c5f0c5a3b',
 'constraint:account_audit_log_entries.fk_account_audit_log_entries_actor_device': 'dad157474ac49c0e',
 'constraint:account_audit_log_entries.fk_account_audit_log_entries_log': '1c2b68dab52f44d8',
 'constraint:account_audit_log_entries.pk_account_audit_log_entries': '626a91723a03906d',
 'constraint:account_audit_log_entries.uq_account_audit_log_entries_source_operation': '02e1422723152a3e',
 'constraint:account_audit_logs.ck_account_audit_logs_generation': '07d555ce2b13d275',
 'constraint:account_audit_logs.ck_account_audit_logs_ids_not_nil': '32c68c9c44358e2a',
 'constraint:account_audit_logs.ck_account_audit_logs_last_occurred': '76dfc59dd36488a8',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_actor_kind': 'cbe1b84619d31f8b',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_cancellation': 'c2175e7326f5c527',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_enrollment': '88ee9dff02df43ab',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_entry_kind': 'dded6bf5867abb09',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_failure_cause': 'c05aeede635b3002',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_ids_distinct': '5c10e3d088be3d90',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_kind': 'de30c73932519bac',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_matrix': 'eae637ac48f76112',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_source_kind': 'e92a223c0b9228c3',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_sub_axes': '6ef157227a1072d6',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_subject_kind': 'c03dd6d92a53af02',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_transfer_channel': '0df770a7e88efff9',
 'constraint:account_audit_logs.ck_account_audit_logs_operation_transfer_path': '2888e148e76edc76',
 'constraint:account_audit_logs.ck_account_audit_logs_phase': '7c4dab7984ca0a54',
 'constraint:account_audit_logs.ck_account_audit_logs_phase_emptiness': 'ed015285b5f958ac',
 'constraint:account_audit_logs.ck_account_audit_logs_policy': '678ee3871e5ca2fd',
 'constraint:account_audit_logs.ck_account_audit_logs_sequences': '03823320d6b32a92',
 'constraint:account_audit_logs.fk_account_audit_logs_account': '09de29a45a371dbe',
 'constraint:account_audit_logs.pk_account_audit_logs': '6b7028c80fd50e27',
 'function-body:guard_account_audit_log_entries': '4b0176396b33b8d1',
 'function-body:guard_account_audit_logs': 'd7fa654e53464da6',
 'function-body:validate_account_audit_log': '40ee8b0f1e15b548',
 'function:guard_account_audit_log_entries': '6544dfaa570a9d0e',
 'function:guard_account_audit_logs': '351926bdb922b7c9',
 'function:validate_account_audit_log': '1ce59354e1fda8f9',
 'index:ix_account_audit_log_entries_actor_device': 'edddd7a310c53e06',
 'index:ix_account_audit_log_entries_subject_device': '3a19ccb9862df663',
 'index:uq_account_audit_log_entries_account_closed': '70d9fee3859d6240',
 'index:uq_account_audit_log_entries_deletion_finished': '1d3d630d9f9e2eea',
 'migration:normalized': '2ccb50424dcdd176',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_audit_log_entries': 'da130703a4916adb',
 'table:account_audit_logs': '450f797220f90f4e',
 'trigger:trg_account_audit_log_entries_guard': '0fa30019d45933eb',
 'trigger:trg_account_audit_log_entries_valid': 'be360d23673207cd',
 'trigger:trg_account_audit_logs_guard': '1258674a820c01ff',
 'trigger:trg_account_audit_logs_valid': 'efb7da8eef4496e2'}
EXPECTED_KINDS_0004 = [
    "begin", "table", "table", "index", "index", "index", "index",
    "function", "trigger", "function", "trigger", "function",
    "trigger", "trigger", "commit",
]
EXPECTED_RETURN_COUNTS_0004 = {
    "guard_account_audit_logs": 1,
    # The entry guard returns OLD on the lawful purge DELETE and
    # NEW otherwise: exactly two RETURNs, the early one frozen
    # to the DELETE branch below.
    "guard_account_audit_log_entries": 2,
    "validate_account_audit_log": 1,
}
# Slice 0004 forbids the 0001 list (including "alter": this slice
# alters nothing) plus the content, credential and profile axes
# this slice must never grow columns for. Kind and source codes
# survive only as string literals, which the scan blanks.
FORBIDDEN_WORDS_0004 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest",
]
MARKERS_0004 = [
    ("AA-B1 genesis head generation 2", "NEW.generation <> 2", 1),
    ("AA-B1 genesis instant equals account creation instant",
     "account_created IS DISTINCT FROM NEW.created_at", 1),
    ("AA-B1 CAS head exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("AA-B1 policy immutable ceiling",
     "NEW.max_tracked_entries <> OLD.max_tracked_entries", 1),
    ("AA-B1 policy immutable retention",
     "NEW.retention_seconds <> OLD.retention_seconds", 1),
    ("AA-B1 append issues exactly one sequence",
     "NEW.last_sequence <> OLD.last_sequence + 1", 1),
    ("AA-B1 purge adds exactly its recorded count",
     "NEW.purged_count <> OLD.purged_count "
     "+ NEW.last_operation_purged_count", 1),
    ("AA-B1 closed to finished only on deletion task finished",
     "OLD.phase = 'closed'", 1),
    ("AA-B1 emptied closed or finished log becomes deleted",
     "NEW.phase = 'deleted'", 1),
    ("AA-B1 previous bundle count equation",
     "entry_total + OLD.purged_count <> OLD.last_sequence", 1),
    ("AA-B1 operation identifier never reuses fingerprint",
     "NEW.last_operation_id = OLD.last_operation_id", 1),
    ("AA-B1 ordinary kind at ceiling rejected at record time",
     "tracked_before >= OLD.max_tracked_entries)", 1),
    ("AA-B1 closing kinds exempt from ceiling unconditionally, "
     "no max-plus-two cap at head",
     "tracked_before >= OLD.max_tracked_entries + 2", 0),
    ("AA-B1 purge eligible count exact precondition",
     "IS DISTINCT FROM NEW.last_operation_purged_count", 1),
    ("AA-B1 head, entry and validator DELETE branches",
     "TG_OP = 'DELETE'", 3),
    ("AA-B2 entry insert matches recorded append",
     "head_kind IS DISTINCT FROM 'append'", 1),
    ("AA-B2 device subject existence checked",
     "device_id = NEW.subject_id", 1),
    ("AA-B2 ordinary kind at ceiling rejected at insert",
     "tracked_total >= head_max_tracked)", 1),
    ("AA-B2 closing kinds exempt from ceiling unconditionally, "
     "no max-plus-two cap at insert",
     "tracked_total >= head_max_tracked + 2", 0),
    ("AA-B3 entry DELETE only under a recorded purge",
     "head_kind IS DISTINCT FROM 'purge'", 1),
    ("AA-B3 entry DELETE only past retention, validator "
     "boundary twice",
     "< head_retention", 3),
    ("AA-B4 first sequence is purged total plus one",
     "first_sequence = purged_count + 1", 1),
    ("AA-B4 genesis kind exactly at sequence 1",
     "(kind = 'account_created') = (sequence = 1)", 1),
    ("AA-B4 subject identifier null exactly for none subject",
     "(subject_kind = 'none') = (subject_id IS NULL)", 1),
    ("AA-B4 phase set closed",
     "phase IN ('open', 'closed', 'finished', 'deleted')", 1),
    ("AA-B4 purge count axis NOT NULL in matrix",
     "last_operation_purged_count IS NOT NULL", 1),
    ("AA-B4 purge through axis NOT NULL in matrix",
     "last_operation_through_sequence IS NOT NULL", 1),
    ("AA-B4 actor device NOT NULL axes in matrices",
     "actor_device_id IS NOT NULL", 11),
    ("AA-B4 subject identifier NOT NULL axes in matrix",
     "subject_id IS NOT NULL", 7),
    ("AA-B5 validator count equation",
     "entry_total + head_purged_count <> head_last_sequence", 1),
    ("AA-B5 validator generation floor",
     "head_generation < head_last_sequence + 1", 1),
    ("AA-B5 validator generation ceiling",
     "head_last_sequence + 1 + head_purged_count", 1),
    ("AA-B5 validator has no phase ceiling, so a narrowed "
     "policy cannot brick gradual purge",
     "entry_total > head_max_tracked", 0),
    ("AA-B5 validator occurrence instants never decrease",
     "later.occurred_at < earlier.occurred_at", 1),
    ("AA-B5 validator purge writes from generation",
     "purge_writes := head_generation - 1 - head_last_sequence",
     1),
    ("AA-B6 supplied instants bounded ahead of database clock",
     "clock_timestamp() + interval '60 seconds'", 3),
    ("AA-B6 supplied instants bounded behind database clock",
     "clock_timestamp() - interval '300 seconds'", 3),
    ("retention expiry epoch comparisons at six lock points",
     "EXTRACT(EPOCH FROM (", 6),
    ("fingerprint axis exact matching is null-safe",
     "IS NOT DISTINCT FROM", 16),
    ("head row lock in entry guard delete and insert",
     "FOR UPDATE", 2),
]
BOUND_MARKERS_0004 = [
    ("tracked-entry ceiling 50000",
     "max_tracked_entries BETWEEN 1 AND 50000", 1),
    ("retention ceiling 31536000, no default",
     "retention_seconds BETWEEN 1 AND 31536000", 1),
    ("generation range 2 to 1000000000",
     "generation BETWEEN 2 AND 1000000000", 1),
    ("entry sequence ceiling 1000000000",
     r"\bsequence BETWEEN 1 AND 1000000000", 1),
    ("head last sequence range",
     "last_sequence BETWEEN 1 AND 1000000000", 1),
    ("clock future bound 60s at three points",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 3),
    ("clock backdating bound 300s at three points",
     r"clock_timestamp\(\) - interval '300 seconds'", 3),
    ("nil uuid literal", "00000000-0000-0000-0000-000000000000", 8),
    ("genesis kind code occurrences",
     "'account_created'", 6),
    ("longest email-change kind code in both enums and matrix",
     "'pending_change_initiated_without_old_email_access'", 3),
    ("account_closed kind code occurrences",
     "'account_closed'", 13),
    ("deletion_task_finished kind code occurrences",
     "'deletion_task_finished'", 14),
]


def validate_0004(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0004."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0004 no ALTER in slice 0004 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0004 ")
    check("after slice 0001" in lower and "after slice 0002" in lower,
          "0004 header states the slice 0001 and 0002 dependencies")
    _check_guard_markers(
        check, sql, "0004",
        ("AA-B1", "AA-B2", "AA-B3", "AA-B4", "AA-B5",
         "AA-B6"))

    check(kinds == EXPECTED_KINDS_0004,
          f"0004 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0004, "0004 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0004, EXPECTED_COLUMNS_0004,
        EXPECTED_CONSTRAINTS_0004, "0004 ",
        f"0004 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0004 has no updated_at column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0004,
          f"0004 index set exact (found {sorted(indexes)})")
    for label, pattern in [
        ("0004 account_closed partial unique index predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_account_audit_log_entries_account_closed "
         r"ON app\.account_audit_log_entries \(account_id\) "
         r"WHERE kind = 'account_closed';"),
        ("0004 deletion_task_finished partial unique index "
         "predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_account_audit_log_entries_deletion_finished "
         r"ON app\.account_audit_log_entries \(account_id\) "
         r"WHERE kind = 'deletion_task_finished';"),
        ("0004 actor device partial index predicate",
         r"CREATE INDEX ix_account_audit_log_entries_actor_device "
         r"ON app\.account_audit_log_entries "
         r"\(account_id, actor_device_id\) "
         r"WHERE actor_device_id IS NOT NULL;"),
        ("0004 subject device partial index predicate",
         r"CREATE INDEX ix_account_audit_log_entries_subject_device "
         r"ON app\.account_audit_log_entries "
         r"\(account_id, subject_id\) "
         r"WHERE subject_kind = 'device';"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0004,
        "0004 ", "0004 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0004", 16)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0004, "0004 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0004 deferred: 2 bundle-validator constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0004,
        EXPECTED_RETURN_COUNTS_0004, len(EXPECTED_TRIGGERS_0004),
        "0004 ", "0004 EXECUTE only as trigger EXECUTE FUNCTION",
        early_return_function="guard_account_audit_log_entries",
        early_return_marker="return old;",
        early_label_suffix=" beyond the purge DELETE return")

    _check_markers(check, flat, MARKERS_0004, BOUND_MARKERS_0004,
                   "0004 ")

    _check_references_and_instants(check, scan, "0004 ",
                                   expected_references=3)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0004, "0004 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0004, EXPECTED_INDEXES_0004,
        EXPECTED_TRIGGERS_0004, EXPECTED_TABLES_0004,
        EXPECTED_FUNCTIONS_0004,
        "0004 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0004 identifiers fit the 63-byte PostgreSQL limit", "0004 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0004, "0004 ",
                   "0004 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0004(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0004."""
    once = _fixture_once(sql, "0004 ")

    fixtures = [
        ("0004 tracked-entry ceiling 50000 widened rejected",
         once("max_tracked_entries BETWEEN 1 AND 50000",
              "max_tracked_entries BETWEEN 1 AND 500000"), True),
        ("0004 retention ceiling 31536000 widened rejected",
         once("retention_seconds BETWEEN 1 AND 31536000",
              "retention_seconds BETWEEN 1 AND 315360000"), True),
        ("0004 genesis generation 1 allowed rejected",
         once("IF NEW.generation <> 2",
              "IF NEW.generation <> 1"), True),
        ("0004 account_created outside sequence 1 allowed "
         "rejected",
         once("(kind = 'account_created') = (sequence = 1)",
              "(kind = 'account_created') = (sequence >= 1)"),
         True),
        ("0004 append from finished allowed rejected",
         once("                        OR (OLD.phase = 'closed'\n"
              "                            AND NEW.phase = 'finished'",
              "                        OR (OLD.phase IN "
              "('closed', 'finished')\n"
              "                            AND NEW.phase = 'finished'"),
         True),
        ("0004 purge on deleted allowed rejected",
         once("                            AND OLD.phase <> 'deleted')",
              "                            AND OLD.phase IS NOT NULL)"),
         True),
        ("0004 ordinary kind ceiling loosened at head rejected",
         once("AND tracked_before >= OLD.max_tracked_entries)",
              "AND tracked_before > OLD.max_tracked_entries)"),
         True),
        ("0004 closing kind max-plus-two cap re-added at insert "
         "rejected",
         once("        IF (NEW.kind NOT IN (\n"
              "                    'account_closed', "
              "'deletion_task_finished'\n"
              "                )\n"
              "                AND tracked_total "
              ">= head_max_tracked)\n",
              "        IF (NEW.kind NOT IN (\n"
              "                    'account_closed', "
              "'deletion_task_finished'\n"
              "                )\n"
              "                AND tracked_total "
              ">= head_max_tracked)\n"
              "            OR (NEW.kind IN (\n"
              "                    'account_closed', "
              "'deletion_task_finished'\n"
              "                )\n"
              "                AND tracked_total "
              ">= head_max_tracked + 2)\n"),
         True),
        ("0004 ordinary kind ceiling loosened at insert "
         "rejected",
         once("AND tracked_total >= head_max_tracked)",
              "AND tracked_total > head_max_tracked)"), True),
        ("0004 closing kind max-plus-two cap re-added at head "
         "rejected",
         once("                AND tracked_before "
              ">= OLD.max_tracked_entries)\n",
              "                AND tracked_before "
              ">= OLD.max_tracked_entries)\n"
              "            OR (NEW.last_operation_kind = 'append'\n"
              "                AND NEW.last_operation_entry_kind "
              "IN (\n"
              "                        'account_closed',\n"
              "                        'deletion_task_finished'\n"
              "                    )\n"
              "                AND tracked_before "
              ">= OLD.max_tracked_entries + 2)\n"),
         True),
        ("0004 validator phase ceiling re-added rejected",
         once("        OR (head_phase = 'deleted'\n",
              "        OR (head_phase = 'open'\n"
              "            AND entry_total > head_max_tracked)\n"
              "        OR (head_phase = 'deleted'\n"), True),
        ("0004 source operation unique dropped rejected",
         once("    CONSTRAINT "
              "uq_account_audit_log_entries_source_operation\n"
              "        UNIQUE (account_id, source_operation_id),\n",
              ""), True),
        ("0004 account_closed partial unique predicate dropped "
         "rejected",
         once("    WHERE kind = 'account_closed';", ";"), True),
        ("0004 actor matrix system device allowed rejected",
         once("                        AND actor_kind = 'system' "
              "AND actor_device_id IS NULL)))",
              "                        AND actor_kind = 'system')))"),
         True),
        ("0004 subject none carrying identifier allowed rejected",
         once("        (subject_kind = 'none') "
              "= (subject_id IS NULL)",
              "        subject_kind IS NOT NULL"), True),
        ("0004 stale sub-axis allowed rejected",
         once("        (enrollment_method IS NOT NULL)\n"
              "            = (kind = 'device_enrolled')\n"
              "        AND (was_primary IS NOT NULL)",
              "        (was_primary IS NOT NULL)"), True),
        ("0004 entry DELETE inside retention rejected",
         once("            OR EXTRACT(EPOCH FROM "
              "(head_recorded - OLD.occurred_at))\n"
              "                < head_retention",
              "            OR EXTRACT(EPOCH FROM "
              "(head_recorded - OLD.occurred_at))\n"
              "                < 0"), True),
        ("0004 purge count equality loosened rejected",
         once("            IF eligible_total\n"
              "                    IS DISTINCT FROM "
              "NEW.last_operation_purged_count",
              "            IF eligible_total\n"
              "                    < "
              "NEW.last_operation_purged_count"), True),
        ("0004 entry UPDATE allowed rejected",
         once("    ELSIF TG_OP = 'UPDATE' THEN\n"
              "        -- Entries are immutable: no axis of a "
              "recorded audit\n"
              "        -- event ever changes, in any phase.\n"
              "        PERFORM app.guard_fail();",
              "    ELSIF TG_OP = 'UPDATE' THEN\n"
              "        -- Entries are immutable: no axis of a "
              "recorded audit\n"
              "        -- event ever changes, in any phase."),
         True),
        ("0004 head DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();\n"
              "    ELSIF TG_OP = 'INSERT' THEN",
              "    IF TG_OP = 'DELETE' THEN\n"
              "    ELSIF TG_OP = 'INSERT' THEN"), True),
        ("0004 policy mutation allowed rejected",
         once("            OR NEW.max_tracked_entries "
              "<> OLD.max_tracked_entries\n", ""), True),
        ("0004 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0004 first sequence equation loosened rejected",
         once("AND first_sequence = purged_count + 1",
              "AND first_sequence >= purged_count + 1"), True),
        ("0004 previous bundle count equation loosened rejected",
         once("        IF entry_total + OLD.purged_count "
              "<> OLD.last_sequence",
              "        IF entry_total + OLD.purged_count "
              "< OLD.last_sequence"), True),
        ("0004 device subject existence check dropped rejected",
         once("        IF NEW.subject_kind = 'device'\n"
              "            AND NOT EXISTS (\n"
              "                SELECT 1 FROM app.account_devices\n"
              "                WHERE account_id = NEW.account_id\n"
              "                    AND device_id = NEW.subject_id\n"
              "            )\n"
              "        THEN\n"
              "            PERFORM app.guard_fail();\n"
              "        END IF;\n",
              ""), True),
        ("0004 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0004 backdating window widened rejected",
         once("            OR NEW.occurred_at\n"
              "                < clock_timestamp() "
              "- interval '300 seconds'",
              "            OR NEW.occurred_at\n"
              "                < clock_timestamp() "
              "- interval '86400 seconds'"), True),
        ("0004 email column rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              "    occurred_at timestamptz NOT NULL,\n"
              "    email text,\n"), True),
        ("0004 token column rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              "    occurred_at timestamptz NOT NULL,\n"
              "    token text,\n"), True),
        ("0004 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_audit_log_entries "
              "ADD COLUMN extra_col text;\n\nCOMMIT;"), True),
        ("0004 quoted mixed-case identifier rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              '    "Occurred_At" timestamptz NOT NULL,\n'), True),
        ("0004 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name digest assertion\n"
              "\nCOMMIT;"), False),
        ("0004 reformat-only accepted",
         once("CREATE TABLE app.account_audit_log_entries (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_audit_log_entries" (\n'
              '        "account_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0004 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0004 ")
    _assert_fixtures_mutated(sql, fixtures, "0004 ")
    return fixtures


# ---------------------------------------------------------------------
# Slice 0005 (space audit log). Same machinery as the earlier
# slices, its own frozen inventories and hashes, and no ALTER
# at all: the slice only adds its two tables, indexes, guard
# functions and triggers on top of slice 0001.
# ---------------------------------------------------------------------
EXPECTED_COLUMNS_0005 = {'space_audit_log_entries': [('space_id', 'uuid', True),
                             ('sequence', 'bigint', True),
                             ('source_kind', 'text', True),
                             ('source_operation_id', 'uuid', True),
                             ('kind', 'text', True),
                             ('changed_fields_bits', 'bigint', False),
                             ('migration_mode', 'text', False),
                             ('failure_cause', 'text', False),
                             ('authorization_lost_side', 'text', False),
                             ('aborter', 'text', False),
                             ('cleanup_kind', 'text', False),
                             ('actor_kind', 'text', True),
                             ('actor_account_id', 'uuid', False),
                             ('item_id', 'uuid', False),
                             ('recovery_deadline', 'timestamptz', False),
                             ('occurred_at', 'timestamptz', True)],
 'space_audit_logs': [('space_id', 'uuid', True),
                      ('phase', 'text', True),
                      ('max_tracked_entries', 'bigint', True),
                      ('generation', 'bigint', True),
                      ('first_sequence', 'bigint', True),
                      ('last_sequence', 'bigint', True),
                      ('purged_count', 'bigint', True),
                      ('created_at', 'timestamptz', True),
                      ('last_occurred_at', 'timestamptz', True),
                      ('last_operation_kind', 'text', True),
                      ('last_operation_id', 'uuid', True),
                      ('last_operation_recorded_at', 'timestamptz', True),
                      ('last_operation_source_kind', 'text', False),
                      ('last_operation_entry_kind', 'text', False),
                      ('last_operation_changed_fields_bits', 'bigint', False),
                      ('last_operation_migration_mode', 'text', False),
                      ('last_operation_failure_cause', 'text', False),
                      ('last_operation_authorization_lost_side',
                       'text',
                       False),
                      ('last_operation_aborter', 'text', False),
                      ('last_operation_cleanup_kind', 'text', False),
                      ('last_operation_actor_kind', 'text', False),
                      ('last_operation_actor_account_id', 'uuid', False),
                      ('last_operation_item_id', 'uuid', False),
                      ('last_operation_recovery_deadline',
                       'timestamptz',
                       False),
                      ('last_operation_sequence', 'bigint', False),
                      ('last_operation_purged_count', 'bigint', False),
                      ('last_operation_through_sequence', 'bigint', False),
                      ('last_operation_entry_count', 'bigint', False)]}
EXPECTED_CONSTRAINTS_0005 = {'space_audit_log_entries': ['pk_space_audit_log_entries',
                             'uq_space_audit_log_entries_source_operation',
                             'fk_space_audit_log_entries_log',
                             'fk_space_audit_log_entries_actor_account',
                             'ck_space_audit_log_entries_ids_not_nil',
                             'ck_space_audit_log_entries_sequence',
                             'ck_space_audit_log_entries_source_kind',
                             'ck_space_audit_log_entries_kind',
                             'ck_space_audit_log_entries_changed_fields',
                             'ck_space_audit_log_entries_migration_mode',
                             'ck_space_audit_log_entries_failure_cause',
                             'ck_space_audit_log_entries_auth_lost_side',
                             'ck_space_audit_log_entries_aborter',
                             'ck_space_audit_log_entries_cleanup_kind',
                             'ck_space_audit_log_entries_actor_kind',
                             'ck_space_audit_log_entries_whole_seconds',
                             'ck_space_audit_log_entries_sub_axes',
                             'ck_space_audit_log_entries_ids_distinct',
                             'ck_space_audit_log_entries_genesis_sequence',
                             'ck_space_audit_log_entries_axes_matrix'],
 'space_audit_logs': ['pk_space_audit_logs',
                      'fk_space_audit_logs_space',
                      'fk_space_audit_logs_actor_account',
                      'ck_space_audit_logs_ids_not_nil',
                      'ck_space_audit_logs_phase',
                      'ck_space_audit_logs_policy',
                      'ck_space_audit_logs_generation',
                      'ck_space_audit_logs_sequences',
                      'ck_space_audit_logs_last_occurred',
                      'ck_space_audit_logs_whole_seconds',
                      'ck_space_audit_logs_phase_emptiness',
                      'ck_space_audit_logs_operation_kind',
                      'ck_space_audit_logs_operation_ids_distinct',
                      'ck_space_audit_logs_operation_source_kind',
                      'ck_space_audit_logs_operation_entry_kind',
                      'ck_space_audit_logs_operation_changed_fields',
                      'ck_space_audit_logs_operation_migration_mode',
                      'ck_space_audit_logs_operation_failure_cause',
                      'ck_space_audit_logs_operation_auth_lost_side',
                      'ck_space_audit_logs_operation_aborter',
                      'ck_space_audit_logs_operation_cleanup_kind',
                      'ck_space_audit_logs_operation_actor_kind',
                      'ck_space_audit_logs_operation_sub_axes',
                      'ck_space_audit_logs_operation_matrix']}
EXPECTED_TABLES_0005 = set(EXPECTED_COLUMNS_0005)
EXPECTED_INDEXES_0005 = {'ix_space_audit_log_entries_item', 'ix_space_audit_log_entries_actor_account'}
EXPECTED_FUNCTIONS_0005 = ['guard_space_audit_logs',
 'guard_space_audit_log_entries',
 'validate_space_audit_log']
EXPECTED_TRIGGERS_0005 = {'trg_space_audit_log_entries_guard': (False,
                                       'BEFORE INSERT OR UPDATE OR DELETE',
                                       'space_audit_log_entries',
                                       False,
                                       'guard_space_audit_log_entries'),
 'trg_space_audit_log_entries_valid': (True,
                                       'AFTER INSERT OR UPDATE OR DELETE',
                                       'space_audit_log_entries',
                                       True,
                                       'validate_space_audit_log'),
 'trg_space_audit_logs_guard': (False,
                                'BEFORE INSERT OR UPDATE OR DELETE',
                                'space_audit_logs',
                                False,
                                'guard_space_audit_logs'),
 'trg_space_audit_logs_valid': (True,
                                'AFTER INSERT OR UPDATE',
                                'space_audit_logs',
                                True,
                                'validate_space_audit_log')}
EXPECTED_HASHES_0005 = {'constraint:space_audit_log_entries.ck_space_audit_log_entries_aborter': '2ab6f88ec64d36cd',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_actor_kind': 'd4346611896d7a5d',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_auth_lost_side': '5b01260777c68d3f',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_axes_matrix': '91d11085be4be034',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_changed_fields': '5864679923cbfd34',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_cleanup_kind': '7329d69a8ab68282',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_failure_cause': 'a3dd95a4eceea4c6',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_genesis_sequence': 'c930c3f51021d65a',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_ids_distinct': '4be686a31c0b6248',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_ids_not_nil': '800b425a9bc88f06',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_kind': '43e6a80fea6fb694',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_migration_mode': 'c450785e95070345',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_sequence': 'f4eaee031e5f9a76',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_source_kind': 'a714e3419949c8ac',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_sub_axes': '0c510cbbd0f455c3',
 'constraint:space_audit_log_entries.ck_space_audit_log_entries_whole_seconds': 'e479ab2bccac97f6',
 'constraint:space_audit_log_entries.fk_space_audit_log_entries_actor_account': 'f45f337ba891fe71',
 'constraint:space_audit_log_entries.fk_space_audit_log_entries_log': '0616b180c25860eb',
 'constraint:space_audit_log_entries.pk_space_audit_log_entries': '6150b976437f3823',
 'constraint:space_audit_log_entries.uq_space_audit_log_entries_source_operation': '7c771ca400775476',
 'constraint:space_audit_logs.ck_space_audit_logs_generation': 'cd0b8e7b50910b45',
 'constraint:space_audit_logs.ck_space_audit_logs_ids_not_nil': '085d3583f480c550',
 'constraint:space_audit_logs.ck_space_audit_logs_last_occurred': 'bf7f234de095d897',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_aborter': '2a92b30de62ca7fa',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_actor_kind': 'cd7e9b1c5ed96c46',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_auth_lost_side': 'dfd7bea6470712a2',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_changed_fields': '1e8f76ec40b2d6e2',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_cleanup_kind': '4b590e817fb7e71c',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_entry_kind': '5d4a2aac373a4e25',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_failure_cause': '9fc5b413e212a687',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_ids_distinct': '7301fdb1cd54bd79',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_kind': '55dfd740e4a5009e',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_matrix': 'd596099c1599548e',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_migration_mode': '8b2bd7827c616ca8',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_source_kind': 'e22b44668a36762f',
 'constraint:space_audit_logs.ck_space_audit_logs_operation_sub_axes': 'd6d27af5fc969e83',
 'constraint:space_audit_logs.ck_space_audit_logs_phase': '298690b46ef29795',
 'constraint:space_audit_logs.ck_space_audit_logs_phase_emptiness': 'e67be7a6d42d217d',
 'constraint:space_audit_logs.ck_space_audit_logs_policy': '12e6041f4b34a215',
 'constraint:space_audit_logs.ck_space_audit_logs_sequences': 'abcacbc253792dec',
 'constraint:space_audit_logs.ck_space_audit_logs_whole_seconds': '87dd0f63793e0b53',
 'constraint:space_audit_logs.fk_space_audit_logs_actor_account': '795402a6e083b83b',
 'constraint:space_audit_logs.fk_space_audit_logs_space': '7eb90dc1b793e008',
 'constraint:space_audit_logs.pk_space_audit_logs': 'e5d7157a6cb72b0c',
 'function-body:guard_space_audit_log_entries': '8c73db2dc4b3db42',
 'function-body:guard_space_audit_logs': '7afcbbd98cc52830',
 'function-body:validate_space_audit_log': 'ef6be20420bbe0b6',
 'function:guard_space_audit_log_entries': '3dd56824a76994fb',
 'function:guard_space_audit_logs': '9c342fa5c2b08762',
 'function:validate_space_audit_log': 'fe186cf8b3ab000d',
 'index:ix_space_audit_log_entries_actor_account': 'c2d2902378262519',
 'index:ix_space_audit_log_entries_item': 'a1a0c04c57755b73',
 'migration:normalized': '1012d824233d43c2',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_audit_log_entries': '3508cb00874d5a87',
 'table:space_audit_logs': 'ad02ad2cba048887',
 'trigger:trg_space_audit_log_entries_guard': 'd3b27fd2c4d5bf99',
 'trigger:trg_space_audit_log_entries_valid': '1ab6bbe9fa028e34',
 'trigger:trg_space_audit_logs_guard': 'd2e23f0218297a53',
 'trigger:trg_space_audit_logs_valid': 'ad355ae27e626386'}
EXPECTED_KINDS_0005 = [
    "begin", "table", "table", "index", "index",
    "function", "trigger", "function", "trigger", "function",
    "trigger", "trigger", "commit",
]
EXPECTED_RETURN_COUNTS_0005 = {
    "guard_space_audit_logs": 1,
    # The entry guard returns OLD on the lawful purge or close
    # DELETE and NEW otherwise: exactly two RETURNs, the early
    # one frozen to the DELETE branch below.
    "guard_space_audit_log_entries": 2,
    "validate_space_audit_log": 1,
}
# Slice 0005 forbids the 0001 list (including "alter": this slice
# alters nothing) plus the content, credential and profile axes
# this slice must never grow columns for. Kind and source codes
# survive only as string literals, which the scan blanks.
FORBIDDEN_WORDS_0005 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest",
]
MARKERS_0005 = [
    ("SA-B1 genesis head generation 2", "NEW.generation <> 2", 1),
    ("SA-B1 genesis instant equals space creation instant",
     "space_created IS DISTINCT FROM NEW.created_at", 1),
    ("SA-B1 genesis actor is the space owner under share lock",
     "space_owner IS DISTINCT FROM", 1),
    ("SA-B1 space row share-locked at genesis", "FOR SHARE", 1),
    ("SA-B1 CAS head exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("SA-B1 policy immutable ceiling",
     "NEW.max_tracked_entries <> OLD.max_tracked_entries", 1),
    ("SA-B1 no operation leaves the deleted tombstone",
     "OLD.phase <> 'open'", 1),
    ("SA-B1 append and close each issue exactly one sequence",
     "NEW.last_sequence <> OLD.last_sequence + 1", 2),
    ("SA-B1 purge adds exactly its recorded count",
     "NEW.purged_count <> OLD.purged_count "
     "+ NEW.last_operation_purged_count", 1),
    ("SA-B1 previous bundle count equation",
     "entry_total + OLD.purged_count <> OLD.last_sequence", 1),
    ("SA-B1 pair second entry is the only tracked entry under "
     "the reused identifier", "same_operation_total = 1", 1),
    ("SA-B1 fresh operation identifier reuses no tracked source",
     "same_operation_total > 0", 1),
    ("SA-B1 append at ceiling rejected at record time, close "
     "exempt", "tracked_before >= OLD.max_tracked_entries", 1),
    ("SA-B1 purge eligible count exact precondition",
     "IS DISTINCT FROM NEW.last_operation_purged_count", 1),
    ("SA-B1 head, entry and validator DELETE branches",
     "TG_OP = 'DELETE'", 3),
    ("SA-B2 entry insert matches recorded append",
     "head_kind IS DISTINCT FROM 'append'", 1),
    ("SA-B2 append at ceiling rejected at insert",
     "tracked_total >= head_max_tracked", 1),
    ("SA-B3 entry DELETE only under a recorded purge or close",
     "head_kind = 'purge'", 2),
    ("SA-B3 close deletes the whole entry set under the "
     "tombstone", "head_kind = 'close'", 2),
    ("SA-B3 fixed retention constant at six lock points",
     "7776000", 6),
    ("SA-B4 first sequence is purged total plus one when open",
     "first_sequence = purged_count + 1", 1),
    ("SA-B4 genesis kind exactly at sequence 1",
     "(kind = 'space_created') = (sequence = 1)", 1),
    ("SA-B4 phase set closed",
     "phase IN ('open', 'deleted')", 1),
    ("SA-B4 purge count axis NOT NULL in matrix",
     "last_operation_purged_count IS NOT NULL", 1),
    ("SA-B4 close entry count axis NOT NULL in matrix",
     "last_operation_entry_count IS NOT NULL", 1),
    ("SA-B4 close source and entry kind NOT NULL in matrix",
     "last_operation_kind = 'close' AND phase = 'deleted' "
     "AND last_operation_source_kind IS NOT NULL "
     "AND last_operation_source_kind = 'lifecycle' "
     "AND last_operation_entry_kind IS NOT NULL "
     "AND last_operation_entry_kind = 'space_deleted'", 1),
    ("SA-B4 head authorization-lost side null-safe on NULL "
     "cause",
     "(last_operation_failure_cause IS NOT DISTINCT FROM "
     "'authorization_lost')", 1),
    ("SA-B4 entry authorization-lost side null-safe on NULL "
     "cause",
     "(failure_cause IS NOT DISTINCT FROM "
     "'authorization_lost')", 1),
    ("SA-B4 actor account NOT NULL axes in matrices",
     "actor_account_id IS NOT NULL", 4),
    ("SA-B5 validator ceiling is a committed invariant",
     "entry_total > head_max_tracked", 1),
    ("SA-B5 validator generation floor",
     "head_generation < 1 + head_last_sequence", 1),
    ("SA-B5 validator generation ceiling",
     "1 + head_last_sequence + head_purged_count", 1),
    ("SA-B5 validator occurrence instants never decrease",
     "later.occurred_at < earlier.occurred_at", 1),
    ("SA-B5 validator purge writes from generation",
     "purge_writes := head_generation - 1 - head_last_sequence",
     1),
    ("SA-B6 supplied instants bounded ahead of database clock",
     "clock_timestamp() + interval '60 seconds'", 4),
    ("SA-B6 supplied instants bounded behind database clock",
     "clock_timestamp() - interval '300 seconds'", 4),
    ("retention expiry epoch comparisons at six lock points",
     "EXTRACT(EPOCH FROM (", 6),
    ("fingerprint axis exact matching is null-safe",
     "IS NOT DISTINCT FROM", 20),
    ("head row lock in entry guard delete and insert",
     "FOR UPDATE", 2),
]
BOUND_MARKERS_0005 = [
    ("tracked-entry ceiling 50000",
     "max_tracked_entries BETWEEN 1 AND 50000", 1),
    ("fixed retention constant 7776000, no column",
     "7776000", 6),
    ("generation range 2 to 1000000000",
     "generation BETWEEN 2 AND 1000000000", 1),
    ("entry sequence ceiling 1000000000",
     r"\bsequence BETWEEN 1 AND 1000000000", 1),
    ("head last sequence range",
     "last_sequence BETWEEN 1 AND 1000000000", 1),
    ("changed fields bits 1 to 63 in both matrices",
     "BETWEEN 1 AND 63", 2),
    ("recovery deadline exactly 86400 seconds in both matrices",
     "86400 seconds", 2),
    ("clock future bound 60s at four points",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 4),
    ("clock backdating bound 300s at four points",
     r"clock_timestamp\(\) - interval '300 seconds'", 4),
    ("nil uuid literal", "00000000-0000-0000-0000-000000000000", 8),
    ("space_deleted kind code only in head axes and guards",
     "'space_deleted'", 4),
    ("space_created kind code occurrences",
     "'space_created'", 7),
    ("pair first kind transfer_committed occurrences",
     "'transfer_committed'", 6),
    ("pair second kind over_limit_started occurrences",
     "'over_limit_started'", 6),
    ("pair first kind provider_deletion_started occurrences",
     "'provider_deletion_started'", 6),
    ("pair first kind transfer_timed_out occurrences",
     "'transfer_timed_out'", 6),
    ("pair second kind over_limit_overdue occurrences",
     "'over_limit_overdue'", 8),
    ("item_deletion_requested kind code occurrences",
     "'item_deletion_requested'", 8),
]


def validate_0005(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0005."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0005 no ALTER in slice 0005 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0005 ")
    check("after slice 0001" in lower,
          "0005 header states the slice 0001 dependency")
    _check_guard_markers(
        check, sql, "0005",
        ("SA-B1", "SA-B2", "SA-B3", "SA-B4", "SA-B5",
         "SA-B6"))

    check(kinds == EXPECTED_KINDS_0005,
          f"0005 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0005, "0005 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0005, EXPECTED_COLUMNS_0005,
        EXPECTED_CONSTRAINTS_0005, "0005 ",
        f"0005 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0005 has no updated_at column or axis")
    check("retention_seconds" not in scan,
          "0005 has no retention column, only the constant")

    check(set(indexes) == EXPECTED_INDEXES_0005,
          f"0005 index set exact (found {sorted(indexes)})")
    for label, pattern in [
        ("0005 actor account partial index predicate",
         r"CREATE INDEX ix_space_audit_log_entries_actor_account "
         r"ON app\.space_audit_log_entries "
         r"\(space_id, actor_account_id\) "
         r"WHERE actor_account_id IS NOT NULL;"),
        ("0005 item partial index predicate",
         r"CREATE INDEX ix_space_audit_log_entries_item "
         r"ON app\.space_audit_log_entries \(space_id, item_id\) "
         r"WHERE item_id IS NOT NULL;"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0005,
        "0005 ", "0005 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0005", 16)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0005, "0005 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0005 deferred: 2 bundle-validator constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0005,
        EXPECTED_RETURN_COUNTS_0005, len(EXPECTED_TRIGGERS_0005),
        "0005 ", "0005 EXECUTE only as trigger EXECUTE FUNCTION",
        early_return_function="guard_space_audit_log_entries",
        early_return_marker="return old;",
        early_label_suffix=" beyond the purge or close DELETE "
        "return")

    _check_markers(check, flat, MARKERS_0005, BOUND_MARKERS_0005,
                   "0005 ")

    _check_references_and_instants(check, scan, "0005 ",
                                   expected_references=4)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0005, "0005 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0005, EXPECTED_INDEXES_0005,
        EXPECTED_TRIGGERS_0005, EXPECTED_TABLES_0005,
        EXPECTED_FUNCTIONS_0005,
        "0005 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0005 identifiers fit the 63-byte PostgreSQL limit", "0005 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0005, "0005 ",
                   "0005 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0005(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0005."""
    once = _fixture_once(sql, "0005 ")

    fixtures = [
        ("0005 tracked-entry ceiling 50000 widened rejected",
         once("max_tracked_entries BETWEEN 1 AND 50000",
              "max_tracked_entries BETWEEN 1 AND 500000"), True),
        ("0005 retention constant weakened rejected",
         once("                        )) >= 7776000\n",
              "                        )) >= 777600\n"), True),
        ("0005 genesis generation 1 allowed rejected",
         once("IF NEW.generation <> 2",
              "IF NEW.generation <> 1"), True),
        ("0005 space_created outside sequence 1 allowed rejected",
         once("(kind = 'space_created') = (sequence = 1)",
              "(kind = 'space_created') = (sequence >= 1)"),
         True),
        ("0005 space_deleted entry row allowed rejected",
         once("            'provider_deletion_failed',\n"
              "            'transfer_requested', 'transfer_cancelled',\n"
              "            'transfer_copy_started', 'transfer_committed',\n"
              "            'transfer_timed_out', 'source_deletion_confirmed',\n"
              "            'source_deletion_failed',\n"
              "            'account_closure_transfer_started',\n"
              "            'account_closed_deleting_space',\n"
              "            'space_expired_access_ceased', 'space_extended',\n"
              "            'over_limit_started', 'over_limit_resolved',\n"
              "            'over_limit_overdue', 'security_lock_set',\n"
              "            'security_lock_cleared', 'cloud_lock_set',\n"
              "            'cloud_lock_cleared', 'member_joined',\n"
              "            'member_departed', 'delete_mode_changed',\n"
              "            'item_deletion_requested', 'item_restored',",
              "            'provider_deletion_failed', 'space_deleted',\n"
              "            'transfer_requested', 'transfer_cancelled',\n"
              "            'transfer_copy_started', 'transfer_committed',\n"
              "            'transfer_timed_out', 'source_deletion_confirmed',\n"
              "            'source_deletion_failed',\n"
              "            'account_closure_transfer_started',\n"
              "            'account_closed_deleting_space',\n"
              "            'space_expired_access_ceased', 'space_extended',\n"
              "            'over_limit_started', 'over_limit_resolved',\n"
              "            'over_limit_overdue', 'security_lock_set',\n"
              "            'security_lock_cleared', 'cloud_lock_set',\n"
              "            'cloud_lock_cleared', 'member_joined',\n"
              "            'member_departed', 'delete_mode_changed',\n"
              "            'item_deletion_requested', 'item_restored',"),
         True),
        ("0005 reversed audit pair allowed rejected",
         once("                            OLD.last_operation_entry_kind\n"
              "                                = 'transfer_committed'\n"
              "                            AND NEW.last_operation_entry_kind\n"
              "                                = 'over_limit_started'",
              "                            OLD.last_operation_entry_kind\n"
              "                                = 'over_limit_started'\n"
              "                            AND NEW.last_operation_entry_kind\n"
              "                                = 'transfer_committed'"),
         True),
        ("0005 third entry under one identifier allowed rejected",
         once("                    AND same_operation_total = 1\n",
              "                    AND same_operation_total <= 2\n"),
         True),
        ("0005 source operation unique dropped kind rejected",
         once("        UNIQUE (space_id, source_operation_id, kind),",
              "        UNIQUE (space_id, source_operation_id),"),
         True),
        ("0005 purge of unexpired entry allowed rejected",
         once("                AND EXTRACT(EPOCH FROM "
              "(head_recorded - OLD.occurred_at))\n"
              "                    >= 7776000",
              "                AND EXTRACT(EPOCH FROM "
              "(head_recorded - OLD.occurred_at))\n"
              "                    >= 0"), True),
        ("0005 close not deleting all entries allowed rejected",
         once("        OR (head_phase = 'deleted' AND entry_total <> 0)\n",
              ""), True),
        ("0005 append after deleted allowed rejected",
         once("            OR OLD.phase <> 'open'\n", ""), True),
        ("0005 changed fields bits 0 allowed rejected",
         once("        changed_fields_bits IS NULL\n"
              "        OR changed_fields_bits BETWEEN 1 AND 63",
              "        changed_fields_bits IS NULL\n"
              "        OR changed_fields_bits BETWEEN 0 AND 63"),
         True),
        ("0005 changed fields bits 64 allowed rejected",
         once("        changed_fields_bits IS NULL\n"
              "        OR changed_fields_bits BETWEEN 1 AND 63",
              "        changed_fields_bits IS NULL\n"
              "        OR changed_fields_bits BETWEEN 1 AND 64"),
         True),
        ("0005 stale auxiliary axis allowed rejected",
         once("        (changed_fields_bits IS NOT NULL)\n"
              "            = (kind = 'configuration_changed')\n"
              "        AND (migration_mode IS NOT NULL)",
              "        (migration_mode IS NOT NULL)"), True),
        ("0005 missing auxiliary axis allowed rejected",
         once("        AND (aborter IS NOT NULL)\n"
              "            = (kind = 'migration_aborted')",
              "        AND (aborter IS NULL\n"
              "            OR kind = 'migration_aborted')"), True),
        ("0005 head stale authorization-lost side on NULL "
         "cause allowed rejected",
         once("        AND (last_operation_authorization_lost_side "
              "IS NOT NULL)\n"
              "            = (last_operation_failure_cause\n"
              "                IS NOT DISTINCT FROM "
              "'authorization_lost')",
              "        AND (last_operation_authorization_lost_side "
              "IS NOT NULL)\n"
              "            = (last_operation_failure_cause\n"
              "                = 'authorization_lost')"), True),
        ("0005 entry stale authorization-lost side on NULL "
         "cause allowed rejected",
         once("        AND (authorization_lost_side IS NOT NULL)\n"
              "            = (failure_cause\n"
              "                IS NOT DISTINCT FROM "
              "'authorization_lost')",
              "        AND (authorization_lost_side IS NOT NULL)\n"
              "            = (failure_cause\n"
              "                = 'authorization_lost')"), True),
        ("0005 close missing source kind NOT NULL allowed "
         "rejected",
         once("            last_operation_kind = 'close'\n"
              "            AND phase = 'deleted'\n"
              "            AND last_operation_source_kind "
              "IS NOT NULL\n"
              "            AND last_operation_source_kind "
              "= 'lifecycle'\n",
              "            last_operation_kind = 'close'\n"
              "            AND phase = 'deleted'\n"
              "            AND last_operation_source_kind "
              "= 'lifecycle'\n"), True),
        ("0005 close missing entry kind NOT NULL allowed "
         "rejected",
         once("            AND last_operation_source_kind "
              "= 'lifecycle'\n"
              "            AND last_operation_entry_kind "
              "IS NOT NULL\n"
              "            AND last_operation_entry_kind "
              "= 'space_deleted'\n",
              "            AND last_operation_source_kind "
              "= 'lifecycle'\n"
              "            AND last_operation_entry_kind "
              "= 'space_deleted'\n"), True),
        ("0005 system actor carrying account allowed rejected",
         once("            (actor_kind = 'system' "
              "AND actor_account_id IS NULL)",
              "            (actor_kind = 'system')"), True),
        ("0005 item identifier on lifecycle kind allowed rejected",
         once("                AND item_id IS NULL\n"
              "                AND recovery_deadline IS NULL\n"
              "            )\n"
              "            OR (\n"
              "                source_kind = 'item'",
              "                AND recovery_deadline IS NULL\n"
              "            )\n"
              "            OR (\n"
              "                source_kind = 'item'"), True),
        ("0005 recovery deadline offset weakened rejected",
         once("                                = occurred_at\n"
              "                                    + interval "
              "'86400 seconds'",
              "                                = occurred_at\n"
              "                                    + interval "
              "'3600 seconds'"), True),
        ("0005 policy mutation allowed rejected",
         once("            OR NEW.max_tracked_entries "
              "<> OLD.max_tracked_entries\n", ""), True),
        ("0005 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0005 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0005 backdating window widened rejected",
         once("            OR NEW.occurred_at\n"
              "                < clock_timestamp() "
              "- interval '300 seconds'",
              "            OR NEW.occurred_at\n"
              "                < clock_timestamp() "
              "- interval '86400 seconds'"), True),
        ("0005 email column rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              "    occurred_at timestamptz NOT NULL,\n"
              "    email text,\n"), True),
        ("0005 token column rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              "    occurred_at timestamptz NOT NULL,\n"
              "    token text,\n"), True),
        ("0005 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.space_audit_log_entries "
              "ADD COLUMN extra_col text;\n\nCOMMIT;"), True),
        ("0005 quoted mixed-case identifier rejected",
         once("    occurred_at timestamptz NOT NULL,\n",
              '    "Occurred_At" timestamptz NOT NULL,\n'), True),
        ("0005 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name digest assertion\n"
              "\nCOMMIT;"), False),
        ("0005 reformat-only accepted",
         once("CREATE TABLE app.space_audit_log_entries (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_audit_log_entries" (\n'
              '        "space_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0005 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0005 ")
    _assert_fixtures_mutated(sql, fixtures, "0005 ")
    return fixtures


# ---------------------------------------------------------------------
# Slice 0006 (account quota ledger). Same machinery as the
# earlier slices, its own frozen inventories and hashes, and no
# ALTER at all: the slice only adds its three tables, indexes,
# guard functions and triggers on top of slice 0001. Byte
# columns are numeric, so COLUMN_SEGMENT above also admits
# numeric; no earlier slice has a numeric column, so their
# inventories and hashes are unchanged.
# ---------------------------------------------------------------------
EXPECTED_COLUMNS_0006 = {'account_quota_ledger_entries': [('account_id', 'uuid', True),
                                  ('entry_kind', 'text', True),
                                  ('entry_id', 'uuid', True),
                                  ('space_id', 'uuid', True),
                                  ('state', 'text', True),
                                  ('release_cause', 'text', False),
                                  ('bytes', 'numeric', True),
                                  ('converted_at',
                                   'timestamptz',
                                   False),
                                  ('released_at', 'timestamptz', False),
                                  ('upload_id', 'uuid', False),
                                  ('reserve_operation_id',
                                   'uuid',
                                   False),
                                  ('actor_account_id', 'uuid', False),
                                  ('device_id', 'uuid', False),
                                  ('owner_at_reserve_account_id',
                                   'uuid',
                                   False),
                                  ('destination_connection_id',
                                   'uuid',
                                   False),
                                  ('epoch', 'bigint', False),
                                  ('policy_version', 'bigint', False),
                                  ('bundle_original_bytes',
                                   'numeric',
                                   False),
                                  ('bundle_optimized_bytes',
                                   'numeric',
                                   False),
                                  ('bundle_preview_bytes',
                                   'numeric',
                                   False),
                                  ('provider_reserved',
                                   'boolean',
                                   False),
                                  ('reserved_at', 'timestamptz', False),
                                  ('deadline_at', 'timestamptz', False),
                                  ('max_evidence_window_secs',
                                   'bigint',
                                   False),
                                  ('from_connection_id', 'uuid', False),
                                  ('to_connection_id', 'uuid', False),
                                  ('held_at', 'timestamptz', False)],
 'account_quota_ledger_markers': [('account_id', 'uuid', True),
                                  ('space_id', 'uuid', True),
                                  ('marker_kind', 'text', True),
                                  ('other_owner_account_id',
                                   'uuid',
                                   False),
                                  ('transfer_id', 'uuid', False),
                                  ('entry_count', 'bigint', True),
                                  ('bytes', 'numeric', True),
                                  ('at', 'timestamptz', True)],
 'account_quota_ledgers': [('account_id', 'uuid', True),
                           ('phase', 'text', True),
                           ('max_tracked_entries', 'bigint', True),
                           ('terminal_retention_seconds',
                            'bigint',
                            True),
                           ('generation', 'bigint', True),
                           ('entries_created', 'bigint', True),
                           ('entries_purged', 'bigint', True),
                           ('entries_transferred_in', 'bigint', True),
                           ('entries_transferred_out', 'bigint', True),
                           ('markers_purged', 'bigint', True),
                           ('reserve_writes', 'bigint', True),
                           ('convert_writes', 'bigint', True),
                           ('release_writes', 'bigint', True),
                           ('hold_writes', 'bigint', True),
                           ('migration_release_writes', 'bigint', True),
                           ('space_release_writes', 'bigint', True),
                           ('transfer_writes', 'bigint', True),
                           ('purge_writes', 'bigint', True),
                           ('close_writes', 'bigint', True),
                           ('delete_writes', 'bigint', True),
                           ('created_at', 'timestamptz', True),
                           ('closed_at', 'timestamptz', False),
                           ('last_occurred_at', 'timestamptz', False),
                           ('last_operation_at', 'timestamptz', True),
                           ('last_operation_kind', 'text', False),
                           ('last_operation_id', 'uuid', False),
                           ('last_operation_occurred_at',
                            'timestamptz',
                            False),
                           ('last_operation_space_id', 'uuid', False),
                           ('last_operation_item_id', 'uuid', False),
                           ('last_operation_migration_id',
                            'uuid',
                            False),
                           ('last_operation_owner_account_id',
                            'uuid',
                            False),
                           ('last_operation_added_by_account_id',
                            'uuid',
                            False),
                           ('last_operation_release_cause',
                            'text',
                            False),
                           ('last_operation_bytes', 'numeric', False),
                           ('last_operation_entry_count',
                            'bigint',
                            False),
                           ('last_operation_purged_count',
                            'bigint',
                            False),
                           ('last_operation_entries_purged',
                            'bigint',
                            False),
                           ('last_operation_markers_purged',
                            'bigint',
                            False),
                           ('last_operation_from_owner_account_id',
                            'uuid',
                            False),
                           ('last_operation_to_owner_account_id',
                            'uuid',
                            False),
                           ('last_operation_transfer_id',
                            'uuid',
                            False),
                           ('last_operation_from_connection_id',
                            'uuid',
                            False),
                           ('last_operation_to_connection_id',
                            'uuid',
                            False),
                           ('last_operation_upload_id', 'uuid', False),
                           ('last_operation_reserve_operation_id',
                            'uuid',
                            False),
                           ('last_operation_actor_account_id',
                            'uuid',
                            False),
                           ('last_operation_device_id', 'uuid', False),
                           ('last_operation_owner_at_reserve_account_id',
                            'uuid',
                            False),
                           ('last_operation_destination_connection_id',
                            'uuid',
                            False),
                           ('last_operation_epoch', 'bigint', False),
                           ('last_operation_policy_version',
                            'bigint',
                            False),
                           ('last_operation_bundle_original_bytes',
                            'numeric',
                            False),
                           ('last_operation_bundle_optimized_bytes',
                            'numeric',
                            False),
                           ('last_operation_bundle_preview_bytes',
                            'numeric',
                            False),
                           ('last_operation_provider_reserved',
                            'boolean',
                            False),
                           ('last_operation_deadline_at',
                            'timestamptz',
                            False),
                           ('last_operation_max_evidence_window_secs',
                            'bigint',
                            False),
                           ('last_operation_limit_bytes',
                            'numeric',
                            False),
                           ('last_operation_provider_available_bytes',
                            'numeric',
                            False)]}
EXPECTED_CONSTRAINTS_0006 = {'account_quota_ledger_entries': ['pk_account_quota_ledger_entries',
                                  'fk_account_quota_ledger_entries_ledger',
                                  'fk_account_quota_ledger_entries_space',
                                  'fk_account_quota_ledger_entries_actor_account',
                                  'fk_account_quota_ledger_entries_reserve_owner',
                                  'ck_account_quota_ledger_entries_ids_not_nil',
                                  'ck_account_quota_ledger_entries_kind',
                                  'ck_account_quota_ledger_entries_bytes',
                                  'ck_account_quota_ledger_entries_bytes_integer',
                                  'ck_account_quota_ledger_entries_whole_seconds',
                                  'ck_account_quota_ledger_entries_matrix'],
 'account_quota_ledger_markers': ['pk_account_quota_ledger_markers',
                                  'fk_account_quota_ledger_markers_ledger',
                                  'fk_account_quota_ledger_markers_space',
                                  'fk_account_quota_ledger_markers_other_owner',
                                  'ck_account_quota_ledger_markers_ids_not_nil',
                                  'ck_account_quota_ledger_markers_kind',
                                  'ck_account_quota_ledger_markers_counts',
                                  'ck_account_quota_ledger_markers_bytes_integer',
                                  'ck_account_quota_ledger_markers_whole_seconds',
                                  'ck_account_quota_ledger_markers_matrix'],
 'account_quota_ledgers': ['pk_account_quota_ledgers',
                           'fk_account_quota_ledgers_account',
                           'fk_account_quota_ledgers_space',
                           'fk_account_quota_ledgers_owner_account',
                           'fk_account_quota_ledgers_added_by_account',
                           'fk_account_quota_ledgers_from_owner_account',
                           'fk_account_quota_ledgers_to_owner_account',
                           'fk_account_quota_ledgers_actor_account',
                           'fk_account_quota_ledgers_reserve_owner_account',
                           'ck_account_quota_ledgers_ids_not_nil',
                           'ck_account_quota_ledgers_phase',
                           'ck_account_quota_ledgers_policy',
                           'ck_account_quota_ledgers_generation',
                           'ck_account_quota_ledgers_counters',
                           'ck_account_quota_ledgers_bytes_integer',
                           'ck_account_quota_ledgers_instants',
                           'ck_account_quota_ledgers_whole_seconds',
                           'ck_account_quota_ledgers_operation_kind',
                           'ck_account_quota_ledgers_operation_matrix']}
EXPECTED_TABLES_0006 = set(EXPECTED_COLUMNS_0006)
EXPECTED_INDEXES_0006 = {'ix_account_quota_ledger_entries_released',
 'ix_account_quota_ledger_entries_space_state',
 'ix_account_quota_ledger_markers_space',
 'uq_account_quota_ledger_entries_held_space',
 'uq_account_quota_ledger_entries_reserve_op',
 'uq_account_quota_ledger_entries_upload',
 'uq_account_quota_ledger_markers_transfer'}
EXPECTED_FUNCTIONS_0006 = ['guard_account_quota_ledgers',
 'guard_account_quota_ledger_entries',
 'guard_account_quota_ledger_markers',
 'validate_account_quota_ledger']
EXPECTED_TRIGGERS_0006 = {'trg_account_quota_ledger_entries_guard': (False,
                                            'BEFORE INSERT OR UPDATE '
                                            'OR DELETE',
                                            'account_quota_ledger_entries',
                                            False,
                                            'guard_account_quota_ledger_entries'),
 'trg_account_quota_ledger_entries_valid': (True,
                                            'AFTER INSERT OR UPDATE OR '
                                            'DELETE',
                                            'account_quota_ledger_entries',
                                            True,
                                            'validate_account_quota_ledger'),
 'trg_account_quota_ledger_markers_guard': (False,
                                            'BEFORE INSERT OR UPDATE '
                                            'OR DELETE',
                                            'account_quota_ledger_markers',
                                            False,
                                            'guard_account_quota_ledger_markers'),
 'trg_account_quota_ledger_markers_valid': (True,
                                            'AFTER INSERT OR UPDATE OR '
                                            'DELETE',
                                            'account_quota_ledger_markers',
                                            True,
                                            'validate_account_quota_ledger'),
 'trg_account_quota_ledgers_guard': (False,
                                     'BEFORE INSERT OR UPDATE OR '
                                     'DELETE',
                                     'account_quota_ledgers',
                                     False,
                                     'guard_account_quota_ledgers'),
 'trg_account_quota_ledgers_valid': (True,
                                     'AFTER INSERT OR UPDATE',
                                     'account_quota_ledgers',
                                     True,
                                     'validate_account_quota_ledger')}
EXPECTED_HASHES_0006 = {'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_bytes': 'aec2d805ecc6c765',
 'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_bytes_integer': '234833041b11abbe',
 'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_ids_not_nil': 'fdaff6859f124040',
 'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_kind': '804c26f40dd5b4a4',
 'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_matrix': '1de18531ffbc626a',
 'constraint:account_quota_ledger_entries.ck_account_quota_ledger_entries_whole_seconds': '90924c4bb6b5d3d8',
 'constraint:account_quota_ledger_entries.fk_account_quota_ledger_entries_actor_account': '0cd58d9410198762',
 'constraint:account_quota_ledger_entries.fk_account_quota_ledger_entries_ledger': '168488ce028b706d',
 'constraint:account_quota_ledger_entries.fk_account_quota_ledger_entries_reserve_owner': 'de1813dadd2c271d',
 'constraint:account_quota_ledger_entries.fk_account_quota_ledger_entries_space': '6d2cd7ad97ace538',
 'constraint:account_quota_ledger_entries.pk_account_quota_ledger_entries': '2e0e0a5371765316',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_counts': 'e788c80fd9d1ca1d',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_bytes_integer': '97d34ebda02fd386',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_ids_not_nil': 'c8977b7f7507c613',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_kind': 'a30db62dc9654161',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_matrix': 'e75f823b2f07dd75',
 'constraint:account_quota_ledger_markers.ck_account_quota_ledger_markers_whole_seconds': 'f7555b7039b1a97f',
 'constraint:account_quota_ledger_markers.fk_account_quota_ledger_markers_ledger': '774da97572efa933',
 'constraint:account_quota_ledger_markers.fk_account_quota_ledger_markers_other_owner': 'd53024cec40a0ad0',
 'constraint:account_quota_ledger_markers.fk_account_quota_ledger_markers_space': 'ed9807a02fd76bc7',
 'constraint:account_quota_ledger_markers.pk_account_quota_ledger_markers': 'c6b79b5342c41fd2',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_counters': '586662ac9618be9a',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_bytes_integer': '1216202275ad04e6',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_generation': 'd91e4f7bed9419b3',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_ids_not_nil': 'd4cc22b1e7253fcb',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_instants': '3e33e6e806bc0e7c',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_operation_kind': '10e6eb7cb1d0768c',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_operation_matrix': 'c70c398d97bb4f10',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_phase': '6f81fa07dbb67a1f',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_policy': 'be9e5a346495ee97',
 'constraint:account_quota_ledgers.ck_account_quota_ledgers_whole_seconds': '06a0ccdf65df70b6',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_account': 'ea1906d46ad6ac77',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_actor_account': 'a684fe69af988002',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_added_by_account': '7057fc06b175d237',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_from_owner_account': 'e5e260467f7f5935',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_owner_account': 'fae11b489c84493a',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_reserve_owner_account': '137662f46622ed41',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_space': '168f6ca2640e03f1',
 'constraint:account_quota_ledgers.fk_account_quota_ledgers_to_owner_account': '74a6f629f31420fe',
 'constraint:account_quota_ledgers.pk_account_quota_ledgers': '24792fffdd3bdf8f',
 'function-body:guard_account_quota_ledger_entries': '47ecaaa33500aad2',
 'function-body:guard_account_quota_ledger_markers': 'c7abf67ddcc4e89e',
 'function-body:guard_account_quota_ledgers': 'f909670e40e80ccb',
 'function-body:validate_account_quota_ledger': '914720d41e788610',
 'function:guard_account_quota_ledger_entries': 'bd02eb9b288b2a09',
 'function:guard_account_quota_ledger_markers': '4c9b234ba304bd75',
 'function:guard_account_quota_ledgers': '4532694e0304c683',
 'function:validate_account_quota_ledger': 'a80affea5c1a03a0',
 'index:ix_account_quota_ledger_entries_released': 'd9f243550217999d',
 'index:ix_account_quota_ledger_entries_space_state': 'f3b47ae0ed820353',
 'index:ix_account_quota_ledger_markers_space': '66858a9ed4a68d6f',
 'index:uq_account_quota_ledger_entries_held_space': '78a51af67d4832b9',
 'index:uq_account_quota_ledger_entries_reserve_op': 'd7f5c80e467dcc17',
 'index:uq_account_quota_ledger_entries_upload': '2e98df0350a8764d',
 'index:uq_account_quota_ledger_markers_transfer': 'fcbee6e20174d9e5',
 'migration:normalized': '008aa95379965c89',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_quota_ledger_entries': '4c6561e140d5261b',
 'table:account_quota_ledger_markers': '8fbe03b77010544a',
 'table:account_quota_ledgers': 'bf57ed925b8bd800',
 'trigger:trg_account_quota_ledger_entries_guard': '3e934a44425f8747',
 'trigger:trg_account_quota_ledger_entries_valid': 'd4c06ba2e412d822',
 'trigger:trg_account_quota_ledger_markers_guard': '4521e9003cd2e93b',
 'trigger:trg_account_quota_ledger_markers_valid': 'e925e7315e1c1aaf',
 'trigger:trg_account_quota_ledgers_guard': 'ab642dd847e6b14e',
 'trigger:trg_account_quota_ledgers_valid': 'b4e32bbfeb9152b3'}
EXPECTED_KINDS_0006 = ['begin',
 'table',
 'table',
 'index',
 'index',
 'index',
 'index',
 'index',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0006 = {'guard_account_quota_ledger_entries': 1,
 'guard_account_quota_ledger_markers': 1,
 'guard_account_quota_ledgers': 1,
 'validate_account_quota_ledger': 1}

# Slice 0006 forbids the 0001 list (including "alter": this
# slice alters nothing) plus the content and billing axes the
# quota ledger must never carry.
FORBIDDEN_WORDS_0006 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "plan", "price", "path",
]
MARKERS_0006 = [
    ("Q-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("Q-B1 genesis instant equals account creation instant",
     "account_created IS DISTINCT FROM NEW.created_at", 1),
    ("Q-B1 CAS head exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("Q-B1 tracked-entry ceiling at record time",
     "tracked_total >= OLD.max_tracked_entries", 1),
    ("Q-B1 reserve admission exact numeric with bytes",
     "used_total + reserved_total + held_expired_total "
     "+ NEW.last_operation_bytes "
     "> NEW.last_operation_limit_bytes", 1),
    ("Q-B1 provider admission exact numeric",
     "provider_reserved_total + NEW.last_operation_bytes "
     "> NEW.last_operation_provider_available_bytes", 1),
    ("Q-B1 hold admission without adding its bytes",
     "used_total + reserved_total + held_expired_total "
     "> NEW.last_operation_limit_bytes", 1),
    ("Q-B1 space fence share locks", "FOR SHARE", 2),
    ("Q-B1 transfer lower account records first",
     "NEW.account_id < other_account", 1),
    ("Q-B1 transfer higher account needs the lower record",
     "NEW.account_id > other_account", 1),
    ("Q-B2/Q-B3 both heads locked in ascending order",
     "ORDER BY account_id", 2),
    ("Q-B5 generation counter equation",
     "h.generation <> 1 + h.reserve_writes", 1),
    ("Q-B5 entry counter equation",
     "entry_total <> h.entries_created", 1),
    ("Q-B5 marker counter equation",
     "marker_total <> h.space_release_writes", 1),
    ("Q-B1 no operation after delete in previous bundle",
     "OLD.last_operation_kind = 'delete'", 1),
    ("Q-B2/Q-B3 delete returns the old row",
     "result_row := OLD", 2),
    ("Q-B4 byte axes integer-valued numeric", "trunc(", 11),
    ("Q-B4 byte axes reject NaN and infinity",
     "< 'Infinity'::numeric", 11),
    ("Q-B1 purge/delete occurrence equals write instant",
     "NEW.last_operation_kind IN ('purge', 'delete')", 2),
]
BOUND_MARKERS_0006 = [
    ("tracked-entry policy ceiling 200000",
     r"max_tracked_entries BETWEEN 1 AND 200000", 1),
    ("retention policy ceiling 315360000",
     r"terminal_retention_seconds BETWEEN 1 AND 315360000", 1),
    ("u64 byte ceiling", r"18446744073709551615", 15),
    ("migration exemption window 604800",
     r">= 604800", 1),
    ("migration start window and purge floor 2592000",
     r"2592000", 6),
    ("migration start rate ceiling 3", r">= 3\b", 1),
    ("validator start-rate group of 4", r">= 4\b", 1),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 3),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 3),
    ("generation ceiling 1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("evidence window ceiling 900",
     r"\bmax_evidence_window_secs BETWEEN 1 AND 900", 1),
    ("head evidence window ceiling 900",
     r"last_operation_max_evidence_window_secs\s+BETWEEN 1 AND 900",
     1),
]


def validate_0006(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0006."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0006 no ALTER in slice 0006 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0006 ")
    check("after slice 0001" in lower,
          "0006 header states the slice 0001 dependency")
    _check_guard_markers(
        check, sql, "0006",
        ("Q-B1", "Q-B2", "Q-B3", "Q-B4", "Q-B5",
         "Q-B6"))

    check(kinds == EXPECTED_KINDS_0006,
          f"0006 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0006, "0006 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0006, EXPECTED_COLUMNS_0006,
        EXPECTED_CONSTRAINTS_0006, "0006 ",
        f"0006 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0006 has no updated_at column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0006,
          f"0006 index set exact (found {sorted(indexes)})")
    for label, pattern in [
        ("0006 upload partial unique index predicate",
         r"CREATE UNIQUE INDEX uq_account_quota_ledger_entries_upload "
         r"ON app\.account_quota_ledger_entries "
         r"\(account_id, upload_id\) "
         r"WHERE upload_id IS NOT NULL;"),
        ("0006 reserve operation partial unique index predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_account_quota_ledger_entries_reserve_op "
         r"ON app\.account_quota_ledger_entries "
         r"\(account_id, reserve_operation_id\) "
         r"WHERE reserve_operation_id IS NOT NULL;"),
        ("0006 held per space partial unique index predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_account_quota_ledger_entries_held_space "
         r"ON app\.account_quota_ledger_entries "
         r"\(account_id, space_id\) "
         r"WHERE entry_kind = 'migration_copy' "
         r"AND state = 'held';"),
        ("0006 transfer marker partial unique index predicate",
         r"CREATE UNIQUE INDEX uq_account_quota_ledger_markers_transfer "
         r"ON app\.account_quota_ledger_markers "
         r"\(account_id, transfer_id\) "
         r"WHERE transfer_id IS NOT NULL;"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0006,
        "0006 ", "0006 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0006", 25)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0006, "0006 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 3,
          "0006 deferred: 3 bundle-validator constraint triggers")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0006,
        EXPECTED_RETURN_COUNTS_0006, len(EXPECTED_TRIGGERS_0006),
        "0006 ", "0006 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0006, BOUND_MARKERS_0006,
                   "0006 ")

    _check_references_and_instants(check, scan, "0006 ",
                                   expected_references=15)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0006, "0006 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0006, EXPECTED_INDEXES_0006,
        EXPECTED_TRIGGERS_0006, EXPECTED_TABLES_0006,
        EXPECTED_FUNCTIONS_0006,
        "0006 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0006 identifiers fit the 63-byte PostgreSQL limit", "0006 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0006, "0006 ",
                   "0006 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0006(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0006."""
    once = _fixture_once(sql, "0006 ")

    fixtures = [
        ("0006 tracked-entry ceiling 200000 widened rejected",
         once("max_tracked_entries BETWEEN 1 AND 200000",
              "max_tracked_entries BETWEEN 1 AND 2000000"), True),
        ("0006 retention ceiling 315360000 widened rejected",
         once("terminal_retention_seconds BETWEEN 1 AND 315360000",
              "terminal_retention_seconds BETWEEN 1 AND 3153600000"),
         True),
        ("0006 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"), True),
        ("0006 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0006 reserve admission without its bytes rejected",
         once("used_total + reserved_total + held_expired_total\n"
              "                    + NEW.last_operation_bytes",
              "used_total + reserved_total + held_expired_total"),
         True),
        ("0006 provider admission without its bytes rejected",
         once("provider_reserved_total\n"
              "                        + NEW.last_operation_bytes",
              "provider_reserved_total"), True),
        ("0006 hold admission adding its bytes rejected",
         once("used_total + reserved_total + held_expired_total\n"
              "                    > NEW.last_operation_limit_bytes",
              "used_total + reserved_total + held_expired_total\n"
              "                    + NEW.last_operation_bytes\n"
              "                    > NEW.last_operation_limit_bytes"),
         True),
        ("0006 migration start rate 3 widened rejected",
         once("                    >= 3", "                    >= 4"),
         True),
        ("0006 exemption window 604800 widened rejected",
         once(">= 604800", ">= 6048000"), True),
        ("0006 purge migration floor weakened rejected",
         once(">= 2592000", ">= 259200"), True),
        ("0006 held per space predicate dropped rejected",
         once("WHERE entry_kind = 'migration_copy' "
              "AND state = 'held';",
              "WHERE entry_kind = 'migration_copy';"), True),
        ("0006 upload unique predicate dropped rejected",
         once("    WHERE upload_id IS NOT NULL;",
              "    WHERE upload_id IS NULL;"), True),
        ("0006 reserve operation unique predicate dropped rejected",
         once("    WHERE reserve_operation_id IS NOT NULL;",
              "    WHERE reserve_operation_id IS NULL;"), True),
        ("0006 marker primary key kind dropped rejected",
         once("PRIMARY KEY (account_id, space_id, marker_kind)",
              "PRIMARY KEY (account_id, space_id)"), True),
        ("0006 entry byte ceiling widened rejected",
         once("bytes BETWEEN 0 AND 18446744073709551615",
              "bytes BETWEEN 0 AND 184467440737095516150"), True),
        ("0006 upload-closed converted axis allowed rejected",
         once("AND release_cause = 'upload_closed'\n"
              "                    AND converted_at IS NULL",
              "AND release_cause = 'upload_closed'\n"
              "                    AND converted_at IS NOT NULL"),
         True),
        ("0006 transfer ascending record order dropped rejected",
         once("NEW.account_id < other_account",
              "NEW.account_id > other_account"), True),
        ("0006 transfer of reserved entry allowed rejected",
         once("OR OLD.state <> 'used'", "OR OLD.state <> 'reserved'"),
         True),
        ("0006 transfer after source space release allowed rejected",
         once("FROM app.account_quota_ledger_markers\n"
              "                    WHERE account_id\n"
              "                            = "
              "NEW.last_operation_from_owner_account_id\n"
              "                        AND space_id = "
              "NEW.last_operation_space_id\n"
              "                        AND marker_kind IN (",
              "FROM app.account_quota_ledger_markers\n"
              "                    WHERE account_id\n"
              "                            = "
              "NEW.last_operation_from_owner_account_id\n"
              "                        AND space_id = "
              "NEW.last_operation_space_id\n"
              "                        AND marker_kind NOT IN ("),
         True),
        ("0006 transfer cross-axis key collision dropped rejected",
         once("OR held.upload_id IN (",
              "OR held.upload_id = moving.upload_id "
              "AND held.upload_id IN ("),
         True),
        ("0006 marker update allowed rejected",
         once("        PERFORM app.guard_fail();\n"
              "    ELSE\n"
              "    IF NEW.marker_kind",
              "        result_row := NEW;\n"
              "    ELSE\n"
              "    IF NEW.marker_kind"), True),
        ("0006 entry delete inside retention rejected",
         once("                < head_retention",
              "                < 0"), True),
        ("0006 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0006 backdating window widened rejected",
         once("interval '300 seconds'", "interval '3000 seconds'"),
         True),
        ("0006 policy mutation allowed rejected",
         once("OR NEW.max_tracked_entries "
              "<> OLD.max_tracked_entries",
              "OR NEW.max_tracked_entries < 0"), True),
        ("0006 delete from open allowed rejected",
         once("(OLD.phase = 'closed' AND NEW.phase = 'deleted'",
              "(OLD.phase = 'open' AND NEW.phase = 'deleted'"),
         True),
        ("0006 previous bundle delete check dropped rejected",
         once("OR OLD.last_operation_kind = 'delete'",
              "OR OLD.last_operation_kind = 'purge'"), True),
        ("0006 space fence share lock dropped rejected",
         once("                FOR SHARE;", "                ;"),
         True),
        ("0006 counter delta reserve dropped rejected",
         once("OR NEW.reserve_writes <> OLD.reserve_writes",
              "OR NEW.reserve_writes < OLD.reserve_writes"), True),
        ("0006 fractional entry bytes allowed rejected",
         once("ck_account_quota_ledger_entries_bytes_integer "
              "CHECK (\n        bytes = trunc(bytes)",
              "ck_account_quota_ledger_entries_bytes_integer "
              "CHECK (\n        bytes >= trunc(bytes)"), True),
        ("0006 occurred backdating bound widened rejected",
         once("NEW.last_operation_occurred_at\n"
              "                < clock_timestamp() "
              "- interval '300 seconds'",
              "NEW.last_operation_occurred_at\n"
              "                < clock_timestamp() "
              "- interval '3000 seconds'"), True),
        ("0006 purge/delete occurrence equality dropped rejected",
         once("AND NEW.last_operation_occurred_at\n"
              "                    IS DISTINCT FROM "
              "NEW.last_operation_at",
              "AND NEW.last_operation_occurred_at\n"
              "                    IS DISTINCT FROM "
              "OLD.last_operation_at"), True),
        ("0006 aggregate byte infinity allowed rejected",
         once("ck_account_quota_ledger_markers_bytes_integer "
              "CHECK (\n        bytes = trunc(bytes)\n"
              "        AND bytes < 'Infinity'::numeric",
              "ck_account_quota_ledger_markers_bytes_integer "
              "CHECK (\n        bytes = trunc(bytes)\n"
              "        AND bytes < 'NaN'::numeric"), True),
        ("0006 email column rejected",
         once("    account_id uuid NOT NULL,",
              "    account_id uuid NOT NULL,\n    email text,"),
         True),
        ("0006 token column rejected",
         once("    account_id uuid NOT NULL,",
              "    account_id uuid NOT NULL,\n    token text,"),
         True),
        ("0006 plan column rejected",
         once("    account_id uuid NOT NULL,",
              "    account_id uuid NOT NULL,\n    plan text,"),
         True),
        ("0006 price column rejected",
         once("    account_id uuid NOT NULL,",
              "    account_id uuid NOT NULL,\n    price numeric,"),
         True),
        ("0006 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_quota_ledgers "
              "ADD COLUMN extra bigint;\n\nCOMMIT;"), True),
        ("0006 quoted mixed-case identifier rejected",
         once("    account_id uuid NOT NULL,",
              '    "Account_Id" uuid NOT NULL,'), True),
        ("0006 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email plan price pii\n"
              "\nCOMMIT;"), False),
        ("0006 reformat-only accepted",
         once("CREATE TABLE app.account_quota_ledgers (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_quota_ledgers" (\n'
              '        "account_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0006 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0006 ")
    _assert_fixtures_mutated(sql, fixtures, "0006 ")
    return fixtures


# Slice 0007 (space membership): one table flattening the
# domain SpaceMembershipRecord, no ALTER, opaque device, invite,
# join-attempt and watermark-alias identifiers with no foreign
# key, and the invite tuple rechecked by the guards instead.
EXPECTED_COLUMNS_0007 = {'space_memberships': [('space_id', 'uuid', True),
                       ('generation', 'bigint', True),
                       ('last_event_at', 'timestamptz', True),
                       ('current_account_id', 'uuid', False),
                       ('current_joined_at', 'timestamptz', False),
                       ('current_watermark_alias_id', 'uuid', False),
                       ('current_invite_id', 'uuid', False),
                       ('current_join_attempt_id', 'uuid', False),
                       ('last_departure_account_id', 'uuid', False),
                       ('last_departure_watermark_alias_id',
                        'uuid',
                        False),
                       ('last_departure_invite_id', 'uuid', False),
                       ('last_departure_join_attempt_id',
                        'uuid',
                        False),
                       ('last_departure_cause', 'text', False),
                       ('last_departure_at', 'timestamptz', False),
                       ('last_operation_kind', 'text', False),
                       ('last_operation_id', 'uuid', False),
                       ('last_operation_owner_account_id',
                        'uuid',
                        False),
                       ('last_operation_member_account_id',
                        'uuid',
                        False),
                       ('last_operation_device_id', 'uuid', False),
                       ('last_operation_invite_id', 'uuid', False),
                       ('last_operation_join_attempt_id',
                        'uuid',
                        False),
                       ('last_operation_watermark_alias_id',
                        'uuid',
                        False),
                       ('last_operation_reauth_method', 'text', False),
                       ('last_operation_leave_choice', 'text', False),
                       ('last_operation_system_cause', 'text', False),
                       ('last_operation_base_epoch', 'bigint', False),
                       ('last_operation_base_policy_version',
                        'bigint',
                        False),
                       ('last_operation_expected_epoch',
                        'bigint',
                        False),
                       ('last_operation_expected_policy_version',
                        'bigint',
                        False)]}
EXPECTED_CONSTRAINTS_0007 = {'space_memberships': ['pk_space_memberships',
                       'fk_space_memberships_space',
                       'fk_space_memberships_current_account',
                       'fk_space_memberships_last_departure_account',
                       'fk_space_memberships_last_operation_owner_account',
                       'fk_space_memberships_last_operation_member_account',
                       'ck_space_memberships_ids_not_nil',
                       'ck_space_memberships_generation',
                       'ck_space_memberships_whole_seconds',
                       'ck_space_memberships_current_matrix',
                       'ck_space_memberships_departure_matrix',
                       'ck_space_memberships_departure_cause',
                       'ck_space_memberships_operation_kind',
                       'ck_space_memberships_operation_matrix',
                       'ck_space_memberships_operation_axes',
                       'ck_space_memberships_operation_fence',
                       'ck_space_memberships_shape',
                       'ck_space_memberships_state_operation',
                       'ck_space_memberships_current_departure',
                       'ck_space_memberships_instants']}
EXPECTED_TABLES_0007 = set(EXPECTED_COLUMNS_0007)
EXPECTED_INDEXES_0007 = {'ix_space_memberships_current_account',
 'uq_space_memberships_current_invite',
 'uq_space_memberships_last_departure_invite'}
EXPECTED_FUNCTIONS_0007 = ['guard_space_memberships', 'validate_space_membership']
EXPECTED_TRIGGERS_0007 = {'trg_space_memberships_guard': (False,
                                 'BEFORE INSERT OR UPDATE OR DELETE',
                                 'space_memberships',
                                 False,
                                 'guard_space_memberships'),
 'trg_space_memberships_valid': (True,
                                 'AFTER INSERT OR UPDATE',
                                 'space_memberships',
                                 True,
                                 'validate_space_membership')}
EXPECTED_HASHES_0007 = {'constraint:space_memberships.ck_space_memberships_current_departure': '6fef81cbeecadd2d',
 'constraint:space_memberships.ck_space_memberships_current_matrix': '40991a2c42b6416b',
 'constraint:space_memberships.ck_space_memberships_departure_cause': '833376aba914e4cd',
 'constraint:space_memberships.ck_space_memberships_departure_matrix': '5b711badc68d3ee6',
 'constraint:space_memberships.ck_space_memberships_generation': '5c63452b6be39457',
 'constraint:space_memberships.ck_space_memberships_ids_not_nil': 'e2a4ca0ca12b99a6',
 'constraint:space_memberships.ck_space_memberships_instants': 'e3cc93134c31a1b8',
 'constraint:space_memberships.ck_space_memberships_operation_axes': '838ad4a4582d2dca',
 'constraint:space_memberships.ck_space_memberships_operation_fence': '8b1895e0b23b8f8a',
 'constraint:space_memberships.ck_space_memberships_operation_kind': '90a7519fbd4200c3',
 'constraint:space_memberships.ck_space_memberships_operation_matrix': '038070aba489e036',
 'constraint:space_memberships.ck_space_memberships_shape': '192e6eb636d17555',
 'constraint:space_memberships.ck_space_memberships_state_operation': '8c30097764421886',
 'constraint:space_memberships.ck_space_memberships_whole_seconds': '5269420f105d8182',
 'constraint:space_memberships.fk_space_memberships_current_account': '2b162edb4b9ce61d',
 'constraint:space_memberships.fk_space_memberships_last_departure_account': '225af1c7354f3d10',
 'constraint:space_memberships.fk_space_memberships_last_operation_member_account': 'c01bfb72509c7e77',
 'constraint:space_memberships.fk_space_memberships_last_operation_owner_account': '44d05de62463fe9e',
 'constraint:space_memberships.fk_space_memberships_space': '063759988a16b1b1',
 'constraint:space_memberships.pk_space_memberships': 'a058f691cf73f790',
 'function-body:guard_space_memberships': 'fd1f1e62d6a3b189',
 'function-body:validate_space_membership': '17f3f98c3bda09a9',
 'function:guard_space_memberships': '262c963163446a76',
 'function:validate_space_membership': '95ff43e2dc00cb72',
 'index:ix_space_memberships_current_account': 'c1bbbc2cac0bbc9f',
 'index:uq_space_memberships_current_invite': 'df0602852c2fd001',
 'index:uq_space_memberships_last_departure_invite': '0803e10717dcae5d',
 'migration:normalized': 'cd36f66b9dad51c5',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_memberships': '475efc31673dc6f3',
 'trigger:trg_space_memberships_guard': '5d780c7648bde88a',
 'trigger:trg_space_memberships_valid': '9a4568f6eb7959e1'}
EXPECTED_KINDS_0007 = ['begin',
 'table',
 'index',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0007 = {
    'guard_space_memberships': 1,
    'validate_space_membership': 1,
}

# Slice 0007 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and policy axes the membership row
# must never carry. The base list already covers secret,
# plaintext, token and email; "policy" as a whole word cannot
# match the fence column names, and the one reauthentication
# method literal is checked separately below to exist only as a
# string literal in its CHECK, never as an identifier.
FORBIDDEN_WORDS_0007 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "policy", "path", "wipe",
]
MARKERS_0007 = [
    ("M-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("M-B1 genesis instant equals space creation instant",
     "space_created IS DISTINCT FROM NEW.last_event_at", 1),
    ("M-B1 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("M-B1 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("M-B1 fresh operation identifier",
     "NEW.last_operation_id IS NOT DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("M-B1 join only from nobody current",
     "OLD.current_account_id IS NULL", 1),
    ("M-B1 departure only from a current member",
     "OLD.current_account_id IS NOT NULL", 1),
    ("M-B1 departure records the exact current tuple",
     "NEW.last_departure_account_id = OLD.current_account_id", 1),
    ("M-B1 join keeps the departure tuple",
     "NEW.last_departure_cause IS NOT DISTINCT FROM "
     "OLD.last_departure_cause", 1),
    ("M-B1 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("M-B1/M-B2 space share locks", "FOR SHARE", 2),
    ("M-B2 live fence at or past expected at write time",
     "space_epoch < NEW.last_operation_expected_epoch", 1),
    ("M-B2 invite tuple pending or accepted at write time",
     "join_outcome IN ('pending', 'accepted')", 1),
    ("M-B5 live fence at or past expected at commit",
     "space_epoch < m_expected_epoch", 1),
    ("M-B5 current and departure invites accepted at commit",
     "join_outcome = 'accepted'", 2),
    ("M-B5 current member never the owner",
     "m_current_account = space_owner", 1),
]
BOUND_MARKERS_0007 = [
    ("generation ceiling 1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("epoch u32 ceiling", r"4294967295", 2),
    ("policy-version ceiling 1000000000",
     r"policy_version BETWEEN 1 AND 1000000000", 2),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
    ("shape floor first join 2", r"generation >= 2", 1),
    ("shape floor departure 3", r"generation >= 3", 1),
    ("shape floor rejoin 4", r"generation >= 4", 1),
]


def validate_0007(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0007."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0007 no ALTER in slice 0007 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0007 ")
    check("after slice 0001" in lower,
          "0007 header states the slice 0001 dependency")
    _check_guard_markers(
        check, sql, "0007",
        ("M-B1", "M-B2", "M-B3", "M-B4", "M-B5",
         "M-B6"))

    check(kinds == EXPECTED_KINDS_0007,
          f"0007 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0007, "0007 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0007, EXPECTED_COLUMNS_0007,
        EXPECTED_CONSTRAINTS_0007, "0007 ",
        f"0007 table set exact (found {sorted(tables)})")
    check("updated_at" not in scan,
          "0007 has no updated_at column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0007,
          f"0007 index set exact (found {sorted(indexes)})")
    for label, pattern in [
        ("0007 current invite partial unique index predicate",
         r"CREATE UNIQUE INDEX uq_space_memberships_current_invite "
         r"ON app\.space_memberships \(current_invite_id\) "
         r"WHERE current_invite_id IS NOT NULL;"),
        ("0007 departure invite partial unique index predicate",
         r"CREATE UNIQUE INDEX "
         r"uq_space_memberships_last_departure_invite "
         r"ON app\.space_memberships "
         r"\(last_departure_invite_id\) "
         r"WHERE last_departure_invite_id IS NOT NULL;"),
        ("0007 current account partial index predicate",
         r"CREATE INDEX ix_space_memberships_current_account "
         r"ON app\.space_memberships "
         r"\(current_account_id, space_id\) "
         r"WHERE current_account_id IS NOT NULL;"),
    ]:
        check(re.search(pattern, flat) is not None, label)
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0007,
        "0007 ", "0007 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0007", 7)
    check(flat.count("'vault_password'") == 1
          and "vault_password" not in scan,
          "0007 reauthentication method literal only in its CHECK")
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0007, "0007 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 1,
          "0007 deferred: 1 bundle-validator constraint trigger")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0007,
        EXPECTED_RETURN_COUNTS_0007, len(EXPECTED_TRIGGERS_0007),
        "0007 ", "0007 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0007, BOUND_MARKERS_0007,
                   "0007 ")

    _check_references_and_instants(check, scan, "0007 ",
                                   expected_references=5)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0007, "0007 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0007, EXPECTED_INDEXES_0007,
        EXPECTED_TRIGGERS_0007, EXPECTED_TABLES_0007,
        EXPECTED_FUNCTIONS_0007,
        "0007 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0007 identifiers fit the 63-byte PostgreSQL limit", "0007 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0007, "0007 ",
                   "0007 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0007(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0007."""
    once = _fixture_once(sql, "0007 ")

    fixtures = [
        ("0007 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"), True),
        ("0007 genesis with a current tuple allowed rejected",
         once("            ) <> 0\n            OR NEW.last_event_at",
              "            ) < 0\n            OR NEW.last_event_at"),
         True),
        ("0007 genesis instant off space creation rejected",
         once("IF space_created IS DISTINCT FROM "
              "NEW.last_event_at THEN",
              "IF space_created IS NOT DISTINCT FROM "
              "NEW.last_event_at THEN"), True),
        ("0007 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0007 join over a current member allowed rejected",
         once("AND OLD.current_account_id IS NULL",
              "AND OLD.current_account_id IS NOT NULL"), True),
        ("0007 departure without a current member rejected",
         once("AND OLD.current_account_id IS NOT NULL",
              "AND OLD.current_account_id IS NULL"), True),
        ("0007 departure tuple off the current tuple rejected",
         once("AND NEW.last_departure_invite_id\n"
              "                    = OLD.current_invite_id",
              "AND NEW.last_departure_invite_id\n"
              "                    <> OLD.current_invite_id"), True),
        ("0007 departure alias reused on rejoin rejected",
         once("AND current_watermark_alias_id\n"
              "                <> last_departure_watermark_alias_id",
              "AND current_watermark_alias_id\n"
              "                = last_departure_watermark_alias_id"),
         True),
        ("0007 departure invite reused on rejoin rejected",
         once("AND current_invite_id <> last_departure_invite_id",
              "AND current_invite_id = last_departure_invite_id"),
         True),
        ("0007 departure attempt reused on rejoin rejected",
         once("AND current_join_attempt_id\n"
              "                <> last_departure_join_attempt_id",
              "AND current_join_attempt_id\n"
              "                = last_departure_join_attempt_id"),
         True),
        ("0007 join after deleted-space departure rejected",
         once("AND last_departure_cause "
              "<> 'system_space_deleted'",
              "AND last_departure_cause "
              "= 'system_space_deleted'"), True),
        ("0007 reauthentication method outside its set rejected",
         once("'vault_password', 'biometric_current_set'",
              "'vault_password', 'biometric_current_set', "
              "'keep_items'"), True),
        ("0007 method axis on a leave allowed rejected",
         once("                last_operation_reauth_method,\n"
              "                last_operation_system_cause\n"
              "            ) = 0\n"
              "            AND last_operation_leave_choice IN (",
              "                last_operation_reauth_method,\n"
              "                last_operation_system_cause\n"
              "            ) = 1\n"
              "            AND last_operation_leave_choice IN ("),
         True),
        ("0007 system withdraw under the wrong cause rejected",
         once("OR last_operation_system_cause\n"
              "                    = 'member_account_closed'",
              "OR last_operation_system_cause\n"
              "                    = 'space_deleted'"), True),
        ("0007 join fence advancing the epoch rejected",
         once("AND last_operation_expected_epoch\n"
              "                        = last_operation_base_epoch\n",
              "AND last_operation_expected_epoch\n"
              "                        = "
              "last_operation_base_epoch + 1\n"), True),
        ("0007 departure fence keeping the epoch rejected",
         once("AND last_operation_expected_epoch\n"
              "                        = "
              "last_operation_base_epoch + 1",
              "AND last_operation_expected_epoch\n"
              "                        = last_operation_base_epoch"),
         True),
        ("0007 operation identifier reused rejected",
         once("OR NEW.last_operation_id\n"
              "                IS NOT DISTINCT FROM "
              "OLD.last_operation_id",
              "OR NEW.last_operation_id\n"
              "                IS DISTINCT FROM "
              "OLD.last_operation_id"), True),
        ("0007 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0007 space identity mutation allowed rejected",
         once("IF NEW.space_id <> OLD.space_id",
              "IF NEW.space_id = OLD.space_id"), True),
        ("0007 backdating window widened rejected",
         once("interval '300 seconds'",
              "interval '3000 seconds'"), True),
        ("0007 shape floor rejoin weakened rejected",
         once("AND generation >= 4", "AND generation >= 3"), True),
        ("0007 generation ceiling widened rejected",
         once("generation BETWEEN 1 AND 1000000000",
              "generation BETWEEN 1 AND 10000000000"), True),
        ("0007 ownership-transfer owner exception dropped "
         "rejected",
         once("THEN NEW.last_operation_member_account_id\n"
              "                ELSE "
              "NEW.last_operation_owner_account_id",
              "THEN NEW.last_operation_owner_account_id\n"
              "                ELSE "
              "NEW.last_operation_owner_account_id"), True),
        ("0007 invite outcome widened at write time rejected",
         once("AND join_outcome IN ('pending', 'accepted')",
              "AND join_outcome IN "
              "('pending', 'accepted', 'rejected')"), True),
        ("0007 validator accepted outcome widened rejected",
         once("AND join_outcome = 'accepted'",
              "AND join_outcome IN ('pending', 'accepted')"), True),
        ("0007 current invite unique predicate dropped rejected",
         once("    WHERE current_invite_id IS NOT NULL;",
              "    WHERE current_invite_id IS NULL;"), True),
        ("0007 deferred validator made immediate rejected",
         once("DEFERRABLE INITIALLY DEFERRED", ""), True),
        ("0007 email column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    email text,"),
         True),
        ("0007 token column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    token text,"),
         True),
        ("0007 name column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    name text,"),
         True),
        ("0007 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.space_memberships "
              "ADD COLUMN extra bigint;\n\nCOMMIT;"), True),
        ("0007 quoted mixed-case identifier rejected",
         once("    space_id uuid NOT NULL,",
              '    "Space_Id" uuid NOT NULL,'), True),
        ("0007 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name policy "
              "'vault_password'\n\nCOMMIT;"), False),
        ("0007 reformat-only accepted",
         once("CREATE TABLE app.space_memberships (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_memberships" (\n'
              '        "space_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0007 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0007 ")
    _assert_fixtures_mutated(sql, fixtures, "0007 ")
    return fixtures


EXPECTED_COLUMNS_0008 = {'space_configurations': [('space_id', 'uuid', True),
 ('owner_account_id', 'uuid', True),
 ('generation', 'bigint', True),
 ('created_at', 'timestamptz', True),
 ('last_event_at', 'timestamptz', True),
 ('member_can_view', 'boolean', True),
 ('member_can_add', 'boolean', True),
 ('member_can_delete_own_items', 'boolean', True),
 ('member_can_delete_space', 'boolean', True),
 ('access_mode', 'text', True),
 ('expiry_duration_secs', 'bigint', False),
 ('expiry_start', 'text', False),
 ('expiry_behavior', 'text', False),
 ('watermark_enabled', 'boolean', True),
 ('cache_enabled', 'boolean', True),
 ('unknown_device_policy', 'text', True),
 ('last_operation_id', 'uuid', False),
 ('last_operation_actor_account_id', 'uuid', False),
 ('last_operation_device_id', 'uuid', False),
 ('last_operation_outcome', 'text', False),
 ('last_operation_resulting_policy_version', 'bigint', False)]}
EXPECTED_CONSTRAINTS_0008 = {'space_configurations': ['pk_space_configurations',
 'fk_space_configurations_space',
 'fk_space_configurations_owner',
 'fk_space_configurations_last_operation_actor',
 'ck_space_configurations_ids_not_nil',
 'ck_space_configurations_generation',
 'ck_space_configurations_whole_seconds',
 'ck_space_configurations_instants',
 'ck_space_configurations_access_mode',
 'ck_space_configurations_expiry_matrix',
 'ck_space_configurations_expiry_duration',
 'ck_space_configurations_expiry_start',
 'ck_space_configurations_expiry_behavior',
 'ck_space_configurations_unknown_device',
 'ck_space_configurations_operation_matrix',
 'ck_space_configurations_operation_outcome',
 'ck_space_configurations_resulting_policy',
 'ck_space_configurations_shape']}
EXPECTED_TABLES_0008 = set(EXPECTED_COLUMNS_0008)
EXPECTED_INDEXES_0008 = set()
EXPECTED_FUNCTIONS_0008 = ['guard_space_configurations',
                           'validate_space_configuration']
EXPECTED_TRIGGERS_0008 = {'trg_space_configurations_guard': (False,
                                    'BEFORE INSERT OR UPDATE OR '
                                    'DELETE',
                                    'space_configurations',
                                    False,
                                    'guard_space_configurations'),
 'trg_space_configurations_valid': (True,
                                    'AFTER INSERT OR UPDATE',
                                    'space_configurations',
                                    True,
                                    'validate_space_configuration')}
EXPECTED_HASHES_0008 = {'constraint:space_configurations.ck_space_configurations_access_mode': '905e680b7bb551f7',
 'constraint:space_configurations.ck_space_configurations_expiry_behavior': 'e50f9a0a44442ae3',
 'constraint:space_configurations.ck_space_configurations_expiry_duration': 'aa78d32382dda4f0',
 'constraint:space_configurations.ck_space_configurations_expiry_matrix': 'f4594d75240646d6',
 'constraint:space_configurations.ck_space_configurations_expiry_start': 'd8506710b7bee35c',
 'constraint:space_configurations.ck_space_configurations_generation': '6b0c29d852d8a2d5',
 'constraint:space_configurations.ck_space_configurations_ids_not_nil': '7cd24f56654af0c5',
 'constraint:space_configurations.ck_space_configurations_instants': 'd4c47024b381aa8d',
 'constraint:space_configurations.ck_space_configurations_operation_matrix': 'c95d3f2b6ce2743e',
 'constraint:space_configurations.ck_space_configurations_operation_outcome': '05c5551d7d8e0b14',
 'constraint:space_configurations.ck_space_configurations_resulting_policy': '1fef7fb38ef56a66',
 'constraint:space_configurations.ck_space_configurations_shape': '9d745bfcea5caf75',
 'constraint:space_configurations.ck_space_configurations_unknown_device': '529d4d0ae987d274',
 'constraint:space_configurations.ck_space_configurations_whole_seconds': '0618ace77010a367',
 'constraint:space_configurations.fk_space_configurations_last_operation_actor': '86d31a10d267a579',
 'constraint:space_configurations.fk_space_configurations_owner': 'c6f96f029164f544',
 'constraint:space_configurations.fk_space_configurations_space': '459d74a1234375da',
 'constraint:space_configurations.pk_space_configurations': 'a36c627031836c7f',
 'function-body:guard_space_configurations': '5e55c035c0331237',
 'function-body:validate_space_configuration': '6390496dcf91e658',
 'function:guard_space_configurations': 'd19ecb1e3620da90',
 'function:validate_space_configuration': 'a25813d0f2242a93',
 'migration:normalized': '3b6d03fffcd6f499',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_configurations': 'e6e93fff5c96056f',
 'trigger:trg_space_configurations_guard': '05fce5c551b54d33',
 'trigger:trg_space_configurations_valid': '176c3a17b86da86f'}
EXPECTED_KINDS_0008 = ['begin',
 'table',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0008 = {
    'guard_space_configurations': 1,
    'validate_space_configuration': 1,
}

# Slice 0008 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the
# configuration row must never carry. The base list already
# covers secret, plaintext, token, email, filename and
# password; "policy" stays allowed as a word because the
# resulting-policy-version axis is part of the record, while
# the current policy version, delete mode, changed fields and
# evidence axes are asserted absent separately below.
FORBIDDEN_WORDS_0008 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe",
]
MARKERS_0008 = [
    ("SC-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("SC-B1 genesis instant equals space creation instant",
     "space_created IS DISTINCT FROM NEW.created_at", 1),
    ("SC-B1 genesis owner matches the space row",
     "space_owner <> NEW.owner_account_id", 1),
    ("SC-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("SC-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("SC-B2 fresh operation identifier",
     "NEW.last_operation_id IS NOT DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("SC-B2 actor is the current owner",
     "NEW.last_operation_actor_account_id <> space_owner", 1),
    ("SC-B2 applied exactly when the axes differ",
     "axes_changed <> (NEW.last_operation_outcome = 'applied')",
     1),
    ("SC-B2 resulting policy version never moves backwards",
     "< OLD.last_operation_resulting_policy_version", 1),
    ("SC-B2 resulting policy version rises on applied",
     "<= OLD.last_operation_resulting_policy_version", 1),
    ("SC-B2 owner continuity in both transitions",
     "NEW.owner_account_id <> space_owner", 2),
    ("SC-B2 pure transfer keeps the axes exact",
     "OR axes_changed OR NEW.last_event_at", 1),
    ("SC-B2 pure transfer keeps the last operation exact",
     "NEW.last_operation_id IS DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("SC-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("SC-B2 live policy version read under the space share lock",
     "SELECT owner_account_id, policy_version INTO space_owner, "
     "space_policy FROM app.spaces WHERE space_id = "
     "NEW.space_id FOR SHARE", 1),
    ("SC-B2 no_change resulting equals the live policy version",
     "NEW.last_operation_outcome = 'no_change' AND "
     "NEW.last_operation_resulting_policy_version "
     "<> space_policy", 1),
    ("SC-B2 applied resulting is the live version or one past",
     "NEW.last_operation_outcome = 'applied' AND "
     "NEW.last_operation_resulting_policy_version "
     "NOT IN (space_policy, space_policy + 1)", 1),
    ("SC-B1/SC-B2/SC-B3 share locks spaces then membership",
     "FOR SHARE", 3),
    ("SC-B3 membership share lock after the spaces lock",
     "FROM app.space_memberships WHERE space_id = "
     "NEW.space_id FOR SHARE", 1),
    ("SC-B3 time-limited deadline gate",
     "NEW.access_mode = 'time_limited'", 1),
    ("SC-B3 no expiry edit after the current deadline",
     "old_deadline <= event_epoch", 1),
    ("SC-B3 proposed deadline after the event instant",
     "new_deadline <= event_epoch", 2),
    ("SC-B3 counting start fixed beside a joined member",
     "OLD.expiry_start <> NEW.expiry_start", 1),
    ("SC-B3 newly added expiry counts only from join",
     "NEW.expiry_start = 'from_creation'", 1),
    ("SC-B3 join instant read from the membership row",
     "FROM app.space_memberships", 1),
    ("SC-B5 owner matches at commit",
     "c_owner <> space_owner", 1),
    ("SC-B5 resulting policy version not past the live one",
     "c_resulting_policy > space_policy", 1),
    ("SC-B5 ledger entry for the last operation at commit",
     "FROM app.space_operation_ledger_entries", 1),
    ("SC-B5 ledger entry per queued snapshot, null skipped",
     "NEW.last_operation_id IS NOT NULL AND NOT EXISTS "
     "( SELECT 1 FROM app.space_operation_ledger_entries "
     "WHERE space_id = space_key AND operation_id = "
     "NEW.last_operation_id )", 1),
    ("SC-B5 generation floor at commit", "c_generation < 2", 1),
]
BOUND_MARKERS_0008 = [
    ("generation ceiling 1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("resulting policy-version ceiling 1000000000",
     r"last_operation_resulting_policy_version "
     r"BETWEEN 1 AND 1000000000", 1),
    ("applied resulting policy-version floor 2",
     r"last_operation_resulting_policy_version >= 2", 1),
    ("expiry duration draft ceiling 315360000",
     r"expiry_duration_secs BETWEEN 1 AND 315360000", 1),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
    ("shape floor recorded operation 2", r"generation >= 2", 1),
]


def validate_0008(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0008."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0008 no ALTER in slice 0008 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0008 ")
    check("after slice 0001" in lower
          and "slice 0007" in lower,
          "0008 header states the slice 0001 and 0007 "
          "dependencies")
    _check_guard_markers(
        check, sql, "0008",
        ("SC-B1", "SC-B2", "SC-B3", "SC-B4", "SC-B5",
         "SC-B6"))

    check(kinds == EXPECTED_KINDS_0008,
          f"0008 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0008, "0008 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0008, EXPECTED_COLUMNS_0008,
        EXPECTED_CONSTRAINTS_0008, "0008 ",
        f"0008 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "delete_mode", "changed_fields",
                   "evidence"):
        check(absent not in scan,
              f"0008 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0008,
          "0008 no secondary index, the primary key is the "
          f"only unique (found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0008,
        "0008 ", "0008 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0008", 11)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0008, "0008 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0008 deferred: owner composite foreign key plus "
          "bundle-validator constraint trigger")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0008,
        EXPECTED_RETURN_COUNTS_0008, len(EXPECTED_TRIGGERS_0008),
        "0008 ", "0008 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0008, BOUND_MARKERS_0008,
                   "0008 ")

    _check_references_and_instants(check, scan, "0008 ",
                                   expected_references=3)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0008, "0008 ")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0008, EXPECTED_INDEXES_0008,
        EXPECTED_TRIGGERS_0008, EXPECTED_TABLES_0008,
        EXPECTED_FUNCTIONS_0008,
        "0008 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0008 identifiers fit the 63-byte PostgreSQL limit",
        "0008 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0008, "0008 ",
                   "0008 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0008(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0008."""
    once = _fixture_once(sql, "0008 ")

    fixtures = [
        ("0008 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"), True),
        ("0008 genesis with a last operation allowed rejected",
         once("            ) <> 0\n"
              "            OR NEW.created_at <> NEW.last_event_at",
              "            ) < 0\n"
              "            OR NEW.created_at <> NEW.last_event_at"),
         True),
        ("0008 genesis instant off space creation rejected",
         once("space_created IS DISTINCT FROM NEW.created_at",
              "space_created IS NOT DISTINCT FROM NEW.created_at"),
         True),
        ("0008 genesis owner off the space owner rejected",
         once("OR space_owner <> NEW.owner_account_id",
              "OR space_owner = NEW.owner_account_id"), True),
        ("0008 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0008 applied unchanged or no_change changed rejected",
         once("                OR axes_changed\n"
              "                    <> "
              "(NEW.last_operation_outcome = 'applied')",
              "                OR axes_changed\n"
              "                    = "
              "(NEW.last_operation_outcome = 'applied')"), True),
        ("0008 resulting policy version moving backwards "
         "rejected",
         once("                            < "
              "OLD.last_operation_resulting_policy_version",
              "                            > "
              "OLD.last_operation_resulting_policy_version"), True),
        ("0008 applied without a policy-version rise rejected",
         once("<= OLD.last_operation_resulting_policy_version",
              "< OLD.last_operation_resulting_policy_version"),
         True),
        ("0008 resulting policy version past the live one "
         "rejected",
         once("c_resulting_policy > space_policy",
              "c_resulting_policy < space_policy"), True),
        ("0008 ownership transfer with axes changed rejected",
         once("                OR axes_changed\n",
              "                OR axes_changed IS NULL\n"), True),
        ("0008 ownership transfer with last operation moved "
         "rejected",
         once("                OR NEW.last_operation_id\n"
              "                    IS DISTINCT FROM "
              "OLD.last_operation_id",
              "                OR NEW.last_operation_id\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.last_operation_id"), True),
        ("0008 ownership transfer with event instant moved "
         "rejected",
         once("OR NEW.last_event_at <> OLD.last_event_at",
              "OR NEW.last_event_at = OLD.last_event_at"), True),
        ("0008 expiry edited after its deadline rejected",
         once("AND old_deadline <= event_epoch",
              "AND old_deadline > event_epoch"), True),
        ("0008 counting start changed after join rejected",
         once("AND OLD.expiry_start\n"
              "                                    "
              "<> NEW.expiry_start",
              "AND OLD.expiry_start\n"
              "                                    "
              "= NEW.expiry_start"), True),
        ("0008 expiry added from creation after join rejected",
         once("AND NEW.expiry_start\n"
              "                                    "
              "= 'from_creation'",
              "AND NEW.expiry_start\n"
              "                                    "
              "= 'from_join'"), True),
        ("0008 time-limited deadline already arrived rejected",
         once("                AND new_deadline <= event_epoch\n"
              "            THEN",
              "                AND new_deadline > event_epoch\n"
              "            THEN"), True),
        ("0008 proposed deadline at the event instant rejected",
         once("OR (new_deadline IS NOT NULL\n"
              "                        AND new_deadline "
              "<= event_epoch)",
              "OR (new_deadline IS NOT NULL\n"
              "                        AND new_deadline "
              "> event_epoch)"), True),
        ("0008 time-limited without an expiry rejected",
         once("access_mode <> 'time_limited'",
              "access_mode = 'time_limited'"), True),
        ("0008 half expiry triple rejected",
         once("        ) IN (0, 3)", "        ) IN (0, 2, 3)"),
         True),
        ("0008 operation identifier reused rejected",
         once("IS NOT DISTINCT FROM OLD.last_operation_id",
              "IS DISTINCT FROM OLD.last_operation_id"), True),
        ("0008 actor not the current owner rejected",
         once("                OR "
              "NEW.last_operation_actor_account_id\n"
              "                    <> space_owner",
              "                OR "
              "NEW.last_operation_actor_account_id\n"
              "                    = space_owner"), True),
        ("0008 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0008 space identity mutation allowed rejected",
         once("IF NEW.space_id <> OLD.space_id",
              "IF NEW.space_id = OLD.space_id"), True),
        ("0008 backdating window widened rejected",
         once("interval '300 seconds'",
              "interval '3000 seconds'"), True),
        ("0008 expiry duration ceiling widened rejected",
         once("expiry_duration_secs BETWEEN 1 AND 315360000",
              "expiry_duration_secs BETWEEN 1 AND 3153600000"),
         True),
        ("0008 applied resulting policy floor weakened rejected",
         once("last_operation_resulting_policy_version >= 2",
              "last_operation_resulting_policy_version >= 1"),
         True),
        ("0008 ledger entry check dropped at commit rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"), True),
        ("0008 intermediate operation ledger entry dropped "
         "behind the final row rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id = c_operation_id"), True),
        ("0008 snapshot ledger check inverted to null only "
         "rejected",
         once("OR (NEW.last_operation_id IS NOT NULL\n"
              "            AND NOT EXISTS (",
              "OR (NEW.last_operation_id IS NULL\n"
              "            AND NOT EXISTS ("), True),
        ("0008 membership share lock dropped rejected",
         once("            SELECT current_joined_at "
              "INTO member_joined\n"
              "                FROM app.space_memberships\n"
              "                WHERE space_id = NEW.space_id "
              "FOR SHARE;",
              "            SELECT current_joined_at "
              "INTO member_joined\n"
              "                FROM app.space_memberships\n"
              "                WHERE space_id = NEW.space_id;"),
         True),
        ("0008 spaces policy-version share lock dropped "
         "rejected",
         once("            WHERE space_id = NEW.space_id "
              "FOR SHARE;\n"
              "        IF space_owner IS NULL "
              "OR space_policy IS NULL THEN",
              "            WHERE space_id = NEW.space_id;\n"
              "        IF space_owner IS NULL "
              "OR space_policy IS NULL THEN"), True),
        ("0008 no_change resulting off the live policy "
         "version rejected",
         once("                    "
              "NEW.last_operation_outcome = 'no_change'\n"
              "                    AND "
              "NEW.last_operation_resulting_policy_version\n"
              "                        <> space_policy",
              "                    "
              "NEW.last_operation_outcome = 'no_change'\n"
              "                    AND "
              "NEW.last_operation_resulting_policy_version\n"
              "                        = space_policy"), True),
        ("0008 applied resulting jumping past one advance "
         "rejected",
         once("NOT IN (space_policy, space_policy + 1)",
              "NOT IN (space_policy, space_policy + 2)"), True),
        ("0008 applied resulting stale below the live "
         "version rejected",
         once("NOT IN (space_policy, space_policy + 1)",
              "NOT IN (space_policy - 1, space_policy)"), True),
        ("0008 owner foreign key made immediate rejected",
         once("        ON DELETE RESTRICT ON UPDATE NO ACTION\n"
              "        DEFERRABLE INITIALLY DEFERRED,",
              "        ON DELETE RESTRICT ON UPDATE NO ACTION,"),
         True),
        ("0008 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_configuration();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_configuration();"), True),
        ("0008 email column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    email text,"),
         True),
        ("0008 token column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    token text,"),
         True),
        ("0008 name column rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n    name text,"),
         True),
        ("0008 ALTER added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.space_configurations "
              "ADD COLUMN extra bigint;\n\nCOMMIT;"), True),
        ("0008 quoted mixed-case identifier rejected",
         once("    space_id uuid NOT NULL,",
              '    "Space_Id" uuid NOT NULL,'), True),
        ("0008 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email name policy\n"
              "\nCOMMIT;"), False),
        ("0008 reformat-only accepted",
         once("CREATE TABLE app.space_configurations (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_configurations" (\n'
              '        "space_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0008 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0008 ")
    _assert_fixtures_mutated(sql, fixtures, "0008 ")
    return fixtures



EXPECTED_COLUMNS_0009 = {'space_item_uploads': [('upload_id', 'uuid', True),
                        ('space_id', 'uuid', True),
                        ('item_id', 'uuid', True),
                        ('reserve_operation_id', 'uuid', True),
                        ('actor_account_id', 'uuid', True),
                        ('device_id', 'uuid', True),
                        ('owner_at_reserve_account_id', 'uuid', True),
                        ('destination_connection_id', 'uuid', True),
                        ('epoch', 'bigint', True),
                        ('policy_version', 'bigint', True),
                        ('bundle_original_bytes', 'numeric', False),
                        ('bundle_optimized_bytes', 'numeric', False),
                        ('bundle_preview_bytes', 'numeric', False),
                        ('quota_bytes', 'numeric', True),
                        ('provider_reserved', 'boolean', True),
                        ('reserved_at', 'timestamptz', True),
                        ('deadline_at', 'timestamptz', True),
                        ('max_evidence_window_secs', 'bigint', True),
                        ('state', 'text', True),
                        ('generation', 'bigint', True),
                        ('committed_at', 'timestamptz', False),
                        ('cleanup_cause', 'text', False),
                        ('cleanup_since_at', 'timestamptz', False),
                        ('closed_at', 'timestamptz', False),
                        ('last_event_at', 'timestamptz', True),
                        ('last_operation_id', 'uuid', False),
                        ('last_operation_kind', 'text', False),
                        ('last_operation_actor_account_id',
                         'uuid',
                         False),
                        ('last_operation_abort_cause', 'text', False)]}
EXPECTED_CONSTRAINTS_0009 = {'space_item_uploads': ['pk_space_item_uploads',
                        'uq_space_item_uploads_space_reserve_operation',
                        'fk_space_item_uploads_space',
                        'fk_space_item_uploads_actor',
                        'fk_space_item_uploads_owner_at_reserve',
                        'fk_space_item_uploads_last_operation_actor',
                        'ck_space_item_uploads_ids_not_nil',
                        'ck_space_item_uploads_epoch',
                        'ck_space_item_uploads_policy_version',
                        'ck_space_item_uploads_generation',
                        'ck_space_item_uploads_bundle',
                        'ck_space_item_uploads_bundle_integer',
                        'ck_space_item_uploads_whole_seconds',
                        'ck_space_item_uploads_reservation_window',
                        'ck_space_item_uploads_max_evidence_window',
                        'ck_space_item_uploads_state',
                        'ck_space_item_uploads_cleanup_cause',
                        'ck_space_item_uploads_last_operation_kind',
                        'ck_space_item_uploads_last_operation_abort_cause',
                        'ck_space_item_uploads_generation_state',
                        'ck_space_item_uploads_state_matrix',
                        'ck_space_item_uploads_cleanup_window',
                        'ck_space_item_uploads_last_operation_matrix']}
EXPECTED_TABLES_0009 = set(EXPECTED_COLUMNS_0009)
EXPECTED_INDEXES_0009 = {'ix_space_item_uploads_reserved_deadline',
                         'uq_space_item_uploads_committed_item'}
EXPECTED_FUNCTIONS_0009 = ['guard_space_item_uploads',
                           'validate_space_item_upload']
EXPECTED_TRIGGERS_0009 = {'trg_space_item_uploads_guard': (False,
                                    'BEFORE INSERT OR UPDATE OR '
                                    'DELETE',
                                    'space_item_uploads',
                                    False,
                                    'guard_space_item_uploads'),
 'trg_space_item_uploads_valid': (True,
                                    'AFTER INSERT OR UPDATE',
                                    'space_item_uploads',
                                    True,
                                    'validate_space_item_upload')}
EXPECTED_HASHES_0009 = {'constraint:space_item_uploads.ck_space_item_uploads_bundle': '992ea0a1f80d83f9',
 'constraint:space_item_uploads.ck_space_item_uploads_bundle_integer': 'b2120592f9022742',
 'constraint:space_item_uploads.ck_space_item_uploads_cleanup_cause': '2d56c842cd8e3898',
 'constraint:space_item_uploads.ck_space_item_uploads_cleanup_window': '5e7995796cafcaca',
 'constraint:space_item_uploads.ck_space_item_uploads_epoch': 'fdbe487665a27544',
 'constraint:space_item_uploads.ck_space_item_uploads_generation': '6220cfc006a27c41',
 'constraint:space_item_uploads.ck_space_item_uploads_generation_state': '50b9950ce91cab09',
 'constraint:space_item_uploads.ck_space_item_uploads_ids_not_nil': 'd8e35949caf428a0',
 'constraint:space_item_uploads.ck_space_item_uploads_last_operation_abort_cause': 'd116c76c1a897890',
 'constraint:space_item_uploads.ck_space_item_uploads_last_operation_kind': 'e7dc48630284e074',
 'constraint:space_item_uploads.ck_space_item_uploads_last_operation_matrix': '86f3e7c7c2e1c22a',
 'constraint:space_item_uploads.ck_space_item_uploads_max_evidence_window': '01b95e474f61171d',
 'constraint:space_item_uploads.ck_space_item_uploads_policy_version': '2007fabab6edb524',
 'constraint:space_item_uploads.ck_space_item_uploads_reservation_window': '800143967115a1a3',
 'constraint:space_item_uploads.ck_space_item_uploads_state': '34b51a71b2984d23',
 'constraint:space_item_uploads.ck_space_item_uploads_state_matrix': '5e6e810440b1a257',
 'constraint:space_item_uploads.ck_space_item_uploads_whole_seconds': '45e6ba1492cc2de9',
 'constraint:space_item_uploads.fk_space_item_uploads_actor': 'be11c529aa5e15c9',
 'constraint:space_item_uploads.fk_space_item_uploads_last_operation_actor': '4464b07b7352e861',
 'constraint:space_item_uploads.fk_space_item_uploads_owner_at_reserve': '8ad2371662c305ae',
 'constraint:space_item_uploads.fk_space_item_uploads_space': '58fc2ade897a4ff5',
 'constraint:space_item_uploads.pk_space_item_uploads': '5ed117e6ebe97ce6',
 'constraint:space_item_uploads.uq_space_item_uploads_space_reserve_operation': '48a58ab811445dd1',
 'function-body:guard_space_item_uploads': 'b6a5df3e6e18b73e',
 'function-body:validate_space_item_upload': '0e63d0f083ac1167',
 'function:guard_space_item_uploads': '142c4306e6342f04',
 'function:validate_space_item_upload': '354c309f9b4c4bec',
 'index:ix_space_item_uploads_reserved_deadline': '6ff9a2c9b76a69af',
 'index:uq_space_item_uploads_committed_item': '40b2f64b80de0c17',
 'migration:normalized': '9cf1e76ff9de8f3b',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_item_uploads': '1e4b60a2a1c42c97',
 'trigger:trg_space_item_uploads_guard': '934244b046447545',
 'trigger:trg_space_item_uploads_valid': '53451a8a43265e87'}
EXPECTED_KINDS_0009 = ['begin',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0009 = {
    'guard_space_item_uploads': 1,
    'validate_space_item_upload': 1,
}

# Slice 0009 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the upload row
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password; "evidence"
# is forbidden as a standalone word only, because the
# max_evidence_window_secs axis of the domain record carries
# it inside a longer identifier, and "provider" and
# "destination" stay allowed because the provider_reserved
# flag and the destination connection axis are part of the
# record. Prefixed or suffixed variants are asserted absent
# separately in validate_0009.
FORBIDDEN_WORDS_0009 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "integrity",
]
MARKERS_0009 = [
    ("UP-B1 genesis reserved only", "NEW.state <> 'reserved'", 1),
    ("UP-B1 genesis generation 0", "NEW.generation <> 0", 1),
    ("UP-B1 genesis event instant equals reserve instant",
     "NEW.last_event_at <> NEW.reserved_at", 1),
    ("UP-B1/UP-B3/UP-B5 snapshot owner matches the live owner",
     "space_owner <> NEW.owner_at_reserve_account_id", 3),
    ("UP-B1/UP-B3/UP-B5 snapshot epoch matches the live epoch",
     "space_epoch <> NEW.epoch", 3),
    ("UP-B1/UP-B3/UP-B5 snapshot policy version matches live",
     "space_policy <> NEW.policy_version", 3),
    ("UP-B1/UP-B3/UP-B5 spaces share lock genesis/commit/valid",
     "FROM app.spaces WHERE space_id = NEW.space_id FOR SHARE",
     3),
    ("UP-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("UP-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("UP-B2 bundle axis immutable",
     "NEW.bundle_original_bytes IS DISTINCT FROM "
     "OLD.bundle_original_bytes", 1),
    ("UP-B2 quota total immutable",
     "NEW.quota_bytes <> OLD.quota_bytes", 1),
    ("UP-B2 fence epoch immutable", "NEW.epoch <> OLD.epoch", 1),
    ("UP-B2 destination immutable",
     "NEW.destination_connection_id "
     "<> OLD.destination_connection_id", 1),
    ("UP-B2 reserved to committed transition",
     "OLD.state = 'reserved' AND NEW.state = 'committed'", 1),
    ("UP-B2 reserved to cleanup_pending transition",
     "OLD.state = 'reserved' AND NEW.state = 'cleanup_pending'",
     1),
    ("UP-B2 cleanup_pending to closed transition",
     "OLD.state = 'cleanup_pending' AND NEW.state = 'closed'",
     1),
    ("UP-B2 close keeps the cleanup cause exact",
     "NEW.cleanup_cause = OLD.cleanup_cause", 1),
    ("UP-B2 close keeps the cleanup instant exact",
     "NEW.cleanup_since_at = OLD.cleanup_since_at", 1),
    ("UP-B2 close keeps the last operation exact",
     "NEW.last_operation_id IS NOT DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("UP-B3/UP-B5 live fence on commit guard and validator",
     "IF NEW.state = 'committed' THEN", 2),
    ("UP-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("UP-B5 ledger entry for the reserve operation",
     "AND operation_id = NEW.reserve_operation_id", 1),
    ("UP-B5 ledger entry for the snapshot last operation",
     "operation_id = NEW.last_operation_id", 1),
    ("UP-B5 space operation ledger read per snapshot",
     "FROM app.space_operation_ledger_entries", 2),
    ("UP-B5 quota binding and correspondence read",
     "FROM app.account_quota_ledger_entries", 2),
    ("UP-B5 quota binding is the item entry",
     "entry_kind = 'item'", 1),
    ("UP-B5 quota entry of this item", "entry_id = NEW.item_id",
     2),
    ("UP-B5 quota binding bytes equal the quota total",
     "bytes = NEW.quota_bytes", 1),
    ("UP-B5 quota binding bundle axis exact",
     "bundle_original_bytes IS NOT DISTINCT FROM "
     "NEW.bundle_original_bytes", 1),
    ("UP-B5 quota binding provider flag exact",
     "provider_reserved = NEW.provider_reserved", 1),
    ("UP-B5 correspondence judged on the final row only",
     "c_generation = NEW.generation", 1),
    ("UP-B5 reserved and cleanup keep the quota reserved",
     "c_state IN ( 'reserved', 'cleanup_pending' ) "
     "AND state = 'reserved'", 1),
    ("UP-B5 committed quota used", "state = 'used'", 1),
    ("UP-B5 committed quota released only after conversion",
     "converted_at IS NOT NULL", 1),
    ("UP-B5 closed quota released by upload close",
     "release_cause = 'upload_closed'", 1),
    ("UP-B3 commit before the deadline",
     "committed_at < deadline_at", 1),
    ("UP-B3 expiry at or after the deadline",
     "cleanup_cause = 'expired' "
     "AND cleanup_since_at >= deadline_at", 1),
    ("UP-B2 close never before the cleanup instant",
     "closed_at >= cleanup_since_at", 1),
    ("UP-B2 last operation never reuses the reserve operation",
     "last_operation_id <> reserve_operation_id", 1),
    ("UP-B2 system abort carries no actor",
     "last_operation_actor_account_id IS NULL", 1),
    ("UP-B2 abort cause equals the cleanup cause",
     "last_operation_abort_cause = cleanup_cause", 1),
    ("UP-B2 commit and cancel actor is the actor",
     "last_operation_actor_account_id = actor_account_id", 2),
    ("UP-B2 partial unique committed item",
     "WHERE state = 'committed'", 1),
    ("UP-B2 partial index reserved deadline",
     "WHERE state = 'reserved'", 1),
    ("UP-B2 unique reserve operation per space",
     "UNIQUE (space_id, reserve_operation_id)", 1),
    ("UP-B2 primary key upload", "PRIMARY KEY (upload_id)", 1),
]
BOUND_MARKERS_0009 = [
    ("generation range 0..2", r"generation BETWEEN 0 AND 2", 1),
    ("epoch ceiling 4294967295",
     r"epoch BETWEEN 1 AND 4294967295", 1),
    ("policy_version ceiling 1000000000",
     r"policy_version BETWEEN 1 AND 1000000000", 1),
    ("evidence window ceiling 900",
     r"max_evidence_window_secs BETWEEN 1 AND 900", 1),
    ("reservation window ceiling 86400",
     r"BETWEEN 1 AND 86400", 1),
    ("byte ceiling 2^64-1 on bundle and quota axes",
     r"18446744073709551615", 4),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
]


def validate_0009(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0009."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0009 no ALTER in slice 0009 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0009 ")
    check("after slice 0001" in lower
          and "slice 0006" in lower,
          "0009 header states the slice 0001 and 0006 "
          "dependencies")
    _check_guard_markers(
        check, sql, "0009",
        ("UP-B1", "UP-B2", "UP-B3", "UP-B4", "UP-B5",
         "UP-B6"))

    check(kinds == EXPECTED_KINDS_0009,
          f"0009 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0009, "0009 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0009, EXPECTED_COLUMNS_0009,
        EXPECTED_CONSTRAINTS_0009, "0009 ",
        f"0009 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "reservation_ttl"):
        check(absent not in scan,
              f"0009 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0009,
          "0009 partial unique committed item plus partial "
          "reserved deadline index only "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0009,
        "0009 ", "0009 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0009", 10)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0009, "0009 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 1,
          "0009 deferred: bundle-validator constraint trigger "
          "only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0009,
        EXPECTED_RETURN_COUNTS_0009, len(EXPECTED_TRIGGERS_0009),
        "0009 ", "0009 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0009, BOUND_MARKERS_0009,
                   "0009 ")

    _check_references_and_instants(check, scan, "0009 ",
                                   expected_references=4)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0009, "0009 ")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0009 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0009 absent in code: '*_token' identifier")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0009, EXPECTED_INDEXES_0009,
        EXPECTED_TRIGGERS_0009, EXPECTED_TABLES_0009,
        EXPECTED_FUNCTIONS_0009,
        "0009 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0009 identifiers fit the 63-byte PostgreSQL limit",
        "0009 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0009, "0009 ",
                   "0009 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0009(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0009."""
    once = _fixture_once(sql, "0009 ")
    nth = _fixture_nth(sql, "0009 ")

    def add_column(column: str) -> str:
        return once(
            "    upload_id uuid NOT NULL,",
            f"    upload_id uuid NOT NULL,\n    {column} text,")

    fixtures = [
        ("0009 genesis generation 1 allowed rejected",
         once("NEW.generation <> 0", "NEW.generation <> 1"), True),
        ("0009 genesis committed allowed rejected",
         once("NEW.state <> 'reserved'",
              "NEW.state = 'reserved'"), True),
        ("0009 genesis with a last operation allowed rejected",
         once("            ) <> 0\n"
              "            OR NEW.last_event_at <> NEW.reserved_at",
              "            ) < 0\n"
              "            OR NEW.last_event_at <> NEW.reserved_at"),
         True),
        ("0009 genesis fence epoch off the live epoch rejected",
         nth("space_epoch <> NEW.epoch",
             "space_epoch = NEW.epoch", 1), True),
        ("0009 genesis policy version off the live one rejected",
         nth("space_policy <> NEW.policy_version",
             "space_policy = NEW.policy_version", 1), True),
        ("0009 genesis owner off the live owner rejected",
         nth("space_owner <> NEW.owner_at_reserve_account_id",
             "space_owner = NEW.owner_at_reserve_account_id", 1),
         True),
        ("0009 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0009 reserved jumps straight to closed rejected",
         once("OLD.state = 'cleanup_pending'\n"
              "                AND NEW.state = 'closed'",
              "OLD.state = 'reserved'\n"
              "                AND NEW.state = 'closed'"), True),
        ("0009 commit at the deadline allowed rejected",
         once("AND committed_at < deadline_at",
              "AND committed_at <= deadline_at"), True),
        ("0009 commit fence epoch off the live epoch rejected",
         nth("space_epoch <> NEW.epoch",
             "space_epoch = NEW.epoch", 2), True),
        ("0009 commit owner off the live owner rejected",
         nth("space_owner <> NEW.owner_at_reserve_account_id",
             "space_owner = NEW.owner_at_reserve_account_id", 2),
         True),
        ("0009 live fence demanded on cancel abort close "
         "rejected",
         once("IF NEW.state = 'committed' THEN",
              "IF NEW.state <> 'reserved' THEN"), True),
        ("0009 expiry before the deadline allowed rejected",
         once("cleanup_cause = 'expired'\n"
              "                    AND cleanup_since_at "
              ">= deadline_at",
              "cleanup_cause = 'expired'\n"
              "                    AND cleanup_since_at "
              ">= reserved_at"), True),
        ("0009 close before the cleanup instant allowed "
         "rejected",
         once("AND closed_at >= cleanup_since_at",
              "AND closed_at >= reserved_at"), True),
        ("0009 close changing the cleanup cause rejected",
         once("AND NEW.cleanup_cause = OLD.cleanup_cause",
              "AND NEW.cleanup_cause <> OLD.cleanup_cause"), True),
        ("0009 close changing the last operation rejected",
         once("AND NEW.last_operation_id\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.last_operation_id",
              "AND NEW.last_operation_id\n"
              "                    IS DISTINCT FROM "
              "OLD.last_operation_id"), True),
        ("0009 bundle axis edited after genesis rejected",
         once("OR NEW.bundle_original_bytes\n"
              "                IS DISTINCT FROM "
              "OLD.bundle_original_bytes",
              "OR NEW.bundle_original_bytes\n"
              "                IS NOT DISTINCT FROM "
              "OLD.bundle_original_bytes"), True),
        ("0009 quota total edited after genesis rejected",
         once("OR NEW.quota_bytes <> OLD.quota_bytes",
              "OR NEW.quota_bytes = OLD.quota_bytes"), True),
        ("0009 fence epoch edited after genesis rejected",
         once("OR NEW.epoch <> OLD.epoch",
              "OR NEW.epoch = OLD.epoch"), True),
        ("0009 destination edited after genesis rejected",
         once("OR NEW.destination_connection_id\n"
              "                <> OLD.destination_connection_id",
              "OR NEW.destination_connection_id\n"
              "                = OLD.destination_connection_id"),
         True),
        ("0009 bundle sum off the quota total rejected",
         once("            + COALESCE(bundle_preview_bytes, 0) "
              "= quota_bytes",
              "            + COALESCE(bundle_preview_bytes, 0) "
              ">= quota_bytes"), True),
        ("0009 preview-only bundle allowed rejected",
         once("(bundle_original_bytes IS NOT NULL\n"
              "            OR bundle_optimized_bytes IS NOT NULL)",
              "(bundle_original_bytes IS NOT NULL\n"
              "            OR bundle_optimized_bytes IS NOT NULL\n"
              "            OR bundle_preview_bytes IS NOT NULL)"),
         True),
        ("0009 bundle axis zero allowed rejected",
         once("OR bundle_original_bytes\n"
              "                BETWEEN 1 AND 18446744073709551615",
              "OR bundle_original_bytes\n"
              "                BETWEEN 0 AND 18446744073709551615"),
         True),
        ("0009 bundle axis fraction allowed rejected",
         once("OR (bundle_original_bytes\n"
              "                    = trunc(bundle_original_bytes)",
              "OR (bundle_original_bytes\n"
              "                    >= trunc(bundle_original_bytes)"),
         True),
        ("0009 bundle axis infinity allowed rejected",
         once("AND bundle_original_bytes < 'Infinity'::numeric",
              "AND bundle_original_bytes <= 'Infinity'::numeric"),
         True),
        ("0009 evidence window ceiling widened to 901 rejected",
         once("max_evidence_window_secs BETWEEN 1 AND 900",
              "max_evidence_window_secs BETWEEN 1 AND 901"), True),
        ("0009 reservation window widened to 86401 rejected",
         once("BETWEEN 1 AND 86400", "BETWEEN 1 AND 86401"), True),
        ("0009 generation ceiling widened rejected",
         once("generation BETWEEN 0 AND 2",
              "generation BETWEEN 0 AND 3"), True),
        ("0009 epoch ceiling widened rejected",
         once("epoch BETWEEN 1 AND 4294967295",
              "epoch BETWEEN 1 AND 4294967296"), True),
        ("0009 policy version ceiling widened rejected",
         once("policy_version BETWEEN 1 AND 1000000000",
              "policy_version BETWEEN 1 AND 10000000000"), True),
        ("0009 last operation reusing the reserve operation "
         "rejected",
         once("OR last_operation_id <> reserve_operation_id",
              "OR last_operation_id = reserve_operation_id"), True),
        ("0009 system abort carrying an actor rejected",
         once("AND last_operation_actor_account_id IS NULL",
              "AND last_operation_actor_account_id IS NOT NULL"),
         True),
        ("0009 abort cause off the cleanup cause rejected",
         once("AND last_operation_abort_cause = cleanup_cause",
              "AND last_operation_abort_cause <> cleanup_cause"),
         True),
        ("0009 expired carrying a last operation rejected",
         once("AND cleanup_cause = 'expired'\n"
              "                AND num_nonnulls(\n"
              "                    last_operation_id, "
              "last_operation_kind,\n"
              "                    last_operation_actor_account_id,\n"
              "                    last_operation_abort_cause\n"
              "                ) = 0",
              "AND cleanup_cause = 'expired'\n"
              "                AND num_nonnulls(\n"
              "                    last_operation_id, "
              "last_operation_kind,\n"
              "                    last_operation_actor_account_id,\n"
              "                    last_operation_abort_cause\n"
              "                ) = 4"), True),
        ("0009 commit actor off the actor rejected",
         nth("last_operation_actor_account_id\n"
             "                    = actor_account_id",
             "last_operation_actor_account_id\n"
             "                    <> actor_account_id", 1), True),
        ("0009 partial unique committed predicate dropped "
         "rejected",
         once("    WHERE state = 'committed';", ";"), True),
        ("0009 partial index reserved predicate dropped "
         "rejected",
         once("    WHERE state = 'reserved';", ";"), True),
        ("0009 quota binding entry check dropped rejected",
         once("AND entry_kind = 'item'",
              "AND entry_kind = 'migration_copy'"), True),
        ("0009 quota binding bytes check dropped rejected",
         once("AND bytes = NEW.quota_bytes",
              "AND bytes <> NEW.quota_bytes"), True),
        ("0009 reserve ledger entry check dropped rejected",
         once("AND operation_id = NEW.reserve_operation_id",
              "AND operation_id <> NEW.reserve_operation_id"),
         True),
        ("0009 last operation ledger entry check dropped "
         "rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"), True),
        ("0009 validator judging intermediate snapshots "
         "rejected",
         once("c_generation = NEW.generation",
              "c_generation >= NEW.generation"), True),
        ("0009 committed quota released without conversion "
         "rejected",
         once("AND converted_at IS NOT NULL",
              "AND converted_at IS NULL"), True),
        ("0009 closed quota released by item deletion rejected",
         once("AND release_cause = 'upload_closed'",
              "AND release_cause = 'item_deleted'"), True),
        ("0009 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_item_upload();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_item_upload();"), True),
        ("0009 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0009 backdating window widened rejected",
         once("interval '300 seconds'",
              "interval '3000 seconds'"), True),
        ("0009 email column rejected", add_column("email"), True),
        ("0009 token column rejected", add_column("token"), True),
        ("0009 filename column rejected",
         add_column("filename"), True),
        ("0009 public key column rejected",
         add_column("public_key"), True),
        ("0009 access token column rejected",
         add_column("access_token"), True),
        ("0009 ALTER adding quota to upload foreign key "
         "rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_quota_ledger_entries "
              "ADD CONSTRAINT fk_quota_upload FOREIGN KEY "
              "(upload_id) REFERENCES app.space_item_uploads "
              "(upload_id);\n\nCOMMIT;"), True),
        ("0009 quoted mixed-case identifier rejected",
         once("    upload_id uuid NOT NULL,",
              '    "Upload_Id" uuid NOT NULL,'), True),
        ("0009 validator committed fence owner inverted "
         "rejected",
         nth("space_owner <> NEW.owner_at_reserve_account_id",
             "space_owner = NEW.owner_at_reserve_account_id", 3),
         True),
        ("0009 validator committed fence epoch inverted "
         "rejected",
         nth("space_epoch <> NEW.epoch",
             "space_epoch = NEW.epoch", 3), True),
        ("0009 validator committed fence policy inverted "
         "rejected",
         nth("space_policy <> NEW.policy_version",
             "space_policy = NEW.policy_version", 3), True),
        ("0009 non-breaking space separator rejected",
         once("NEW.state <> 'reserved'",
              "NEW.state\u00a0<>\u00a0'reserved'"), True),
        ("0009 vertical tab separator rejected",
         once("NEW.state <> 'reserved'",
              "NEW.state\v<>\v'reserved'"), True),
        ("0009 Kelvin sign identifier lookalike rejected",
         once("upload_key := NEW.upload_id;",
              "upload_\u212aey := NEW.upload_id;"), True),
        ("0009 non-breaking space before semicolon rejected",
         once("PERFORM app.guard_fail();",
              "PERFORM app.guard_fail()\u00a0;"), True),
        ("0009 vertical tab around comma rejected",
         once("NEW.committed_at, NEW.cleanup_cause,",
              "NEW.committed_at\v,\vNEW.cleanup_cause,"), True),
        ("0009 em space around cast rejected",
         once("'00000000-0000-0000-0000-000000000000'::uuid",
              "'00000000-0000-0000-0000-000000000000'"
              "\u2003::\u2003uuid"), True),
        ("0009 non-breaking space at file end rejected",
         sql + "\u00a0", True),
        ("0009 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email filename evidence\n"
              "\nCOMMIT;"), False),
        ("0009 reformat-only accepted",
         once("CREATE TABLE app.space_item_uploads (\n"
              "    upload_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_item_uploads" (\n'
              '        "upload_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0009 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0009 ")
    _assert_fixtures_mutated(sql, fixtures, "0009 ")
    return fixtures


EXPECTED_COLUMNS_0010 = {'space_item_deletions': [('space_id', 'uuid', True),
                        ('item_id', 'uuid', True),
                        ('added_by_account_id', 'uuid', True),
                        ('quota_bytes', 'numeric', True),
                        ('state', 'text', True),
                        ('generation', 'bigint', True),
                        ('last_event_at', 'timestamptz', True),
                        ('requested_by_account_id', 'uuid', False),
                        ('deletion_cause', 'text', False),
                        ('delete_mode', 'text', False),
                        ('requested_at', 'timestamptz', False),
                        ('recovery_deadline_at', 'timestamptz', False),
                        ('provider_deleted_bytes', 'numeric', False),
                        ('provider_failure', 'text', False),
                        ('deleted_at', 'timestamptz', False),
                        ('last_operation_id', 'uuid', False),
                        ('last_operation_kind', 'text', False),
                        ('last_operation_cause', 'text', False),
                        ('last_operation_actor_account_id',
                         'uuid',
                         False)]}
EXPECTED_CONSTRAINTS_0010 = {'space_item_deletions': [
                        'pk_space_item_deletions',
                        'fk_space_item_deletions_space',
                        'fk_space_item_deletions_added_by',
                        'fk_space_item_deletions_requested_by',
                        'fk_space_item_deletions_last_operation_actor',
                        'ck_space_item_deletions_ids_not_nil',
                        'ck_space_item_deletions_generation',
                        'ck_space_item_deletions_quota_bytes',
                        'ck_space_item_deletions_provider_bytes',
                        'ck_space_item_deletions_whole_seconds',
                        'ck_space_item_deletions_state',
                        'ck_space_item_deletions_deletion_cause',
                        'ck_space_item_deletions_delete_mode',
                        'ck_space_item_deletions_provider_failure',
                        'ck_space_item_deletions_last_operation_kind',
                        'ck_space_item_deletions_last_operation_cause',
                        'ck_space_item_deletions_state_matrix',
                        'ck_space_item_deletions_failure_progress',
                        'ck_space_item_deletions_withdraw_actor',
                        'ck_space_item_deletions_generation_floor',
                        'ck_space_item_deletions_last_operation_matrix']}
EXPECTED_TABLES_0010 = set(EXPECTED_COLUMNS_0010)
EXPECTED_INDEXES_0010 = {'ix_space_item_deletions_hold_deadline',
                         'ix_space_item_deletions_pending_event'}
EXPECTED_FUNCTIONS_0010 = ['guard_space_item_deletions',
                           'validate_space_item_deletion']
EXPECTED_TRIGGERS_0010 = {'trg_space_item_deletions_guard': (False,
                                    'BEFORE INSERT OR UPDATE OR '
                                    'DELETE',
                                    'space_item_deletions',
                                    False,
                                    'guard_space_item_deletions'),
 'trg_space_item_deletions_valid': (True,
                                    'AFTER INSERT OR UPDATE',
                                    'space_item_deletions',
                                    True,
                                    'validate_space_item_deletion')}
EXPECTED_HASHES_0010 = {'constraint:space_item_deletions.ck_space_item_deletions_delete_mode': '3e0a8a2bff5fdab2',
 'constraint:space_item_deletions.ck_space_item_deletions_deletion_cause': '7780460e954c3792',
 'constraint:space_item_deletions.ck_space_item_deletions_failure_progress': '9608d3aa2e2dce3a',
 'constraint:space_item_deletions.ck_space_item_deletions_generation': '2d82a7930c9c0555',
 'constraint:space_item_deletions.ck_space_item_deletions_generation_floor': '256ef6cb103626ba',
 'constraint:space_item_deletions.ck_space_item_deletions_ids_not_nil': 'fee8b7f07df5c2ce',
 'constraint:space_item_deletions.ck_space_item_deletions_last_operation_cause': '47eabc0a83e5d3d6',
 'constraint:space_item_deletions.ck_space_item_deletions_last_operation_kind': '265a4757526487e7',
 'constraint:space_item_deletions.ck_space_item_deletions_last_operation_matrix': 'c9c6c287e965b652',
 'constraint:space_item_deletions.ck_space_item_deletions_provider_bytes': '1e65fa5ac2e79e06',
 'constraint:space_item_deletions.ck_space_item_deletions_provider_failure': '5f5f903ce3009cf7',
 'constraint:space_item_deletions.ck_space_item_deletions_quota_bytes': '0c0780cd760dfcd1',
 'constraint:space_item_deletions.ck_space_item_deletions_state': '52ab819fb55edf5a',
 'constraint:space_item_deletions.ck_space_item_deletions_state_matrix': 'e02c4cab47405a1c',
 'constraint:space_item_deletions.ck_space_item_deletions_whole_seconds': '2354c88e42691c5b',
 'constraint:space_item_deletions.ck_space_item_deletions_withdraw_actor': '328bbd3a1f14a4b0',
 'constraint:space_item_deletions.fk_space_item_deletions_added_by': '7289f81a08173074',
 'constraint:space_item_deletions.fk_space_item_deletions_last_operation_actor': '1e8956ee9e82e3ca',
 'constraint:space_item_deletions.fk_space_item_deletions_requested_by': 'e882470d836069b9',
 'constraint:space_item_deletions.fk_space_item_deletions_space': '83f6186b4119c191',
 'constraint:space_item_deletions.pk_space_item_deletions': '5e3cc60223f74825',
 'function-body:guard_space_item_deletions': '8d914149bb780695',
 'function-body:validate_space_item_deletion': '1128f9f83b988dd5',
 'function:guard_space_item_deletions': 'af4be2ce41ed2652',
 'function:validate_space_item_deletion': 'b80fabdfdb4aeeed',
 'index:ix_space_item_deletions_hold_deadline': 'a61f2142b13b3e57',
 'index:ix_space_item_deletions_pending_event': 'cd8d57c3090d2088',
 'migration:normalized': '692c96f2f6e01cef',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_item_deletions': '900fbc75074dac2f',
 'trigger:trg_space_item_deletions_guard': '5ac9dc8270c06a1a',
 'trigger:trg_space_item_deletions_valid': '7726e9c8523f0e58'}
EXPECTED_KINDS_0010 = ['begin',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0010 = {
    'guard_space_item_deletions': 1,
    'validate_space_item_deletion': 1,
}

# Slice 0010 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the deletion row
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password; "provider"
# stays allowed because the provider progress and failure axes
# are part of the record. Prefixed or suffixed variants are
# asserted absent separately in validate_0010.
FORBIDDEN_WORDS_0010 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "integrity",
]
MARKERS_0010 = [
    ("DEL-B1 genesis present only", "NEW.state <> 'present'", 1),
    ("DEL-B1 genesis generation 0", "NEW.generation <> 0", 1),
    ("DEL-B1 genesis committed upload binding share lock",
     "FROM app.space_item_uploads WHERE space_id = NEW.space_id "
     "AND item_id = NEW.item_id AND state = 'committed' "
     "AND actor_account_id = NEW.added_by_account_id "
     "AND quota_bytes = NEW.quota_bytes "
     "AND committed_at = NEW.last_event_at FOR SHARE", 1),
    ("DEL-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("DEL-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("DEL-B2 adding actor immutable",
     "NEW.added_by_account_id <> OLD.added_by_account_id", 1),
    ("DEL-B2 quota total immutable",
     "NEW.quota_bytes <> OLD.quota_bytes", 1),
    ("DEL-B2 present to recovery hold transition",
     "OLD.state = 'present' AND NEW.state = 'recovery_hold'", 1),
    ("DEL-B2 present to pending immediate transition",
     "OLD.state = 'present' "
     "AND NEW.state = 'delete_pending_provider'", 1),
    ("DEL-B2/B3 recovery hold to present restore transition",
     "OLD.state = 'recovery_hold' AND NEW.state = 'present'", 2),
    ("DEL-B2 recovery hold to pending transition",
     "OLD.state = 'recovery_hold' "
     "AND NEW.state = 'delete_pending_provider'", 1),
    ("DEL-B2 pending provider write transition",
     "OLD.state = 'delete_pending_provider' "
     "AND NEW.state = 'delete_pending_provider'", 1),
    ("DEL-B2 pending to deleted transition",
     "OLD.state = 'delete_pending_provider' "
     "AND NEW.state = 'deleted'", 1),
    ("DEL-B2 observation self-loop strictly later",
     "NEW.state = OLD.state "
     "AND NEW.last_event_at > OLD.last_event_at", 1),
    ("DEL-B2 restore before the deadline",
     "NEW.last_event_at < OLD.recovery_deadline_at", 1),
    ("DEL-B2 hold expiry at or after the deadline",
     "NEW.last_event_at >= OLD.recovery_deadline_at", 1),
    ("DEL-B2 hold delete_mode null in the state matrix",
     "state = 'recovery_hold' AND num_nonnulls( "
     "requested_by_account_id, deletion_cause, "
     "requested_at, recovery_deadline_at ) = 4 "
     "AND num_nonnulls( provider_deleted_bytes, "
     "provider_failure, deleted_at ) = 0 "
     "AND delete_mode IS NULL", 1),
    ("DEL-B2 present to hold sets delete_mode null",
     "NEW.state = 'recovery_hold' "
     "AND NEW.delete_mode IS NULL", 1),
    ("DEL-B2 hold expiry sets recovery delete_mode",
     "NEW.delete_mode = 'recovery_24h'", 1),
    ("DEL-B2 provider progress non-decreasing",
     "NEW.provider_deleted_bytes "
     ">= OLD.provider_deleted_bytes", 1),
    ("DEL-B2 provider progress increase",
     "NEW.provider_deleted_bytes "
     "> OLD.provider_deleted_bytes", 1),
    ("DEL-B2 definitive failure never downgraded",
     "OLD.provider_failure = 'definitive_failure' "
     "AND NEW.provider_failure = 'temporary_failure'", 1),
    ("DEL-B2 deleted instant equals the event instant",
     "NEW.deleted_at = NEW.last_event_at", 1),
    ("DEL-B2 request and restore operation identifier fresh",
     "NEW.last_operation_id "
     "IS DISTINCT FROM OLD.last_operation_id", 3),
    ("DEL-B2 restore carries the restore kind explicitly",
     "NEW.last_operation_kind = 'restore'", 1),
    ("DEL-B3 restore actor is the current owner",
     "space_owner IS DISTINCT FROM "
     "NEW.last_operation_actor_account_id", 1),
    ("DEL-B3 spaces share lock on restore only",
     "FROM app.spaces WHERE space_id = NEW.space_id FOR SHARE",
     1),
    ("DEL-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("DEL-B5 ledger entry for the snapshot last operation",
     "operation_id = NEW.last_operation_id", 1),
    ("DEL-B5 space operation ledger read per snapshot",
     "FROM app.space_operation_ledger_entries", 1),
    ("DEL-B1/B5 committed upload read genesis and validator",
     "FROM app.space_item_uploads", 2),
    ("DEL-B5 committed upload joined for the quota binding",
     "JOIN app.space_item_uploads AS committed_upload", 1),
    ("DEL-B5 upload commit no later than the event instant",
     "committed_at <= NEW.last_event_at", 2),
    ("DEL-B5 quota correspondence read",
     "FROM app.account_quota_ledger_entries AS quota_entry", 1),
    ("DEL-B5 quota correspondence is the item entry",
     "quota_entry.entry_kind = 'item'", 1),
    ("DEL-B5 quota entry of this item",
     "quota_entry.entry_id = NEW.item_id", 1),
    ("DEL-B5 quota entry of this space",
     "quota_entry.space_id = NEW.space_id", 1),
    ("DEL-B5 quota bytes equal the quota total",
     "quota_entry.bytes = NEW.quota_bytes", 1),
    ("DEL-B5 quota upload binding equals the committed upload",
     "quota_entry.upload_id = committed_upload.upload_id", 1),
    ("DEL-B5 quota reserve operation binding equals the upload",
     "quota_entry.reserve_operation_id "
     "= committed_upload.reserve_operation_id", 1),
    ("DEL-B5 quota actor binding equals the committed upload",
     "quota_entry.actor_account_id "
     "= committed_upload.actor_account_id", 1),
    ("DEL-B5 quota reserve owner binding equals the upload",
     "quota_entry.owner_at_reserve_account_id "
     "= committed_upload.owner_at_reserve_account_id", 1),
    ("DEL-B5 exactly one fully bound quota entry",
     "quota_bound_count <> 1", 1),
    ("DEL-B5 exactly one quota entry in the demanded state",
     "quota_state_count <> 1", 1),
    ("DEL-B5 correspondence judged on the final row only",
     "c_generation = NEW.generation", 1),
    ("DEL-B5 quota used before deletion",
     "quota_entry.state = 'used'", 1),
    ("DEL-B5 deleted quota released by item deletion",
     "quota_entry.release_cause = 'item_deleted'", 1),
    ("DEL-B2 primary key space and item",
     "PRIMARY KEY (space_id, item_id)", 1),
    ("DEL-B2 partial index hold deadline",
     "WHERE state = 'recovery_hold'", 1),
    ("DEL-B2 partial index pending event",
     "WHERE state = 'delete_pending_provider'", 1),
    ("DEL-B2 withdraw requested by the adding actor",
     "requested_by_account_id = added_by_account_id", 1),
    ("DEL-B2 last operation actor exact",
     "last_operation_actor_account_id "
     "= requested_by_account_id", 1),
    ("DEL-B2 last operation cause exact",
     "last_operation_cause = deletion_cause", 1),
    ("DEL-B2 provider deleted bounded by quota",
     "provider_deleted_bytes BETWEEN 0 AND quota_bytes", 1),
]
BOUND_MARKERS_0010 = [
    ("generation range 0..1000000000",
     r"generation BETWEEN 0 AND 1000000000", 1),
    ("quota byte ceiling 2^64-1",
     r"18446744073709551615", 1),
    ("recovery hold window 86400 on three deadline relations",
     r"86400", 3),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
]


def validate_0010(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0010."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0010 no ALTER in slice 0010 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0010 ")
    check("after slice 0001" in lower
          and "slice 0006" in lower
          and "slice 0009" in lower,
          "0010 header states the slice 0001, 0006 and 0009 "
          "dependencies")
    _check_guard_markers(
        check, sql, "0010",
        ("DEL-B1", "DEL-B2", "DEL-B3", "DEL-B4", "DEL-B5",
         "DEL-B6"))

    check(kinds == EXPECTED_KINDS_0010,
          f"0010 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0010, "0010 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0010, EXPECTED_COLUMNS_0010,
        EXPECTED_CONSTRAINTS_0010, "0010 ",
        f"0010 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "fence", "provider_total"):
        check(absent not in scan,
              f"0010 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0010,
          "0010 partial hold deadline plus partial pending event "
          "index only "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0010,
        "0010 ", "0010 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0010", 9)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0010, "0010 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 1,
          "0010 deferred: bundle-validator constraint trigger "
          "only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0010,
        EXPECTED_RETURN_COUNTS_0010, len(EXPECTED_TRIGGERS_0010),
        "0010 ", "0010 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0010, BOUND_MARKERS_0010,
                   "0010 ")
    check("quota_entry.account_id" not in flat,
          "0010 DEL-B5 quota ledger account axis unpinned "
          "(transfer moves it, binding axes stay exact)")

    _check_references_and_instants(check, scan, "0010 ",
                                   expected_references=4)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0010, "0010 ")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0010 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0010 absent in code: '*_token' identifier")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0010, EXPECTED_INDEXES_0010,
        EXPECTED_TRIGGERS_0010, EXPECTED_TABLES_0010,
        EXPECTED_FUNCTIONS_0010,
        "0010 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0010 identifiers fit the 63-byte PostgreSQL limit",
        "0010 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0010, "0010 ",
                   "0010 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0010(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0010."""
    once = _fixture_once(sql, "0010 ")
    nth = _fixture_nth(sql, "0010 ")

    def add_column(column: str) -> str:
        return once(
            "    space_id uuid NOT NULL,",
            f"    space_id uuid NOT NULL,\n    {column} text,")

    fixtures = [
        ("0010 genesis generation 1 allowed rejected",
         once("NEW.generation <> 0", "NEW.generation <> 1"), True),
        ("0010 genesis non-present allowed rejected",
         once("NEW.state <> 'present'",
              "NEW.state = 'present'"), True),
        ("0010 genesis with a last operation allowed rejected",
         once("            ) <> 0\n"
              "            OR NEW.last_event_at",
              "            ) < 0\n"
              "            OR NEW.last_event_at"),
         True),
        ("0010 genesis upload actor mismatch allowed rejected",
         once("AND actor_account_id = NEW.added_by_account_id\n"
              "                AND quota_bytes = NEW.quota_bytes\n"
              "                AND committed_at = NEW.last_event_at",
              "AND actor_account_id <> NEW.added_by_account_id\n"
              "                AND quota_bytes = NEW.quota_bytes\n"
              "                AND committed_at = NEW.last_event_at"),
         True),
        ("0010 genesis upload quota mismatch allowed rejected",
         once("AND quota_bytes = NEW.quota_bytes\n"
              "                AND committed_at = NEW.last_event_at",
              "AND quota_bytes <> NEW.quota_bytes\n"
              "                AND committed_at = NEW.last_event_at"),
         True),
        ("0010 genesis upload commit instant mismatch rejected",
         once("AND committed_at = NEW.last_event_at",
              "AND committed_at <= NEW.last_event_at"), True),
        ("0010 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0010 present jumps straight to deleted rejected",
         once("OLD.state = 'present'\n"
              "                AND NEW.state = 'recovery_hold'",
              "OLD.state = 'present'\n"
              "                AND NEW.state = 'deleted'"), True),
        ("0010 hold deadline off 86400 rejected",
         nth("= 86400", "= 86401", 1), True),
        ("0010 hold explicit delete_mode allowed rejected",
         once("            AND delete_mode IS NULL\n"
              "            AND EXTRACT(EPOCH FROM "
              "recovery_deadline_at)",
              "            AND delete_mode = 'recovery_24h'\n"
              "            AND EXTRACT(EPOCH FROM "
              "recovery_deadline_at)"), True),
        ("0010 hold expiry immediate delete_mode rejected",
         once("AND NEW.delete_mode = 'recovery_24h'",
              "AND NEW.delete_mode = 'immediate'"), True),
        ("0010 restore at or after deadline allowed rejected",
         once("AND NEW.last_event_at < OLD.recovery_deadline_at",
              "AND NEW.last_event_at <= OLD.recovery_deadline_at"),
         True),
        ("0010 restore without a restore operation allowed "
         "rejected",
         once("                AND NEW.last_operation_kind "
              "= 'restore'\n", ""), True),
        ("0010 restore owner check null actor bypass rejected",
         once("OR space_owner IS DISTINCT FROM\n"
              "                    "
              "NEW.last_operation_actor_account_id",
              "OR space_owner <>\n"
              "                    "
              "NEW.last_operation_actor_account_id"), True),
        ("0010 hold expiry before deadline allowed rejected",
         once("AND NEW.last_event_at >= OLD.recovery_deadline_at",
              "AND NEW.last_event_at > OLD.recovery_deadline_at"),
         True),
        ("0010 observe hold at deadline allowed rejected",
         once("AND last_event_at < recovery_deadline_at",
              "AND last_event_at <= recovery_deadline_at"), True),
        ("0010 provider progress regress allowed rejected",
         once("OR NEW.provider_deleted_bytes\n"
              "                        >= OLD.provider_deleted_bytes",
              "OR NEW.provider_deleted_bytes\n"
              "                        <= OLD.provider_deleted_bytes"),
         True),
        ("0010 failure without progress allowed rejected",
         once("AND provider_deleted_bytes IS NOT NULL\n"
              "        )\n    ),\n"
              "    -- Withdrawing an item on leave",
              "AND provider_deleted_bytes IS NULL\n"
              "        )\n    ),\n"
              "    -- Withdrawing an item on leave"), True),
        ("0010 definitive to temporary downgrade rejected",
         once("OLD.provider_failure = 'definitive_failure'\n"
              "                    AND NEW.provider_failure "
              "= 'temporary_failure'",
              "OLD.provider_failure = 'temporary_failure'\n"
              "                    AND NEW.provider_failure "
              "= 'definitive_failure'"), True),
        ("0010 same deleted clearing failure allowed rejected",
         once("AND OLD.provider_failure IS NOT NULL\n"
              "                    AND NEW.provider_failure IS NULL",
              "AND OLD.provider_failure IS NULL\n"
              "                    AND NEW.provider_failure IS NULL"),
         True),
        ("0010 observe same instant allowed rejected",
         once("AND NEW.last_event_at > OLD.last_event_at",
              "AND NEW.last_event_at >= OLD.last_event_at"), True),
        ("0010 deleted back to present allowed rejected",
         once("OLD.state = 'delete_pending_provider'\n"
              "                AND NEW.state = 'deleted'",
              "OLD.state = 'deleted'\n"
              "                AND NEW.state = 'present'"), True),
        ("0010 withdraw actor mismatch allowed rejected",
         once("OR requested_by_account_id = added_by_account_id",
              "OR requested_by_account_id <> added_by_account_id"),
         True),
        ("0010 operation identifier reuse allowed rejected",
         nth("NEW.last_operation_id\n"
             "                    IS DISTINCT FROM "
             "OLD.last_operation_id",
             "NEW.last_operation_id\n"
             "                    IS NOT DISTINCT FROM "
             "OLD.last_operation_id", 1), True),
        ("0010 adding actor edited after genesis rejected",
         once("OR NEW.added_by_account_id\n"
              "                <> OLD.added_by_account_id",
              "OR NEW.added_by_account_id\n"
              "                = OLD.added_by_account_id"), True),
        ("0010 quota total edited after genesis rejected",
         once("OR NEW.quota_bytes <> OLD.quota_bytes",
              "OR NEW.quota_bytes = OLD.quota_bytes"), True),
        ("0010 quota zero allowed rejected",
         once("quota_bytes BETWEEN 1 AND 18446744073709551615",
              "quota_bytes BETWEEN 0 AND 18446744073709551615"),
         True),
        ("0010 quota fraction allowed rejected",
         once("AND quota_bytes = trunc(quota_bytes)",
              "AND quota_bytes >= trunc(quota_bytes)"), True),
        ("0010 quota infinity allowed rejected",
         once("AND quota_bytes < 'Infinity'::numeric",
              "AND quota_bytes <= 'Infinity'::numeric"), True),
        ("0010 provider deleted above quota allowed rejected",
         once("provider_deleted_bytes BETWEEN 0 AND quota_bytes",
              "provider_deleted_bytes BETWEEN 0 "
              "AND quota_bytes + 1"), True),
        ("0010 partial index hold predicate dropped rejected",
         once("    WHERE state = 'recovery_hold';", ";"), True),
        ("0010 partial index pending predicate dropped rejected",
         once("    WHERE state = 'delete_pending_provider';", ";"),
         True),
        ("0010 validator ledger check dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"), True),
        ("0010 validator upload binding dropped rejected",
         once("AND committed_at <= NEW.last_event_at",
              "AND committed_at > NEW.last_event_at"), True),
        ("0010 validator quota check dropped rejected",
         once("WHERE quota_entry.entry_kind = 'item'",
              "WHERE quota_entry.entry_kind = 'migration_copy'"),
         True),
        ("0010 validator quota entry kind binding dropped "
         "rejected",
         once("WHERE quota_entry.entry_kind = 'item'\n"
              "            AND quota_entry.entry_id",
              "WHERE quota_entry.entry_id"), True),
        ("0010 validator quota entry identifier binding dropped "
         "rejected",
         once("            AND quota_entry.entry_id = NEW.item_id\n"
              "            AND quota_entry.space_id",
              "            AND quota_entry.space_id"), True),
        ("0010 validator quota space binding dropped rejected",
         once("            AND quota_entry.space_id = NEW.space_id\n"
              "            AND quota_entry.bytes",
              "            AND quota_entry.bytes"), True),
        ("0010 validator quota bytes binding dropped rejected",
         once("            AND quota_entry.bytes = NEW.quota_bytes;",
              ";"), True),
        ("0010 validator quota upload binding dropped rejected",
         once("            AND quota_entry.upload_id\n"
              "                = committed_upload.upload_id\n"
              "            AND quota_entry.reserve_operation_id",
              "            AND quota_entry.reserve_operation_id"),
         True),
        ("0010 validator quota reserve operation binding dropped "
         "rejected",
         once("            AND quota_entry.reserve_operation_id\n"
              "                = committed_upload."
              "reserve_operation_id\n"
              "            AND quota_entry.actor_account_id",
              "            AND quota_entry.actor_account_id"), True),
        ("0010 validator quota actor binding dropped rejected",
         once("            AND quota_entry.actor_account_id\n"
              "                = committed_upload.actor_account_id\n"
              "            AND quota_entry."
              "owner_at_reserve_account_id",
              "            AND quota_entry."
              "owner_at_reserve_account_id"), True),
        ("0010 validator quota reserve owner binding dropped "
         "rejected",
         once("            AND quota_entry."
              "owner_at_reserve_account_id\n"
              "                = committed_upload."
              "owner_at_reserve_account_id\n"
              "        WHERE quota_entry.entry_kind",
              "        WHERE quota_entry.entry_kind"), True),
        ("0010 validator quota bound count exact widened to "
         "allow duplicate ledger entry rejected",
         once("quota_bound_count <> 1",
              "quota_bound_count < 1"), True),
        ("0010 validator quota state count exact widened to "
         "allow duplicate ledger entry rejected",
         once("quota_state_count <> 1",
              "quota_state_count < 1"), True),
        ("0010 validator quota ledger account pinned rejected",
         once("        WHERE quota_entry.entry_kind = 'item'",
              "        WHERE quota_entry.account_id\n"
              "                = NEW.added_by_account_id\n"
              "            AND quota_entry.entry_kind = 'item'"),
         True),
        ("0010 validator judging intermediate snapshots "
         "rejected",
         once("c_generation = NEW.generation",
              "c_generation >= NEW.generation"), True),
        ("0010 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_item_deletion();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_item_deletion();"), True),
        ("0010 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0010 backdating window widened rejected",
         once("interval '300 seconds'",
              "interval '3000 seconds'"), True),
        ("0010 email column rejected", add_column("email"), True),
        ("0010 token column rejected", add_column("token"), True),
        ("0010 filename column rejected",
         add_column("filename"), True),
        ("0010 public key column rejected",
         add_column("public_key"), True),
        ("0010 access token column rejected",
         add_column("access_token"), True),
        ("0010 ALTER adding deletion foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_quota_ledger_entries "
              "ADD CONSTRAINT fk_quota_deletion FOREIGN KEY "
              "(entry_id) REFERENCES app.space_item_deletions "
              "(item_id);\n\nCOMMIT;"), True),
        ("0010 quoted mixed-case identifier rejected",
         once("    space_id uuid NOT NULL,",
              '    "Space_Id" uuid NOT NULL,'), True),
        ("0010 non-breaking space separator rejected",
         once("NEW.state <> 'present'",
              "NEW.state\u00a0<>\u00a0'present'"), True),
        ("0010 vertical tab separator rejected",
         once("NEW.state <> 'present'",
              "NEW.state\v<>\v'present'"), True),
        ("0010 Kelvin sign identifier lookalike rejected",
         once("upload_found integer;",
              "upload_found \u212aey;"), True),
        ("0010 non-breaking space before semicolon rejected",
         once("PERFORM app.guard_fail();",
              "PERFORM app.guard_fail()\u00a0;"), True),
        ("0010 vertical tab around comma rejected",
         once("NEW.requested_by_account_id, NEW.deletion_cause,",
              "NEW.requested_by_account_id\v,\v"
              "NEW.deletion_cause,"), True),
        ("0010 em space around cast rejected",
         once("'00000000-0000-0000-0000-000000000000'::uuid",
              "'00000000-0000-0000-0000-000000000000'"
              "\u2003::\u2003uuid"), True),
        ("0010 non-breaking space at file end rejected",
         sql + "\u00a0", True),
        ("0010 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email filename evidence\n"
              "\nCOMMIT;"), False),
        ("0010 reformat-only accepted",
         once("CREATE TABLE app.space_item_deletions (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_item_deletions" (\n'
              '        "space_id"   uuid   NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0010 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0010 ")
    _assert_fixtures_mutated(sql, fixtures, "0010 ")
    return fixtures


EXPECTED_COLUMNS_0011 = {'account_cloud_connections': [
                        ('cloud_connection_id', 'uuid', True),
                        ('owner_account_id', 'uuid', True),
                        ('storage_connection_id', 'uuid', True),
                        ('provider', 'text', True),
                        ('provider_account_ref_id', 'uuid', True),
                        ('oauth_scope_binding_id', 'uuid', True),
                        ('state_kind', 'text', True),
                        ('state_since', 'timestamptz', False),
                        ('authorization_lost_cause', 'text', False),
                        ('created_at', 'timestamptz', True),
                        ('last_event_at', 'timestamptz', True),
                        ('generation', 'bigint', True),
                        ('last_operation_id', 'uuid', True),
                        ('last_operation_kind', 'text', True),
                        ('last_operation_outcome', 'text', True),
                        ('last_operation_recorded_at',
                         'timestamptz', True),
                        ('last_operation_device_id', 'uuid', False),
                        ('last_operation_method', 'text', False),
                        ('last_operation_health_conclusion',
                         'text', False),
                        ('last_operation_base_generation',
                         'bigint', True),
                        ('last_operation_resulting_generation',
                         'bigint', True),
                        ('last_operation_resulting_state_kind',
                         'text', True),
                        ('last_operation_resulting_state_since',
                         'timestamptz', False),
                        ('last_operation_resulting_'
                         'authorization_lost_cause',
                         'text', False)]}
EXPECTED_CONSTRAINTS_0011 = {'account_cloud_connections': [
                        'pk_account_cloud_connections',
                        'fk_account_cloud_connections_owner',
                        'uq_account_cloud_connections_storage',
                        'ck_account_cloud_connections_ids_not_nil',
                        'ck_account_cloud_connections_generation',
                        'ck_account_cloud_connections_provider',
                        'ck_account_cloud_connections_state_kind',
                        'ck_account_cloud_connections_cause',
                        'ck_account_cloud_connections_kind_outcome',
                        'ck_account_cloud_connections_method',
                        'ck_account_cloud_connections_conclusion',
                        'ck_account_cloud_connections_whole_seconds',
                        'ck_account_cloud_connections_instant_order',
                        'ck_account_cloud_connections_state_matrix',
                        'ck_account_cloud_connections_operation_'
                        'matrix',
                        'ck_account_cloud_connections_resulting_'
                        'state',
                        'ck_account_cloud_connections_recorded_'
                        'floor']}
EXPECTED_TABLES_0011 = set(EXPECTED_COLUMNS_0011)
EXPECTED_INDEXES_0011 = {'uq_account_cloud_connections_effective',
                         'ix_account_cloud_connections_owner'}
EXPECTED_FUNCTIONS_0011 = ['guard_account_cloud_connections',
                           'validate_account_cloud_connection']
EXPECTED_TRIGGERS_0011 = {
    'trg_account_cloud_connections_guard': (
        False, 'BEFORE INSERT OR UPDATE OR DELETE',
        'account_cloud_connections', False,
        'guard_account_cloud_connections'),
    'trg_account_cloud_connections_valid': (
        True, 'AFTER INSERT OR UPDATE',
        'account_cloud_connections', True,
        'validate_account_cloud_connection')}
EXPECTED_HASHES_0011 = {
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_cause': '3bc8834885262e4d',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_conclusion': 'cba63e53febbc28b',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_generation': '28caf96f3827890d',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_ids_not_nil': 'd321bc88d5d76242',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_instant_order':
        '3cffec0ef4c3b7ff',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_kind_outcome':
        '958c0f2e024ab248',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_method': '40621eb604e67e46',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_operation_matrix':
        '67a8c199b3c3202c',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_provider': '10a87c4859cf50dc',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_recorded_floor':
        'ba1a3ef8b425dae9',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_resulting_state':
        'be7e11ec2b0f1883',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_state_kind': 'fc52f1ccc43f926d',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_state_matrix':
        '8ddde253019323f9',
    'constraint:account_cloud_connections.'
    'ck_account_cloud_connections_whole_seconds':
        'd666d4f9fcd22e06',
    'constraint:account_cloud_connections.'
    'fk_account_cloud_connections_owner': '65b9336de0e8bfea',
    'constraint:account_cloud_connections.'
    'pk_account_cloud_connections': '2fc50988c79a1266',
    'constraint:account_cloud_connections.'
    'uq_account_cloud_connections_storage': '2510244d6a4b2f8b',
    'function-body:guard_account_cloud_connections':
        'f2e6c0d8ad91a97b',
    'function-body:validate_account_cloud_connection':
        '942a588440c045cd',
    'function:guard_account_cloud_connections':
        'f9d403dfc33f0113',
    'function:validate_account_cloud_connection':
        '8cfbf99c23b76fbc',
    'index:ix_account_cloud_connections_owner':
        '6f58bbbe9bfd655c',
    'index:uq_account_cloud_connections_effective':
        '4529ab1309c813eb',
    'migration:normalized': '55efd957176e2f1f',
    'statement:begin': 'e6f07d43b5c21db0',
    'statement:commit': '9505cacb7c710ed1',
    'table:account_cloud_connections': '1b1396befdeb96d0',
    'trigger:trg_account_cloud_connections_guard':
        '78b26838c552c433',
    'trigger:trg_account_cloud_connections_valid':
        '86f76ca07b7fd2cb'}
EXPECTED_KINDS_0011 = ['begin',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0011 = {
    'guard_account_cloud_connections': 1,
    'validate_account_cloud_connection': 1,
}

# Slice 0011 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the connection
# row must never carry. The base list already covers secret,
# plaintext, token, email, filename and password; "provider"
# and "oauth" stay allowed because the binding axes are part
# of the record, and the token word appears only inside the
# closed cause and conclusion string literals, which the scan
# strips. Prefixed or suffixed variants are asserted absent
# separately in validate_0011.
FORBIDDEN_WORDS_0011 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "integrity",
]
MARKERS_0011 = [
    ("CC-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("CC-B1 genesis connected only",
     "NEW.state_kind <> 'connected'", 1),
    ("CC-B1 genesis no state since",
     "NEW.state_since IS NOT NULL", 1),
    ("CC-B1 genesis created equals event instant",
     "NEW.created_at <> NEW.last_event_at", 1),
    ("CC-B1 genesis create kind only",
     "NEW.last_operation_kind <> 'create'", 1),
    ("CC-B1 genesis base generation 0",
     "NEW.last_operation_base_generation <> 0", 1),
    ("CC-B1 genesis device present",
     "NEW.last_operation_device_id IS NULL", 1),
    ("CC-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("CC-B2 base generation is the old generation",
     "NEW.last_operation_base_generation <> OLD.generation", 1),
    ("CC-B2 operation identifier fresh",
     "NEW.last_operation_id = OLD.last_operation_id", 1),
    ("CC-B2 owner immutable",
     "NEW.owner_account_id <> OLD.owner_account_id", 1),
    ("CC-B2 storage connection immutable",
     "NEW.storage_connection_id <> OLD.storage_connection_id",
     1),
    ("CC-B2 provider immutable",
     "NEW.provider <> OLD.provider", 1),
    ("CC-B2 provider account reference immutable",
     "NEW.provider_account_ref_id "
     "<> OLD.provider_account_ref_id", 1),
    ("CC-B2 scope binding immutable",
     "NEW.oauth_scope_binding_id <> OLD.oauth_scope_binding_id",
     1),
    ("CC-B2 created instant immutable",
     "NEW.created_at <> OLD.created_at", 1),
    ("CC-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("CC-B2 health connected to degraded transition",
     "OLD.state_kind = 'connected' "
     "AND NEW.state_kind = 'degraded'", 1),
    ("CC-B2 health degraded to connected transition",
     "OLD.state_kind = 'degraded' "
     "AND NEW.state_kind = 'connected'", 1),
    ("CC-B2 health to authorization lost transition",
     "OLD.state_kind IN ('connected', 'degraded') "
     "AND NEW.state_kind = 'authorization_lost'", 1),
    ("CC-B2 health no-change self-loop",
     "NEW.last_operation_outcome = 'no_change' "
     "AND NEW.state_kind = OLD.state_kind", 1),
    ("CC-B2 no-change keeps the exact since",
     "NEW.state_since IS NOT DISTINCT FROM OLD.state_since", 1),
    ("CC-B2 no-change keeps the exact cause",
     "NEW.authorization_lost_cause IS NOT DISTINCT FROM "
     "OLD.authorization_lost_cause", 1),
    ("CC-B2 disconnect transition",
     "OLD.state_kind IN ( 'connected', 'degraded', "
     "'authorization_lost' ) "
     "AND NEW.state_kind = 'disconnected_by_owner'", 1),
    ("CC-B2 reconnect transition",
     "OLD.state_kind IN ( 'degraded', 'authorization_lost', "
     "'disconnected_by_owner' ) "
     "AND NEW.state_kind = 'connected'", 1),
    ("CC-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("CC-B5 ledger entry for every snapshot last operation",
     "FROM app.account_operation_ledger_entries "
     "WHERE account_id = NEW.owner_account_id "
     "AND operation_id = NEW.last_operation_id", 1),
    ("CC-B2 primary key cloud connection",
     "PRIMARY KEY (cloud_connection_id)", 1),
    ("CC-B2 storage connection unique",
     "UNIQUE (storage_connection_id)", 1),
    ("CC-B2 effective connection partial unique predicate",
     "WHERE state_kind <> 'disconnected_by_owner'", 1),
    ("CC-B4 owner scan index in identifier order",
     "ON app.account_cloud_connections "
     "( owner_account_id, cloud_connection_id )", 1),
    ("CC-B2 resulting state kind exact",
     "last_operation_resulting_state_kind = state_kind", 1),
    ("CC-B2 resulting since exact null-safe",
     "last_operation_resulting_state_since "
     "IS NOT DISTINCT FROM state_since", 1),
    ("CC-B2 resulting cause exact null-safe",
     "last_operation_resulting_authorization_lost_cause "
     "IS NOT DISTINCT FROM authorization_lost_cause", 1),
    ("CC-B2 recorded instant equals event instant",
     "last_operation_recorded_at = last_event_at", 1),
    ("CC-B2 resulting generation is base plus one",
     "last_operation_resulting_generation "
     "= last_operation_base_generation + 1", 1),
    ("CC-B2 resulting generation equals row generation",
     "last_operation_resulting_generation = generation", 1),
    ("CC-B2 create generation floor 1", "generation >= 1", 1),
    ("CC-B2 generation floor 2 shapes", "generation >= 2", 4),
    ("CC-B2 generation floor 3 shapes", "generation >= 3", 4),
    ("CC-B2 since equals recorded on entering a state",
     "state_since = last_operation_recorded_at", 3),
    ("CC-B2 since no later than recorded on no-change",
     "state_since <= last_operation_recorded_at", 2),
    ("CC-B2 closed disconnect method set",
     "'vault_password', 'biometric_current_set'", 1),
    ("CC-B2 closed provider set",
     "provider IN ('google_drive', 'one_drive')", 1),
]
BOUND_MARKERS_0011 = [
    ("generation range 1..1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("base generation range 0..999999999",
     r"BETWEEN 0 AND 999999999", 1),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
]


def validate_0011(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0011."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0011 no ALTER in slice 0011 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0011 ")
    check("after slice 0001" in lower,
          "0011 header states the slice 0001 dependency")
    _check_guard_markers(
        check, sql, "0011",
        ("CC-B1", "CC-B2", "CC-B3", "CC-B4", "CC-B5", "CC-B6"))

    check(kinds == EXPECTED_KINDS_0011,
          f"0011 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0011, "0011 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0011, EXPECTED_COLUMNS_0011,
        EXPECTED_CONSTRAINTS_0011, "0011 ",
        f"0011 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "fence"):
        check(absent not in scan,
              f"0011 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0011,
          "0011 partial effective unique plus owner index only "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0011,
        "0011 ", "0011 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0011", 5)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0011,
                    "0011 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 1,
          "0011 deferred: bundle-validator constraint trigger "
          "only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0011,
        EXPECTED_RETURN_COUNTS_0011, len(EXPECTED_TRIGGERS_0011),
        "0011 ", "0011 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0011, BOUND_MARKERS_0011,
                   "0011 ")
    check("FOR SHARE" not in flat
          and "FROM app.accounts" not in flat
          and "FROM app.spaces" not in flat,
          "0011 CC-B3 no live fence read in the guard "
          "(authority is the caller's side)")

    _check_references_and_instants(check, scan, "0011 ",
                                   expected_references=1)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0011, "0011 ")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0011 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0011 absent in code: '*_token' identifier")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0011, EXPECTED_INDEXES_0011,
        EXPECTED_TRIGGERS_0011, EXPECTED_TABLES_0011,
        EXPECTED_FUNCTIONS_0011,
        "0011 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0011 identifiers fit the 63-byte PostgreSQL limit",
        "0011 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0011, "0011 ",
                   "0011 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0011(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0011."""
    once = _fixture_once(sql, "0011 ")
    nth = _fixture_nth(sql, "0011 ")

    def add_column(column: str) -> str:
        return once(
            "    cloud_connection_id uuid NOT NULL,",
            f"    cloud_connection_id uuid NOT NULL,\n"
            f"    {column} text,")

    fixtures = [
        ("0011 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"),
         True),
        ("0011 genesis non-connected allowed rejected",
         once("NEW.state_kind <> 'connected'",
              "NEW.state_kind = 'connected'"), True),
        ("0011 genesis with a state since allowed rejected",
         once("OR NEW.state_since IS NOT NULL",
              "OR NEW.state_since IS NULL"), True),
        ("0011 genesis without a device allowed rejected",
         once("OR NEW.last_operation_device_id IS NULL",
              "OR NEW.last_operation_device_id IS NOT NULL"),
         True),
        ("0011 genesis base generation nonzero allowed rejected",
         once("OR NEW.last_operation_base_generation <> 0",
              "OR NEW.last_operation_base_generation < 0"),
         True),
        ("0011 genesis recorded instant apart allowed rejected",
         once("OR NEW.last_operation_recorded_at\n"
              "                <> NEW.last_event_at",
              "OR NEW.last_operation_recorded_at\n"
              "                < NEW.last_event_at"), True),
        ("0011 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0011 operation identifier reuse allowed rejected",
         once("OR NEW.last_operation_id = OLD.last_operation_id",
              "OR NEW.last_operation_id "
              "<> OLD.last_operation_id"), True),
        ("0011 event instant moving backwards allowed rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at < OLD.last_event_at "
              "- interval '1 second'"),
         True),
        ("0011 event instant same second banned rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at <= OLD.last_event_at"),
         True),
        ("0011 healthy on authorization lost allowed rejected",
         once("OLD.state_kind = 'degraded'\n"
              "                AND NEW.state_kind = 'connected'",
              "OLD.state_kind = 'authorization_lost'\n"
              "                AND NEW.state_kind = 'connected'"),
         True),
        ("0011 authorization lost cause change allowed rejected",
         once("AND NEW.authorization_lost_cause\n"
              "                    IS NOT DISTINCT FROM\n"
              "                        OLD.authorization_lost_cause",
              "AND NEW.authorization_lost_cause\n"
              "                    IS DISTINCT FROM\n"
              "                        OLD.authorization_lost_cause"),
         True),
        ("0011 health on disconnected allowed rejected",
         once("                        OLD.state_kind "
              "= 'connected'\n"
              "                        AND "
              "NEW.last_operation_health_conclusion",
              "                        OLD.state_kind "
              "= 'disconnected_by_owner'\n"
              "                        AND "
              "NEW.last_operation_health_conclusion"), True),
        ("0011 no-change changing the since allowed rejected",
         once("AND NEW.state_since\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.state_since",
              "AND NEW.state_since\n"
              "                    IS DISTINCT FROM "
              "OLD.state_since"), True),
        ("0011 disconnect from disconnected allowed rejected",
         once("OLD.state_kind IN (\n"
              "                    'connected', 'degraded', "
              "'authorization_lost'\n"
              "                )",
              "OLD.state_kind IN (\n"
              "                    'connected', 'degraded', "
              "'authorization_lost', 'disconnected_by_owner'\n"
              "                )"), True),
        ("0011 disconnect without a method allowed rejected",
         once("            last_operation_kind = 'disconnect'\n"
              "            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method\n"
              "            ) = 2",
              "            last_operation_kind = 'disconnect'\n"
              "            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method\n"
              "            ) >= 1"), True),
        ("0011 method outside the closed set rejected",
         once("'vault_password', 'biometric_current_set'",
              "'vault_password', 'biometric_current_set', "
              "'recovery_key'"), True),
        ("0011 method on a non-disconnect kind allowed rejected",
         once("            AND num_nonnulls(\n"
              "                last_operation_method,\n"
              "                last_operation_health_conclusion\n"
              "            ) = 0",
              "            AND num_nonnulls(\n"
              "                last_operation_method,\n"
              "                last_operation_health_conclusion\n"
              "            ) <= 1"), True),
        ("0011 health carrying a device allowed rejected",
         once("            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method\n"
              "            ) = 0",
              "            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method\n"
              "            ) <= 1"), True),
        ("0011 reconnect from connected allowed rejected",
         once("OLD.state_kind IN (\n"
              "                    'degraded', "
              "'authorization_lost',\n"
              "                    'disconnected_by_owner'\n"
              "                )",
              "OLD.state_kind IN (\n"
              "                    'connected', 'degraded', "
              "'authorization_lost',\n"
              "                    'disconnected_by_owner'\n"
              "                )"), True),
        ("0011 owner edited after genesis rejected",
         once("OR NEW.owner_account_id <> OLD.owner_account_id",
              "OR NEW.owner_account_id = OLD.owner_account_id"),
         True),
        ("0011 storage connection edited after genesis rejected",
         once("OR NEW.storage_connection_id\n"
              "                <> OLD.storage_connection_id",
              "OR NEW.storage_connection_id\n"
              "                = OLD.storage_connection_id"),
         True),
        ("0011 provider edited after genesis rejected",
         once("OR NEW.provider <> OLD.provider",
              "OR NEW.provider = OLD.provider"), True),
        ("0011 provider reference edited after genesis rejected",
         once("OR NEW.provider_account_ref_id\n"
              "                <> OLD.provider_account_ref_id",
              "OR NEW.provider_account_ref_id\n"
              "                = OLD.provider_account_ref_id"),
         True),
        ("0011 scope binding edited after genesis rejected",
         once("OR NEW.oauth_scope_binding_id\n"
              "                <> OLD.oauth_scope_binding_id",
              "OR NEW.oauth_scope_binding_id\n"
              "                = OLD.oauth_scope_binding_id"),
         True),
        ("0011 created instant edited after genesis rejected",
         once("OR NEW.created_at <> OLD.created_at",
              "OR NEW.created_at = OLD.created_at"), True),
        ("0011 resulting state kind apart rejected",
         once("last_operation_resulting_state_kind = state_kind",
              "last_operation_resulting_state_kind "
              "<> state_kind"), True),
        ("0011 resulting since apart rejected",
         once("AND last_operation_resulting_state_since\n"
              "            IS NOT DISTINCT FROM state_since",
              "AND last_operation_resulting_state_since\n"
              "            IS DISTINCT FROM state_since"), True),
        ("0011 resulting cause apart rejected",
         once("AND "
              "last_operation_resulting_authorization_lost_cause\n"
              "            IS NOT DISTINCT FROM "
              "authorization_lost_cause",
              "AND "
              "last_operation_resulting_authorization_lost_cause\n"
              "            IS DISTINCT FROM "
              "authorization_lost_cause"), True),
        ("0011 create floor weakened rejected",
         once("AND generation >= 1", "AND generation >= 0"),
         True),
        ("0011 healthy no-change floor weakened rejected",
         nth("AND generation >= 2", "AND generation >= 1", 1),
         True),
        ("0011 degraded entry floor weakened rejected",
         nth("AND generation >= 2", "AND generation >= 1", 2),
         True),
        ("0011 authorization lost entry floor weakened rejected",
         nth("AND generation >= 2", "AND generation >= 1", 3),
         True),
        ("0011 disconnect floor weakened rejected",
         nth("AND generation >= 2", "AND generation >= 1", 4),
         True),
        ("0011 healthy recovery floor weakened rejected",
         nth("AND generation >= 3", "AND generation >= 2", 1),
         True),
        ("0011 degraded no-change floor weakened rejected",
         nth("AND generation >= 3", "AND generation >= 2", 2),
         True),
        ("0011 authorization lost no-change floor weakened "
         "rejected",
         nth("AND generation >= 3", "AND generation >= 2", 3),
         True),
        ("0011 reconnect floor weakened rejected",
         nth("AND generation >= 3", "AND generation >= 2", 4),
         True),
        ("0011 effective partial unique predicate dropped "
         "rejected",
         once("    WHERE state_kind <> "
              "'disconnected_by_owner';", ";"), True),
        ("0011 effective partial unique authorization lost "
         "escape rejected",
         once("    WHERE state_kind <> "
              "'disconnected_by_owner';",
              "    WHERE state_kind IN "
              "('connected', 'degraded');"), True),
        ("0011 storage connection unique dropped rejected",
         once("UNIQUE (storage_connection_id)",
              "CHECK (storage_connection_id IS NOT NULL)"),
         True),
        ("0011 validator ledger check dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"),
         True),
        ("0011 validator ledger account dropped rejected",
         once("WHERE account_id = NEW.owner_account_id",
              "WHERE account_id <> NEW.owner_account_id"),
         True),
        ("0011 validator genesis exempt rejected",
         once("    IF (NOT EXISTS (",
              "    IF (NEW.generation > 1 AND NOT EXISTS ("),
         True),
        ("0011 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_account_cloud_connection();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_account_cloud_connection();"),
         True),
        ("0011 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0011 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 1), True),
        ("0011 genesis future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 1), True),
        ("0011 update backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 2), True),
        ("0011 update future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 2), True),
        ("0011 provider set widened rejected",
         once("provider IN ('google_drive', 'one_drive')",
              "provider IN ('google_drive', 'one_drive', "
              "'icloud')"), True),
        ("0011 token column rejected", add_column("token"), True),
        ("0011 email column rejected", add_column("email"), True),
        ("0011 public key column rejected",
         add_column("public_key"), True),
        ("0011 access token column rejected",
         add_column("access_token"), True),
        ("0011 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_cloud_connection FOREIGN KEY "
              "(owner_account_id) REFERENCES "
              "app.account_cloud_connections "
              "(cloud_connection_id);\n\nCOMMIT;"), True),
        ("0011 quoted mixed-case identifier rejected",
         once("    cloud_connection_id uuid NOT NULL,",
              '    "Cloud_Connection_Id" uuid NOT NULL,'),
         True),
        ("0011 non-breaking space separator rejected",
         once("NEW.state_kind <> 'connected'",
              "NEW.state_kind\u00a0<>\u00a0'connected'"), True),
        ("0011 vertical tab separator rejected",
         once("NEW.state_kind <> 'connected'",
              "NEW.state_kind\v<>\v'connected'"), True),
        ("0011 Kelvin sign identifier lookalike rejected",
         once("    cloud_connection_id uuid NOT NULL,",
              "    cloud_connection_id uuid NOT NULL,\n"
              "    \u212aey text,"), True),
        ("0011 non-breaking space before semicolon rejected",
         once("PERFORM app.guard_fail();",
              "PERFORM app.guard_fail()\u00a0;"), True),
        ("0011 vertical tab around comma rejected",
         once("owner_account_id, provider, "
              "provider_account_ref_id",
              "owner_account_id\v,\vprovider, "
              "provider_account_ref_id"), True),
        ("0011 em space around cast rejected",
         once("'00000000-0000-0000-0000-000000000000'::uuid",
              "'00000000-0000-0000-0000-000000000000'"
              "\u2003::\u2003uuid"), True),
        ("0011 non-breaking space at file end rejected",
         sql + "\u00a0", True),
        ("0011 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence\n"
              "\nCOMMIT;"), False),
        ("0011 reformat-only accepted",
         once("CREATE TABLE app.account_cloud_connections (\n"
              "    cloud_connection_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_cloud_connections" (\n'
              '        "cloud_connection_id"   uuid   '
              'NOT NULL,'), False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0011 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0011 ")
    _assert_fixtures_mutated(sql, fixtures, "0011 ")
    return fixtures


EXPECTED_COLUMNS_0012 = {'account_email_changes': [
                        ('account_id', 'uuid', True),
                        ('current_identity_id', 'uuid', True),
                        ('generation', 'bigint', True),
                        ('created_at', 'timestamptz', True),
                        ('last_event_at', 'timestamptz', True),
                        ('state_kind', 'text', True),
                        ('pending_change_id', 'uuid', False),
                        ('pending_to_identity_id', 'uuid', False),
                        ('pending_effective_at',
                         'timestamptz', False),
                        ('pending_safety_wait_secs',
                         'bigint', False),
                        ('pending_initiated_by_device_id',
                         'uuid', False),
                        ('pending_initiation_method',
                         'text', False),
                        ('last_operation_id', 'uuid', False),
                        ('last_operation_kind', 'text', False),
                        ('last_operation_outcome',
                         'text', False),
                        ('last_operation_recorded_at',
                         'timestamptz', False),
                        ('last_operation_device_id',
                         'uuid', False),
                        ('last_operation_method',
                         'text', False),
                        ('last_operation_change_id',
                         'uuid', False),
                        ('last_operation_cancellation_channel',
                         'text', False),
                        ('last_operation_from_identity_id',
                         'uuid', False),
                        ('last_operation_to_identity_id',
                         'uuid', False)]}
EXPECTED_CONSTRAINTS_0012 = {'account_email_changes': [
                        'pk_account_email_changes',
                        'fk_account_email_changes_account',
                        'uq_account_email_changes_current',
                        'ck_account_email_changes_ids_not_nil',
                        'ck_account_email_changes_generation',
                        'ck_account_email_changes_state_kind',
                        'ck_account_email_changes_pending_'
                        'method',
                        'ck_account_email_changes_operation_'
                        'kind',
                        'ck_account_email_changes_operation_'
                        'outcome',
                        'ck_account_email_changes_operation_'
                        'method',
                        'ck_account_email_changes_cancellation_'
                        'channel',
                        'ck_account_email_changes_whole_'
                        'seconds',
                        'ck_account_email_changes_instant_'
                        'order',
                        'ck_account_email_changes_state_matrix',
                        'ck_account_email_changes_operation_'
                        'matrix',
                        'ck_account_email_changes_kind_outcome',
                        'ck_account_email_changes_recorded_'
                        'floor']}
EXPECTED_TABLES_0012 = set(EXPECTED_COLUMNS_0012)
EXPECTED_INDEXES_0012 = {
    'uq_account_email_changes_pending_to',
    'ix_account_email_changes_pending_effective'}
EXPECTED_FUNCTIONS_0012 = ['guard_account_email_changes',
                           'validate_account_email_change']
EXPECTED_TRIGGERS_0012 = {
    'trg_account_email_changes_guard': (
        False, 'BEFORE INSERT OR UPDATE OR DELETE',
        'account_email_changes', False,
        'guard_account_email_changes'),
    'trg_account_email_changes_valid': (
        True, 'AFTER INSERT OR UPDATE',
        'account_email_changes', True,
        'validate_account_email_change')}
EXPECTED_HASHES_0012 = {'constraint:account_email_changes.ck_account_email_changes_cancellation_channel': '4e1d3dcbcda6ee0f',
 'constraint:account_email_changes.ck_account_email_changes_generation': '60805c4a8f3d4e72',
 'constraint:account_email_changes.ck_account_email_changes_ids_not_nil': '6c647ea315ef0480',
 'constraint:account_email_changes.ck_account_email_changes_instant_order': '571ed8e6c24b3988',
 'constraint:account_email_changes.ck_account_email_changes_kind_outcome': 'c1c2f2ca6c32acb5',
 'constraint:account_email_changes.ck_account_email_changes_operation_kind': '77df9ad90cf0077a',
 'constraint:account_email_changes.ck_account_email_changes_operation_matrix': 'd3927ca832bf2137',
 'constraint:account_email_changes.ck_account_email_changes_operation_method': 'a3727c296b9e7412',
 'constraint:account_email_changes.ck_account_email_changes_operation_outcome': 'ee55b26717bdc9ec',
 'constraint:account_email_changes.ck_account_email_changes_pending_method': 'f016277180d9600f',
 'constraint:account_email_changes.ck_account_email_changes_recorded_floor': '50484bc27b5efd26',
 'constraint:account_email_changes.ck_account_email_changes_state_kind': '445bebe6c920b40f',
 'constraint:account_email_changes.ck_account_email_changes_state_matrix': '69a5be919ada827f',
 'constraint:account_email_changes.ck_account_email_changes_whole_seconds': 'a3c2004ad76908cb',
 'constraint:account_email_changes.fk_account_email_changes_account': '4bf1fc9f7f0c1d23',
 'constraint:account_email_changes.pk_account_email_changes': '3cfb99bbe5be30e0',
 'constraint:account_email_changes.uq_account_email_changes_current': '936b087dde3b36b0',
 'function-body:guard_account_email_changes': '8c074fc2e9975790',
 'function-body:validate_account_email_change': '9382c1915a43e43e',
 'function:guard_account_email_changes': 'e4c58aa97ea3a509',
 'function:validate_account_email_change': '2dd4a2eb02cfe6b1',
 'index:ix_account_email_changes_pending_effective': '8dd2eb5ab909ed45',
 'index:uq_account_email_changes_pending_to': 'cee0360f2e7f3e3f',
 'migration:normalized': '5100b43242608b92',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_email_changes': 'bd4ae1072fc23b59',
 'trigger:trg_account_email_changes_guard': '76a90b4e625f7286',
 'trigger:trg_account_email_changes_valid': '7460b9d206a0800a'}
EXPECTED_KINDS_0012 = ['begin',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0012 = {
    'guard_account_email_changes': 1,
    'validate_account_email_change': 1,
}

# Slice 0012 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the email
# change row must never carry. The base list already covers
# secret, plaintext, token, email, filename and password as
# standalone words; the closed literals carrying those words
# (vault_password, old_email_otp and the kind literals) are
# stripped with the string literals, and identifiers carrying
# "email" are allowlisted only where they carry the
# account_email_change stem, asserted separately in
# validate_0012 together with the prefixed/suffixed variants.
FORBIDDEN_WORDS_0012 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "integrity", "otp", "address",
]
MARKERS_0012 = [
    ("EC-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("EC-B1 genesis idle only", "NEW.state_kind <> 'idle'", 1),
    ("EC-B1 genesis created equals event instant",
     "NEW.created_at <> NEW.last_event_at", 1),
    ("EC-B1 genesis created equals account created instant",
     "NEW.created_at <> account_created_at", 1),
    ("EC-B1 genesis account created read under share lock",
     "FROM app.accounts WHERE account_id = NEW.account_id "
     "FOR SHARE", 1),
    ("EC-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("EC-B2 operation identifier fresh null-safe",
     "NEW.last_operation_id IS NOT DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("EC-B2 account immutable",
     "NEW.account_id <> OLD.account_id", 1),
    ("EC-B2 created instant immutable",
     "NEW.created_at <> OLD.created_at", 1),
    ("EC-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("EC-B2 apply idle to idle transition",
     "OLD.state_kind = 'idle' AND NEW.state_kind = 'idle'", 1),
    ("EC-B2 initiate idle to pending transition",
     "OLD.state_kind = 'idle' AND NEW.state_kind = "
     "'pending_safety_wait'", 1),
    ("EC-B2 cancel pending to idle transition",
     "OLD.state_kind = 'pending_safety_wait' AND "
     "NEW.state_kind = 'idle' AND NEW.last_operation_kind "
     "= 'cancel_pending'", 1),
    ("EC-B2 complete pending to idle transition",
     "OLD.state_kind = 'pending_safety_wait' AND "
     "NEW.state_kind = 'idle' AND NEW.last_operation_kind "
     "= 'complete_pending'", 1),
    ("EC-B2 complete at or after the effective instant",
     "NEW.last_event_at >= OLD.pending_effective_at", 1),
    ("EC-B2 cancel recorded target is the pending target",
     "NEW.last_operation_to_identity_id "
     "= OLD.pending_to_identity_id", 1),
    ("EC-B2 cancel and complete change is the pending change",
     "NEW.last_operation_change_id = OLD.pending_change_id", 2),
    ("EC-B2 complete current is the pending target",
     "NEW.current_identity_id = OLD.pending_to_identity_id", 1),
    ("EC-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("EC-B5 ledger entry for every recorded last operation",
     "FROM app.account_operation_ledger_entries "
     "WHERE account_id = NEW.account_id "
     "AND operation_id = NEW.last_operation_id", 1),
    ("EC-B5 genesis snapshot skipped by the validator",
     "NEW.last_operation_id IS NOT NULL", 1),
    ("EC-B2 primary key account",
     "PRIMARY KEY (account_id)", 1),
    ("EC-B2 current identity unique",
     "UNIQUE (current_identity_id)", 1),
    ("EC-B2 pending target partial unique predicate",
     "ON app.account_email_changes "
     "(pending_to_identity_id) WHERE state_kind = "
     "'pending_safety_wait'", 1),
    ("EC-B4 pending effective partial index predicate",
     "ON app.account_email_changes "
     "(pending_effective_at) WHERE state_kind = "
     "'pending_safety_wait'", 1),
    ("EC-B2 pending device exact null-safe in recorded floor",
     "pending_initiated_by_device_id IS NOT DISTINCT FROM "
     "last_operation_device_id", 1),
    ("EC-B2 effective instant exact epoch difference",
     "EXTRACT(EPOCH FROM pending_effective_at) "
     "- EXTRACT(EPOCH FROM last_event_at) "
     "= pending_safety_wait_secs", 1),
    ("EC-B2 genesis generation floor shape",
     "generation = 1", 1),
    ("EC-B2 generation floor 2 shapes", "generation >= 2", 2),
    ("EC-B2 generation floor 3 shapes", "generation >= 3", 2),
    ("EC-B2 recorded instant equals event instant",
     "last_operation_recorded_at = last_event_at", 1),
    ("EC-B2 complete recorded after created instant",
     "last_operation_recorded_at > created_at", 1),
    ("EC-B2 from identity differs from to identity",
     "last_operation_from_identity_id "
     "<> last_operation_to_identity_id", 4),
    ("EC-B2 closed initiation method set",
     "'vault_password', 'recovery_key'", 1),
    ("EC-B2 closed apply method set",
     "'vault_password', 'biometric_current_set'", 2),
    ("EC-B2 closed cancellation channel set",
     "'old_email_otp', 'trusted_device'", 1),
]
BOUND_MARKERS_0012 = [
    ("generation range 1..1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("safety wait floor 259200",
     r"pending_safety_wait_secs >= 259200", 1),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
    ("nil uuid literal",
     r"00000000-0000-0000-0000-000000000000", 10),
]


def validate_0012(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0012."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0012 no ALTER in slice 0012 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0012 ")
    check("after slice 0001" in lower,
          "0012 header states the slice 0001 dependency")
    _check_guard_markers(
        check, sql, "0012",
        ("EC-B1", "EC-B2", "EC-B3", "EC-B4", "EC-B5", "EC-B6"))

    check(kinds == EXPECTED_KINDS_0012,
          f"0012 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0012, "0012 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0012, EXPECTED_COLUMNS_0012,
        EXPECTED_CONSTRAINTS_0012, "0012 ",
        f"0012 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "base_generation",
                   "resulting_generation", "resulting_current",
                   "pending_from", "pending_initiated_at",
                   "fence"):
        check(absent not in scan,
              f"0012 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0012,
          "0012 partial pending unique plus partial pending "
          f"index only (found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0012,
        "0012 ", "0012 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0012", 5)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0012,
                    "0012 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 1,
          "0012 deferred: bundle-validator constraint trigger "
          "only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0012,
        EXPECTED_RETURN_COUNTS_0012, len(EXPECTED_TRIGGERS_0012),
        "0012 ", "0012 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0012, BOUND_MARKERS_0012,
                   "0012 ")
    guard_body = strip_sql(function_bodies.get(
        "guard_account_email_changes", ""), strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_account_email_change", ""), strip_strings=False)
    check(flat.count("FOR SHARE") == 1
          and flat.count("FROM app.accounts") == 1
          and "FROM app.accounts" in guard_body
          and "account_operation_ledger_entries"
          not in guard_body
          and "account_operation_ledger_entries"
          in validator_body
          and "FROM app.spaces" not in flat
          and "FROM app.account_devices" not in flat,
          "0012 EC-B3 guard reads only the accounts created "
          "instant at genesis (authority is the caller's side)")

    _check_references_and_instants(check, scan, "0012 ",
                                   expected_references=1)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0012, "0012 ")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0012 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0012 absent in code: '*_token' identifier")
    # "email" may appear in code identifiers only inside the
    # account_email_change stem (table, constraint, index,
    # trigger and function names); the closed kind and channel
    # literals are stripped with the string literals, so an
    # address axis can never hide behind the stem.
    email_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "email" in token]
    check(all("account_email_change" in token
              for token in email_tokens),
          "0012 email only inside account_email_change "
          f"identifiers (found {sorted(set(email_tokens))})")
    for fragment in ("secret", "plaintext", "token",
                     "password", "digest", "otp", "address",
                     "attestation", "assertion", "evidence",
                     "filename", "name", "push", "wipe",
                     "pii", "grant"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0012 absent in code: identifier carrying "
              f"{fragment!r}")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0012, EXPECTED_INDEXES_0012,
        EXPECTED_TRIGGERS_0012, EXPECTED_TABLES_0012,
        EXPECTED_FUNCTIONS_0012,
        "0012 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0012 identifiers fit the 63-byte PostgreSQL limit",
        "0012 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0012, "0012 ",
                   "0012 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0012(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0012."""
    once = _fixture_once(sql, "0012 ")
    nth = _fixture_nth(sql, "0012 ")

    def add_column(column: str) -> str:
        return once(
            "    account_id uuid NOT NULL,",
            f"    account_id uuid NOT NULL,\n"
            f"    {column} text,")

    fixtures = [
        ("0012 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"),
         True),
        ("0012 genesis non-idle allowed rejected",
         once("OR NEW.state_kind <> 'idle'",
              "OR NEW.state_kind = 'idle'"), True),
        ("0012 genesis with a pending axis allowed rejected",
         once("NEW.pending_initiation_method\n"
              "            ) <> 0",
              "NEW.pending_initiation_method\n"
              "            ) = 0"), True),
        ("0012 genesis with a last operation allowed rejected",
         once("NEW.last_operation_to_identity_id\n"
              "            ) <> 0",
              "NEW.last_operation_to_identity_id\n"
              "            ) = 0"), True),
        ("0012 genesis created apart from event rejected",
         once("OR NEW.created_at <> NEW.last_event_at",
              "OR NEW.created_at < NEW.last_event_at"), True),
        ("0012 genesis created apart from account rejected",
         once("OR NEW.created_at <> account_created_at",
              "OR NEW.created_at < account_created_at"), True),
        ("0012 genesis account read without share lock "
         "rejected",
         once("        FOR SHARE;", ";"), True),
        ("0012 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0012 operation identifier reuse allowed rejected",
         once("IS NOT DISTINCT FROM OLD.last_operation_id",
              "IS DISTINCT FROM OLD.last_operation_id"), True),
        ("0012 event instant moving backwards allowed "
         "rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at < OLD.last_event_at "
              "- interval '1 second'"), True),
        ("0012 apply from pending allowed rejected",
         once("OLD.state_kind = 'idle'\n"
              "                AND NEW.state_kind = 'idle'",
              "OLD.state_kind = 'pending_safety_wait'\n"
              "                AND NEW.state_kind = 'idle'"),
         True),
        ("0012 initiate from pending allowed rejected",
         once("OLD.state_kind = 'idle'\n"
              "                AND NEW.state_kind = "
              "'pending_safety_wait'",
              "OLD.state_kind = 'pending_safety_wait'\n"
              "                AND NEW.state_kind = "
              "'pending_safety_wait'"), True),
        ("0012 cancel from idle allowed rejected",
         once("OLD.state_kind = 'pending_safety_wait'\n"
              "                AND NEW.state_kind = 'idle'\n"
              "                AND NEW.last_operation_kind "
              "= 'cancel_pending'",
              "OLD.state_kind = 'idle'\n"
              "                AND NEW.state_kind = 'idle'\n"
              "                AND NEW.last_operation_kind "
              "= 'cancel_pending'"), True),
        ("0012 complete from idle allowed rejected",
         once("OLD.state_kind = 'pending_safety_wait'\n"
              "                AND NEW.state_kind = 'idle'\n"
              "                AND NEW.last_operation_kind\n"
              "                    = 'complete_pending'",
              "OLD.state_kind = 'idle'\n"
              "                AND NEW.state_kind = 'idle'\n"
              "                AND NEW.last_operation_kind\n"
              "                    = 'complete_pending'"), True),
        ("0012 cancel wrong change identifier rejected",
         nth("NEW.last_operation_change_id\n"
             "                    = OLD.pending_change_id",
             "NEW.last_operation_change_id\n"
             "                    <> OLD.pending_change_id", 1),
         True),
        ("0012 complete wrong change identifier rejected",
         nth("NEW.last_operation_change_id\n"
             "                    = OLD.pending_change_id",
             "NEW.last_operation_change_id\n"
             "                    <> OLD.pending_change_id", 2),
         True),
        ("0012 complete before the deadline allowed rejected",
         once("AND NEW.last_event_at\n"
              "                    >= OLD.pending_effective_at",
              "AND NEW.last_event_at\n"
              "                    <= OLD.pending_effective_at"),
         True),
        ("0012 complete at the deadline banned rejected",
         once("AND NEW.last_event_at\n"
              "                    >= OLD.pending_effective_at",
              "AND NEW.last_event_at\n"
              "                    > OLD.pending_effective_at"),
         True),
        ("0012 cancel changing the current identity rejected",
         nth("NEW.current_identity_id\n"
             "                    = OLD.current_identity_id",
             "NEW.current_identity_id\n"
             "                    <> OLD.current_identity_id", 2),
         True),
        ("0012 initiate biometric method allowed rejected",
         once("'vault_password', 'recovery_key'",
              "'vault_password', 'recovery_key', "
              "'biometric_current_set'"), True),
        ("0012 initiate vault without a device allowed "
         "rejected",
         once("pending_initiation_method\n"
              "                        = 'vault_password'\n"
              "                    AND num_nonnulls(\n"
              "                        "
              "pending_initiated_by_device_id\n"
              "                    ) = 1",
              "pending_initiation_method\n"
              "                        = 'vault_password'\n"
              "                    AND num_nonnulls(\n"
              "                        "
              "pending_initiated_by_device_id\n"
              "                    ) >= 0"), True),
        ("0012 safety wait floor lowered to 259199 rejected",
         once("pending_safety_wait_secs >= 259200",
              "pending_safety_wait_secs >= 259199"), True),
        ("0012 effective instant epoch difference loosened "
         "rejected",
         once("                = pending_safety_wait_secs",
              "                >= pending_safety_wait_secs"),
         True),
        ("0012 half-pending state allowed rejected",
         once("pending_initiation_method\n"
              "            ) = 5",
              "pending_initiation_method\n"
              "            ) >= 1"), True),
        ("0012 half-recorded operation tuple allowed "
         "rejected",
         once("last_operation_to_identity_id\n"
              "            ) = 0",
              "last_operation_to_identity_id\n"
              "            ) <= 9"), True),
        ("0012 kind outcome cross pairing rejected",
         once("AND last_operation_outcome = 'applied'",
              "AND last_operation_outcome "
              "= 'pending_initiated'"), True),
        ("0012 cancel generation floor lowered to 2 rejected",
         nth("AND generation >= 3", "AND generation >= 2", 1),
         True),
        ("0012 complete generation floor lowered to 2 "
         "rejected",
         nth("AND generation >= 3", "AND generation >= 2", 2),
         True),
        ("0012 from identity equal to to identity rejected",
         once("last_operation_from_identity_id\n"
              "                <> last_operation_to_identity_id",
              "last_operation_from_identity_id\n"
              "                = last_operation_to_identity_id"),
         True),
        ("0012 current identity unique dropped rejected",
         once("UNIQUE (current_identity_id)",
              "CHECK (current_identity_id IS NOT NULL)"),
         True),
        ("0012 pending target partial unique predicate "
         "dropped rejected",
         once("    ON app.account_email_changes "
              "(pending_to_identity_id)\n"
              "    WHERE state_kind = 'pending_safety_wait';",
              "    ON app.account_email_changes "
              "(pending_to_identity_id);"), True),
        ("0012 pending effective partial index predicate "
         "dropped rejected",
         once("    ON app.account_email_changes "
              "(pending_effective_at)\n"
              "    WHERE state_kind = 'pending_safety_wait';",
              "    ON app.account_email_changes "
              "(pending_effective_at);"), True),
        ("0012 validator ledger check dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"),
         True),
        ("0012 validator demanding a genesis entry rejected",
         once("    IF NEW.last_operation_id IS NOT NULL\n"
              "        AND (NOT EXISTS (",
              "    IF (NOT EXISTS ("), True),
        ("0012 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_account_email_change();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_account_email_change();"),
         True),
        ("0012 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0012 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 1), True),
        ("0012 genesis future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 1), True),
        ("0012 update backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 2), True),
        ("0012 update future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 2), True),
        ("0012 initiate fingerprint target apart rejected",
         once("AND NEW.pending_to_identity_id\n"
              "                    = "
              "NEW.last_operation_to_identity_id",
              "AND NEW.pending_to_identity_id\n"
              "                    <> "
              "NEW.last_operation_to_identity_id"), True),
        ("0012 idle row with initiate floor allowed rejected",
         once("= 'initiate_without_old_email_access'\n"
              "            AND state_kind = "
              "'pending_safety_wait'",
              "= 'initiate_without_old_email_access'\n"
              "            AND state_kind = 'idle'"), True),
        ("0012 complete carrying a method allowed rejected",
         once("AND num_nonnulls(\n"
              "                last_operation_device_id,\n"
              "                last_operation_method,\n"
              "                "
              "last_operation_cancellation_channel\n"
              "            ) = 0",
              "AND num_nonnulls(\n"
              "                last_operation_device_id,\n"
              "                last_operation_method,\n"
              "                "
              "last_operation_cancellation_channel\n"
              "            ) <= 1"), True),
        ("0012 email address column rejected",
         add_column("email_address"), True),
        ("0012 otp code column rejected",
         add_column("otp_code"), True),
        ("0012 password column rejected",
         add_column("password"), True),
        ("0012 access token column rejected",
         add_column("access_token"), True),
        ("0012 public key column rejected",
         add_column("public_key"), True),
        ("0012 digest column rejected",
         add_column("digest"), True),
        ("0012 ALTER adding an accounts foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.accounts ADD CONSTRAINT "
              "fk_accounts_email_change FOREIGN KEY "
              "(account_id) REFERENCES "
              "app.account_email_changes (account_id);"
              "\n\nCOMMIT;"), True),
        ("0012 quoted mixed-case identifier rejected",
         once("    account_id uuid NOT NULL,",
              '    "Account_Id" uuid NOT NULL,'), True),
        ("0012 non-breaking space separator rejected",
         once("NEW.state_kind <> 'idle'",
              "NEW.state_kind\u00a0<>\u00a0'idle'"), True),
        ("0012 vertical tab separator rejected",
         once("NEW.state_kind <> 'idle'",
              "NEW.state_kind\v<>\v'idle'"), True),
        ("0012 Kelvin sign identifier lookalike rejected",
         once("    account_id uuid NOT NULL,",
              "    account_id uuid NOT NULL,\n"
              "    \u212aey text,"), True),
        ("0012 non-breaking space before semicolon rejected",
         once("PERFORM app.guard_fail();",
              "PERFORM app.guard_fail()\u00a0;"), True),
        ("0012 vertical tab around comma rejected",
         once("pending_change_id, pending_to_identity_id",
              "pending_change_id\v,\vpending_to_identity_id"),
         True),
        ("0012 em space around cast rejected",
         once("'00000000-0000-0000-0000-000000000000'::uuid",
              "'00000000-0000-0000-0000-000000000000'"
              "\u2003::\u2003uuid"), True),
        ("0012 non-breaking space at file end rejected",
         sql + "\u00a0", True),
        ("0012 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence\n"
              "\nCOMMIT;"), False),
        ("0012 reformat-only accepted",
         once("CREATE TABLE app.account_email_changes (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_email_changes" (\n'
              '        "account_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0012 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0012 ")
    _assert_fixtures_mutated(sql, fixtures, "0012 ")
    return fixtures


EXPECTED_COLUMNS_0013 = {'space_cloud_storages': [('space_id', 'uuid', True),
 ('owner_account_id', 'uuid', True),
 ('destination_cloud_connection_id', 'uuid', True),
 ('destination_storage_connection_id', 'uuid', True),
 ('phase', 'text', True),
 ('migration_id', 'uuid', False),
 ('from_cloud_connection_id', 'uuid', False),
 ('from_storage_connection_id', 'uuid', False),
 ('to_cloud_connection_id', 'uuid', False),
 ('to_storage_connection_id', 'uuid', False),
 ('total_objects', 'numeric', False),
 ('total_bytes', 'numeric', False),
 ('copied_objects', 'numeric', False),
 ('copied_bytes', 'numeric', False),
 ('fence_epoch', 'bigint', False),
 ('fence_policy_version', 'bigint', False),
 ('last_migration_id', 'uuid', False),
 ('created_at', 'timestamptz', True),
 ('generation', 'bigint', True),
 ('last_event_at', 'timestamptz', True),
 ('last_operation_id', 'uuid', True),
 ('last_operation_kind', 'text', True),
 ('base_generation', 'bigint', True),
 ('resulting_generation', 'bigint', True),
 ('resulting_phase', 'text', True),
 ('resulting_destination_cloud_connection_id', 'uuid', True),
 ('resulting_destination_storage_connection_id', 'uuid', True),
 ('resulting_copied_objects', 'numeric', True),
 ('resulting_copied_bytes', 'numeric', True),
 ('operation_epoch', 'bigint', False),
 ('operation_policy_version', 'bigint', False),
 ('actor_account_id', 'uuid', False),
 ('device_id', 'uuid', False),
 ('method', 'text', False),
 ('mode', 'text', False),
 ('old_owner_account_id', 'uuid', False),
 ('source_provider', 'text', False),
 ('destination_provider', 'text', False),
 ('source_provider_account_ref_id', 'uuid', False),
 ('destination_provider_account_ref_id', 'uuid', False),
 ('source_oauth_scope_binding_id', 'uuid', False),
 ('destination_oauth_scope_binding_id', 'uuid', False),
 ('source_serving', 'text', False),
 ('destination_serving', 'text', False),
 ('free_space_bytes', 'numeric', False),
 ('quota_used_bytes', 'numeric', False),
 ('quota_reserved_bytes', 'numeric', False),
 ('quota_limit_bytes', 'numeric', False),
 ('verify_conclusion', 'text', False),
 ('aborter', 'text', False),
 ('cleanup_kind', 'text', False),
 ('cleanup_conclusion', 'text', False),
 ('authorization_lost_side', 'text', False)]}
EXPECTED_CONSTRAINTS_0013 = {'space_cloud_storages': ['pk_space_cloud_storages',
 'fk_space_cloud_storages_space',
 'fk_space_cloud_storages_space_owner',
 'fk_space_cloud_storages_destination_cloud',
 'fk_space_cloud_storages_destination_storage',
 'fk_space_cloud_storages_from_cloud',
 'fk_space_cloud_storages_from_storage',
 'fk_space_cloud_storages_to_cloud',
 'fk_space_cloud_storages_to_storage',
 'fk_space_cloud_storages_actor',
 'fk_space_cloud_storages_old_owner',
 'ck_space_cloud_storages_ids_not_nil',
 'ck_space_cloud_storages_generation',
 'ck_space_cloud_storages_phase',
 'ck_space_cloud_storages_operation_kind',
 'ck_space_cloud_storages_closed_sets',
 'ck_space_cloud_storages_numeric_u64',
 'ck_space_cloud_storages_fence_ranges',
 'ck_space_cloud_storages_whole_seconds',
 'ck_space_cloud_storages_instant_order',
 'ck_space_cloud_storages_phase_matrix',
 'ck_space_cloud_storages_destination_pointer',
 'ck_space_cloud_storages_resulting_exact',
 'ck_space_cloud_storages_operation_matrix',
 'ck_space_cloud_storages_operation_fence',
 'ck_space_cloud_storages_recorded_floor']}
EXPECTED_HASHES_0013 = {'constraint:space_cloud_storages.ck_space_cloud_storages_closed_sets': 'fb11b987e61d65cd',
 'constraint:space_cloud_storages.ck_space_cloud_storages_destination_pointer': '44aa485783cb6c21',
 'constraint:space_cloud_storages.ck_space_cloud_storages_fence_ranges': 'd2a5c25a4d40df2f',
 'constraint:space_cloud_storages.ck_space_cloud_storages_generation': 'fd46dae256781fdf',
 'constraint:space_cloud_storages.ck_space_cloud_storages_ids_not_nil': '10985fd0dfe936ae',
 'constraint:space_cloud_storages.ck_space_cloud_storages_instant_order': '375ee55dbbe21a53',
 'constraint:space_cloud_storages.ck_space_cloud_storages_numeric_u64': '53b2dc9663f82612',
 'constraint:space_cloud_storages.ck_space_cloud_storages_operation_fence': 'a4d594b1269a5b55',
 'constraint:space_cloud_storages.ck_space_cloud_storages_operation_kind': 'ffd23d448023c13d',
 'constraint:space_cloud_storages.ck_space_cloud_storages_operation_matrix': '80dcbc899e7aa8ae',
 'constraint:space_cloud_storages.ck_space_cloud_storages_phase': '562017eb04dda570',
 'constraint:space_cloud_storages.ck_space_cloud_storages_phase_matrix': '61eb1795c66adbc8',
 'constraint:space_cloud_storages.ck_space_cloud_storages_recorded_floor': '90e79fa51842f729',
 'constraint:space_cloud_storages.ck_space_cloud_storages_resulting_exact': '0697e0e07fff1f8c',
 'constraint:space_cloud_storages.ck_space_cloud_storages_whole_seconds': 'd0645e1a23cca2d4',
 'constraint:space_cloud_storages.fk_space_cloud_storages_actor': '811b89cb24600903',
 'constraint:space_cloud_storages.fk_space_cloud_storages_destination_cloud': '2086bdd70c84b24b',
 'constraint:space_cloud_storages.fk_space_cloud_storages_destination_storage': '8ce6f643f1e67ed7',
 'constraint:space_cloud_storages.fk_space_cloud_storages_from_cloud': '219890e3693d6ede',
 'constraint:space_cloud_storages.fk_space_cloud_storages_from_storage': '1c255fed6dd6396b',
 'constraint:space_cloud_storages.fk_space_cloud_storages_old_owner': '4e841ab13f868954',
 'constraint:space_cloud_storages.fk_space_cloud_storages_space': 'bc418d7de40dece8',
 'constraint:space_cloud_storages.fk_space_cloud_storages_space_owner': '2fca001e94f39367',
 'constraint:space_cloud_storages.fk_space_cloud_storages_to_cloud': '831ebd74e89b18e0',
 'constraint:space_cloud_storages.fk_space_cloud_storages_to_storage': '817fc3a7015d2dd5',
 'constraint:space_cloud_storages.pk_space_cloud_storages': 'c55b53cfdd9cde91',
 'function-body:guard_space_cloud_storages': '573d840799233b19',
 'function-body:validate_space_cloud_storage': '28a4184bb13be40a',
 'function:guard_space_cloud_storages': 'db0a0e2a05ad52d2',
 'function:validate_space_cloud_storage': 'd16cecb2ac64b139',
 'migration:normalized': 'cd03a11f30792225',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_cloud_storages': '25dfcbf5b10f12aa',
 'trigger:trg_space_cloud_storages_guard': 'ec03bb58f5c2ea7a',
 'trigger:trg_space_cloud_storages_valid': '5da4bba50883a43e'}
EXPECTED_TABLES_0013 = set(EXPECTED_COLUMNS_0013)
EXPECTED_INDEXES_0013 = set()
EXPECTED_FUNCTIONS_0013 = ['guard_space_cloud_storages',
                           'validate_space_cloud_storage']
EXPECTED_TRIGGERS_0013 = {
    'trg_space_cloud_storages_guard': (
        False, 'BEFORE INSERT OR UPDATE OR DELETE',
        'space_cloud_storages', False,
        'guard_space_cloud_storages'),
    'trg_space_cloud_storages_valid': (
        True, 'AFTER INSERT OR UPDATE',
        'space_cloud_storages', True,
        'validate_space_cloud_storage')}
EXPECTED_KINDS_0013 = ['begin',
 'table',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0013 = {
    'guard_space_cloud_storages': 1,
    'validate_space_cloud_storage': 1,
}

# Slice 0013 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the storage row
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; the closed method literal carrying "password" is
# stripped with the string literals, and the provider and oauth
# axes are the recorded binding axes of the domain, asserted
# separately in validate_0013 together with the prefixed and
# suffixed variants. The verify conclusion axis is named to
# keep "verification" out of the code entirely.
FORBIDDEN_WORDS_0013 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification",
]
MARKERS_0013 = [
    ("SCM-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("SCM-B1 genesis base generation 0",
     "NEW.base_generation <> 0", 1),
    ("SCM-B1 genesis kind only",
     "NEW.last_operation_kind <> 'genesis'", 1),
    ("SCM-B1 genesis no last migration",
     "NEW.last_migration_id IS NOT NULL", 1),
    ("SCM-B1 genesis created equals event instant",
     "NEW.created_at <> NEW.last_event_at", 1),
    ("SCM-B1 genesis created equals space created instant",
     "NEW.created_at <> space_created_at", 1),
    ("SCM-B1/B2/B3 spaces read under share lock three times",
     "FROM app.spaces WHERE space_id = NEW.space_id "
     "FOR SHARE", 3),
    ("SCM-B2 CAS exactly +1",
     "NEW.generation <> OLD.generation + 1", 1),
    ("SCM-B2 operation identifier fresh",
     "NEW.last_operation_id = OLD.last_operation_id", 1),
    ("SCM-B2 space immutable",
     "NEW.space_id <> OLD.space_id", 1),
    ("SCM-B2 created instant immutable",
     "NEW.created_at <> OLD.created_at", 1),
    ("SCM-B2 event instant never moves backwards",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("SCM-B2 begin idle to copying transition",
     "OLD.phase <> 'idle' OR NEW.phase <> 'copying'", 1),
    ("SCM-B2 begin migration identifier never reused",
     "NEW.migration_id IS NOT DISTINCT FROM "
     "OLD.last_migration_id", 1),
    ("SCM-B2 begin fence epoch exact against spaces row",
     "NEW.fence_epoch IS DISTINCT FROM space_epoch", 1),
    ("SCM-B2 begin fence policy exact against spaces row",
     "NEW.fence_policy_version IS DISTINCT FROM "
     "space_policy_version", 1),
    ("SCM-B2 begin source is the previous destination",
     "NEW.from_cloud_connection_id "
     "<> OLD.destination_cloud_connection_id", 1),
    ("SCM-B2 progress copying to copying transition",
     "OLD.phase <> 'copying' OR NEW.phase <> 'copying'", 1),
    ("SCM-B2 progress copied objects monotone",
     "NEW.copied_objects < OLD.copied_objects", 1),
    ("SCM-B2 progress copied bytes monotone",
     "NEW.copied_bytes < OLD.copied_bytes", 1),
    ("SCM-B2 progress pair must change",
     "NEW.copied_objects = OLD.copied_objects AND "
     "NEW.copied_bytes = OLD.copied_bytes", 1),
    ("SCM-B2 verify from copying only",
     "OLD.phase <> 'copying' OR NEW.phase NOT IN "
     "( 'verified', 'failed_cleanup_pending' )", 1),
    ("SCM-B2 abort copying or verified to aborted",
     "OLD.phase NOT IN ('copying', 'verified') OR "
     "NEW.phase <> 'aborted_cleanup_pending'", 1),
    ("SCM-B2 observe authorization lost to failed",
     "OLD.phase NOT IN ('copying', 'verified') OR "
     "NEW.phase <> 'failed_cleanup_pending'", 1),
    ("SCM-B2 commit verified to source cleanup pending",
     "OLD.phase <> 'verified' OR "
     "NEW.phase <> 'source_cleanup_pending'", 1),
    ("SCM-B2 commit pointer moves to the route target",
     "NEW.destination_cloud_connection_id IS DISTINCT FROM "
     "OLD.to_cloud_connection_id", 1),
    ("SCM-B2 confirm cleanup from a cleanup-pending phase",
     "OLD.phase NOT IN ( 'failed_cleanup_pending', "
     "'aborted_cleanup_pending', "
     "'source_cleanup_pending' )", 1),
    ("SCM-B2 confirm confirmed lands idle",
     "NEW.cleanup_conclusion = 'confirmed' AND "
     "NEW.phase <> 'idle'", 1),
    ("SCM-B2 confirm authorization lost keeps the phase",
     "NEW.phase <> OLD.phase", 1),
    ("SCM-B2 confirm operation epoch exact previous fence",
     "NEW.operation_epoch IS DISTINCT FROM OLD.fence_epoch",
     1),
    ("SCM-B2 confirm operation policy exact previous fence",
     "NEW.operation_policy_version IS DISTINCT FROM "
     "OLD.fence_policy_version", 1),
    ("SCM-B2 observe ownership idle to idle transition",
     "OLD.phase <> 'idle' OR NEW.phase <> 'idle'", 1),
    ("SCM-B2 observe ownership old owner exact",
     "NEW.old_owner_account_id IS DISTINCT FROM "
     "OLD.owner_account_id", 1),
    ("SCM-B2 last migration exact on six transitions",
     "NEW.last_migration_id IS DISTINCT FROM "
     "OLD.last_migration_id", 6),
    ("SCM-B2 owner exact against spaces row three reads",
     "NEW.owner_account_id <> space_owner", 3),
    ("SCM-B2 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("SCM-B5 ledger entry for every last operation",
     "FROM app.space_operation_ledger_entries "
     "WHERE space_id = NEW.space_id "
     "AND operation_id = NEW.last_operation_id", 1),
    ("SCM-B5 pair owner exact three route ends",
     "owner_account_id = NEW.owner_account_id", 3),
    ("SCM-B2 primary key space", "PRIMARY KEY (space_id)", 1),
    ("SCM-B2 composite space owner foreign key deferred",
     "FOREIGN KEY (space_id, owner_account_id) "
     "REFERENCES app.spaces (space_id, owner_account_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION "
     "DEFERRABLE INITIALLY DEFERRED", 1),
    ("SCM-B2 copied never above total objects",
     "copied_objects <= total_objects", 1),
    ("SCM-B2 copied never above total bytes",
     "copied_bytes <= total_bytes", 1),
    ("SCM-B2 route ends differ on both axes",
     "from_cloud_connection_id <> to_cloud_connection_id", 2),
    ("SCM-B2 last migration exact while active",
     "last_migration_id = migration_id", 1),
    ("SCM-B2 resulting phase exact", "resulting_phase = phase",
     1),
    ("SCM-B2 resulting copied zero on idle",
     "resulting_copied_objects = 0", 1),
    ("SCM-B2 begin free space covers the total",
     "free_space_bytes >= total_bytes", 1),
    ("SCM-B2 begin quota snapshot within limit",
     "quota_used_bytes + quota_reserved_bytes "
     "<= quota_limit_bytes", 1),
    ("SCM-B2 automatic begin source degraded",
     "source_serving = 'usable_degraded'", 1),
    ("SCM-B2 destination usable at begin and commit",
     "destination_serving = 'usable'", 2),
    ("SCM-B2 destination never locked at genesis or transfer",
     "destination_serving <> 'locked_cloud'", 2),
    ("SCM-B2 actor is the owner where present",
     "actor_account_id = owner_account_id", 3),
    ("SCM-B2 old owner differs from new owner",
     "old_owner_account_id <> owner_account_id", 1),
    ("SCM-B2 genesis generation floor shape",
     "generation = 1", 1),
    ("SCM-B2 generation floor 2 shape", "generation >= 2", 1),
    ("SCM-B2 generation floor 3 shapes", "generation >= 3", 4),
    ("SCM-B2 generation floor 4 shape", "generation >= 4", 1),
    ("SCM-B2 closed provider set",
     "'google_drive', 'one_drive'", 2),
    ("SCM-B2 closed verify conclusion set",
     "'verified', 'missing', 'mismatch'", 1),
    ("SCM-B2 closed cleanup conclusion set",
     "'confirmed', 'authorization_lost'", 1),
]
BOUND_MARKERS_0013 = [
    ("generation range 1..1000000000",
     r"generation BETWEEN 1 AND 1000000000", 1),
    ("base generation range 0..999999999",
     r"base_generation BETWEEN 0 AND 999999999", 1),
    ("epoch range 1..4294967295 twice",
     r"BETWEEN 1 AND 4294967295", 2),
    ("policy and generation ceilings 1000000000",
     r"BETWEEN 1 AND 1000000000", 3),
    ("u64 ceiling on ten numeric axes",
     r"18446744073709551615", 10),
    ("numeric infinity bound on ten axes",
     r"'Infinity'::numeric", 10),
    ("trunc integer check on ten axes", r"trunc\(", 10),
    ("clock future bound 60s",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 2),
    ("clock backdating bound 300s",
     r"clock_timestamp\(\) - interval '300 seconds'", 2),
    ("nil uuid literal",
     r"00000000-0000-0000-0000-000000000000", 20),
]


def validate_0013(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0013."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0013 no ALTER in slice 0013 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0013 ")
    check("after slices 0001, 0011 and 0012" in lower,
          "0013 header states the slice dependencies")
    _check_guard_markers(
        check, sql, "0013",
        ("SCM-B1", "SCM-B2", "SCM-B3", "SCM-B4", "SCM-B5",
         "SCM-B6"))

    check(kinds == EXPECTED_KINDS_0013,
          f"0013 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0013, "0013 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0013, EXPECTED_COLUMNS_0013,
        EXPECTED_CONSTRAINTS_0013, "0013 ",
        f"0013 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "fence_owner",
                   "cleanup_destination", "source_owner",
                   "destination_owner", "outcome",
                   "recorded_at", "manifest"):
        check(absent not in scan,
              f"0013 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0013,
          "0013 primary key only, no secondary index "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0013,
        "0013 ", "0013 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0013", 13)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0013,
                    "0013 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0013 deferred: composite space owner foreign key "
          "plus bundle-validator constraint trigger only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0013,
        EXPECTED_RETURN_COUNTS_0013, len(EXPECTED_TRIGGERS_0013),
        "0013 ", "0013 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0013, BOUND_MARKERS_0013,
                   "0013 ")
    guard_body = strip_sql(function_bodies.get(
        "guard_space_cloud_storages", ""), strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_space_cloud_storage", ""), strip_strings=False)
    check(flat.count("FOR SHARE") == 3
          and flat.count("FROM app.spaces") == 3
          and "FROM app.spaces" in guard_body
          and "space_operation_ledger_entries"
          not in guard_body
          and "account_cloud_connections" not in guard_body
          and "space_operation_ledger_entries"
          in validator_body
          and "account_cloud_connections" in validator_body
          and "FROM app.accounts" not in flat,
          "0013 SCM-B3 guard reads only the spaces row at "
          "genesis, begin and observe ownership transfer "
          "(authority is the caller's side)")

    _check_references_and_instants(check, scan, "0013 ",
                                   expected_references=10)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0013, "0013 ")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0013 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0013 absent in code: '*_token' identifier")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "digest",
                     "password", "pii", "wipe", "evidence",
                     "grant", "verification", "name"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0013 absent in code: identifier carrying "
              f"{fragment!r}")
    path_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "path" in token]
    check(all(token == "search_path" for token in path_tokens),
          "0013 path only inside search_path pins "
          f"(found {sorted(set(path_tokens))})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0013, EXPECTED_INDEXES_0013,
        EXPECTED_TRIGGERS_0013, EXPECTED_TABLES_0013,
        EXPECTED_FUNCTIONS_0013,
        "0013 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0013 identifiers fit the 63-byte PostgreSQL limit",
        "0013 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0013, "0013 ",
                   "0013 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0013(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0013."""
    once = _fixture_once(sql, "0013 ")
    nth = _fixture_nth(sql, "0013 ")

    def add_column(column: str) -> str:
        return once(
            "    space_id uuid NOT NULL,",
            f"    space_id uuid NOT NULL,\n"
            f"    {column} text,")

    fixtures = [
        ("0013 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"),
         True),
        ("0013 genesis with a last migration allowed rejected",
         once("OR NEW.last_migration_id IS NOT NULL",
              "OR NEW.last_migration_id IS NULL"), True),
        ("0013 genesis created apart from space rejected",
         once("OR NEW.created_at <> space_created_at",
              "OR NEW.created_at < space_created_at"), True),
        ("0013 genesis owner apart from space rejected",
         nth("OR NEW.owner_account_id <> space_owner",
             "OR NEW.owner_account_id = space_owner", 1), True),
        ("0013 genesis space read without share lock rejected",
         nth("        FOR SHARE;", ";", 1), True),
        ("0013 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0013 operation identifier reuse allowed rejected",
         once("OR NEW.last_operation_id = OLD.last_operation_id",
              "OR NEW.last_operation_id "
              "<> OLD.last_operation_id"), True),
        ("0013 event instant moving backwards allowed rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at < OLD.last_event_at "
              "- interval '1 second'"), True),
        ("0013 begin from copying allowed rejected",
         once("IF OLD.phase <> 'idle'\n"
              "                OR NEW.phase <> 'copying'",
              "IF OLD.phase <> 'copying'\n"
              "                OR NEW.phase <> 'copying'"),
         True),
        ("0013 begin reusing the last migration rejected",
         once("OR NEW.migration_id\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.last_migration_id",
              "OR NEW.migration_id\n"
              "                    IS DISTINCT FROM "
              "OLD.last_migration_id"), True),
        ("0013 begin fence epoch apart from spaces rejected",
         once("OR NEW.fence_epoch IS DISTINCT FROM space_epoch",
              "OR NEW.fence_epoch "
              "IS NOT DISTINCT FROM space_epoch"), True),
        ("0013 begin automatic carrying an actor rejected",
         once("mode = 'automatic'\n"
              "                    AND num_nonnulls(\n"
              "                        actor_account_id, "
              "device_id, method\n"
              "                    ) = 0",
              "mode = 'automatic'\n"
              "                    AND num_nonnulls(\n"
              "                        actor_account_id, "
              "device_id, method\n"
              "                    ) <= 3"), True),
        ("0013 begin manual actor not the owner rejected",
         nth("AND actor_account_id = owner_account_id",
             "AND actor_account_id <> owner_account_id", 1),
         True),
        ("0013 begin free space below the total rejected",
         once("AND free_space_bytes >= total_bytes",
              "AND free_space_bytes < total_bytes"), True),
        ("0013 begin quota adding the total rejected",
         once("AND quota_used_bytes + quota_reserved_bytes\n"
              "                <= quota_limit_bytes",
              "AND quota_used_bytes + quota_reserved_bytes\n"
              "                + total_bytes "
              "<= quota_limit_bytes"), True),
        ("0013 begin same provider account allowed rejected",
         once("AND NOT (\n"
              "                source_provider "
              "= destination_provider",
              "AND NOT (\n"
              "                source_provider "
              "<> destination_provider"), True),
        ("0013 progress copied objects regression rejected",
         once("OR NEW.copied_objects < OLD.copied_objects",
              "OR NEW.copied_objects > OLD.copied_objects"),
         True),
        ("0013 progress unchanged pair allowed rejected",
         once("NEW.copied_objects = OLD.copied_objects\n"
              "                    AND NEW.copied_bytes "
              "= OLD.copied_bytes",
              "NEW.copied_objects <> OLD.copied_objects\n"
              "                    AND NEW.copied_bytes "
              "= OLD.copied_bytes"), True),
        ("0013 progress copied above total allowed rejected",
         once("AND copied_objects <= total_objects",
              "AND copied_objects >= total_objects"), True),
        ("0013 verify verified before full copy rejected",
         once("AND phase = 'verified'\n"
              "                    AND copied_objects "
              "= total_objects",
              "AND phase = 'verified'\n"
              "                    AND copied_objects "
              "<= total_objects"), True),
        ("0013 verify missing landing verified rejected",
         once("verify_conclusion IN (\n"
              "                        'missing', 'mismatch'\n"
              "                    )\n"
              "                    AND phase "
              "= 'failed_cleanup_pending'",
              "verify_conclusion IN (\n"
              "                        'missing', 'mismatch'\n"
              "                    )\n"
              "                    AND phase = 'verified'"),
         True),
        ("0013 abort from idle allowed rejected",
         nth("IF OLD.phase NOT IN ('copying', 'verified')",
             "IF OLD.phase NOT IN ('idle', 'copying', "
             "'verified')", 1), True),
        ("0013 abort from cleanup pending allowed rejected",
         once("OR NEW.phase <> 'aborted_cleanup_pending'",
              "OR NEW.phase = 'aborted_cleanup_pending'"),
         True),
        ("0013 observe authorization lost from pending "
         "rejected",
         nth("IF OLD.phase NOT IN ('copying', 'verified')",
             "IF OLD.phase NOT IN ('copying', 'verified', "
             "'failed_cleanup_pending')", 2), True),
        ("0013 commit from copying allowed rejected",
         once("IF OLD.phase <> 'verified'",
              "IF OLD.phase <> 'copying'"), True),
        ("0013 commit pointer staying at source rejected",
         once("OR NEW.destination_cloud_connection_id\n"
              "                    IS DISTINCT FROM "
              "OLD.to_cloud_connection_id",
              "OR NEW.destination_cloud_connection_id\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.to_cloud_connection_id"), True),
        ("0013 confirm confirmed keeping an active phase "
         "rejected",
         once("NEW.cleanup_conclusion = 'confirmed'\n"
              "                    AND NEW.phase <> 'idle'",
              "NEW.cleanup_conclusion = 'confirmed'\n"
              "                    AND NEW.phase "
              "<> 'failed_cleanup_pending'"), True),
        ("0013 confirm wrong cleanup kind rejected",
         once("AND NEW.cleanup_kind\n"
              "                        <> "
              "'partial_destination_copy'",
              "AND NEW.cleanup_kind\n"
              "                        <> 'source_copy'"),
         True),
        ("0013 confirm confirmed operation epoch apart from "
         "previous fence rejected",
         once("OR NEW.operation_epoch\n"
              "                    IS DISTINCT FROM "
              "OLD.fence_epoch",
              "OR NEW.operation_epoch\n"
              "                    IS NOT DISTINCT FROM "
              "OLD.fence_epoch"), True),
        ("0013 confirm authorization lost changing phase "
         "rejected",
         once("= 'authorization_lost'\n"
              "                    AND (\n"
              "                        NEW.phase "
              "<> OLD.phase",
              "= 'authorization_lost'\n"
              "                    AND (\n"
              "                        NEW.phase "
              "= OLD.phase"), True),
        ("0013 observe ownership from active allowed rejected",
         once("IF OLD.phase <> 'idle'\n"
              "                OR NEW.phase <> 'idle'",
              "IF OLD.phase <> 'copying'\n"
              "                OR NEW.phase <> 'idle'"),
         True),
        ("0013 observe ownership old equals new rejected",
         once("AND old_owner_account_id <> owner_account_id",
              "AND old_owner_account_id = owner_account_id"),
         True),
        ("0013 destination pointer wrong phase rejected",
         once("phase IN (\n"
              "                'copying', 'verified',\n"
              "                'failed_cleanup_pending',\n"
              "                'aborted_cleanup_pending'\n"
              "            )\n"
              "            AND destination_cloud_connection_id\n"
              "                = from_cloud_connection_id",
              "phase IN (\n"
              "                'copying', 'verified',\n"
              "                'failed_cleanup_pending',\n"
              "                'aborted_cleanup_pending'\n"
              "            )\n"
              "            AND destination_cloud_connection_id\n"
              "                = to_cloud_connection_id"),
         True),
        ("0013 resulting phase apart from row rejected",
         once("resulting_phase = phase",
              "resulting_phase <> phase"), True),
        ("0013 genesis floor weakened rejected",
         once("AND generation = 1", "AND generation >= 1"),
         True),
        ("0013 begin floor lowered to 1 rejected",
         once("AND generation >= 2", "AND generation >= 1"),
         True),
        ("0013 progress floor lowered to 2 rejected",
         once("AND phase = 'copying'\n"
              "            AND generation >= 3",
              "AND phase = 'copying'\n"
              "            AND generation >= 2"), True),
        ("0013 verify floor lowered rejected",
         nth("AND generation >= 3 + CASE",
             "AND generation >= 2 + CASE", 1), True),
        ("0013 abort floor lowered rejected",
         nth("AND generation >= 3 + CASE",
             "AND generation >= 2 + CASE", 2), True),
        ("0013 observe authorization lost floor lowered "
         "rejected",
         nth("AND generation >= 3 + CASE",
             "AND generation >= 2 + CASE", 3), True),
        ("0013 commit floor lowered rejected",
         once("AND generation >= 4 + CASE",
              "AND generation >= 3 + CASE"), True),
        ("0013 confirm confirmed floor lowered rejected",
         nth("WHEN cleanup_kind = 'source_copy' THEN 5\n"
             "                ELSE 4",
             "WHEN cleanup_kind = 'source_copy' THEN 5\n"
             "                ELSE 3", 1), True),
        ("0013 confirm authorization lost floor lowered "
         "rejected",
         nth("WHEN cleanup_kind = 'source_copy' THEN 5\n"
             "                ELSE 4",
             "WHEN cleanup_kind = 'source_copy' THEN 5\n"
             "                ELSE 3", 2), True),
        ("0013 observe ownership floor lowered rejected",
         once("WHEN last_migration_id IS NULL THEN 2\n"
              "                ELSE 5",
              "WHEN last_migration_id IS NULL THEN 1\n"
              "                ELSE 5"), True),
        ("0013 unknown verify conclusion allowed rejected",
         once("'verified', 'missing', 'mismatch'",
              "'verified', 'missing', 'mismatch', 'unknown'"),
         True),
        ("0013 unknown provider allowed rejected",
         nth("'google_drive', 'one_drive'",
             "'google_drive', 'one_drive', 'unknown'", 1),
         True),
        ("0013 unknown method allowed rejected",
         once("'vault_password', 'biometric_current_set'",
              "'vault_password', 'biometric_current_set', "
              "'recovery_key'"), True),
        ("0013 validator ledger check dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id <> NEW.last_operation_id"),
         True),
        ("0013 validator exempting genesis rejected",
         once("    IF (NOT EXISTS (\n"
              "            SELECT 1\n"
              "            FROM "
              "app.space_operation_ledger_entries",
              "    IF NEW.last_operation_kind <> 'genesis'\n"
              "        AND NOT EXISTS (\n"
              "            SELECT 1\n"
              "            FROM "
              "app.space_operation_ledger_entries"), True),
        ("0013 validator cross-paired route end rejected",
         once("AND owner_account_id = NEW.owner_account_id\n"
              "        )\n"
              "        OR (\n"
              "            NEW.from_cloud_connection_id "
              "IS NOT NULL",
              "AND owner_account_id <> NEW.owner_account_id\n"
              "        )\n"
              "        OR (\n"
              "            NEW.from_cloud_connection_id "
              "IS NOT NULL"), True),
        ("0013 deferred validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_cloud_storage();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_cloud_storage();"),
         True),
        ("0013 DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' THEN\n"
              "        RETURN OLD;"), True),
        ("0013 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 1), True),
        ("0013 update future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 2), True),
        ("0013 access token column rejected",
         add_column("access_token"), True),
        ("0013 email address column rejected",
         add_column("email_address"), True),
        ("0013 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_storage FOREIGN KEY "
              "(space_id) REFERENCES "
              "app.space_cloud_storages (space_id);"
              "\n\nCOMMIT;"), True),
        ("0013 quoted mixed-case identifier rejected",
         once("    space_id uuid NOT NULL,",
              '    "Space_Id" uuid NOT NULL,'), True),
        ("0013 non-breaking space separator rejected",
         once("NEW.phase <> 'idle'",
              "NEW.phase\u00a0<>\u00a0'idle'"), True),
        ("0013 vertical tab separator rejected",
         once("NEW.phase <> 'idle'",
              "NEW.phase\v<>\v'idle'"), True),
        ("0013 Kelvin sign identifier lookalike rejected",
         once("    space_id uuid NOT NULL,",
              "    space_id uuid NOT NULL,\n"
              "    \u212aey text,"), True),
        ("0013 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence\n"
              "\nCOMMIT;"), False),
        ("0013 reformat-only accepted",
         once("CREATE TABLE app.space_cloud_storages (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_cloud_storages" (\n'
              '        "space_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0013 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0013 ")
    _assert_fixtures_mutated(sql, fixtures, "0013 ")
    return fixtures




EXPECTED_COLUMNS_0014 = {'notification_deliveries': [('delivery_id', 'uuid', True),
                             ('source_kind', 'text', True),
                             ('source_operation_id', 'uuid', True),
                             ('notify_target', 'text', False),
                             ('variant_kind', 'text', False),
                             ('subkind', 'text', False),
                             ('kind_subject_device_id', 'uuid', False),
                             ('kind_from_device_id', 'uuid', False),
                             ('kind_to_device_id', 'uuid', False),
                             ('kind_primary_device_id', 'uuid', False),
                             ('kind_to_identity_id', 'uuid', False),
                             ('closure_outcome', 'text', False),
                             ('recipient_kind', 'text', True),
                             ('recipient_account_id', 'uuid', True),
                             ('recipient_device_id', 'uuid', False),
                             ('recipient_identity_id', 'uuid', False),
                             ('recipient_closure_id', 'uuid', False),
                             ('context_kind', 'text', True),
                             ('context_space_id', 'uuid', False),
                             ('context_account_id', 'uuid', False),
                             ('policy_max_attempts', 'bigint', True),
                             ('policy_initial_backoff_seconds',
                              'bigint',
                              True),
                             ('policy_max_backoff_seconds',
                              'bigint',
                              True),
                             ('policy_jitter_percent', 'bigint', True),
                             ('policy_claim_ttl_seconds',
                              'bigint',
                              True),
                             ('policy_max_delivery_age_seconds',
                              'bigint',
                              True),
                             ('policy_terminal_retention_seconds',
                              'bigint',
                              True),
                             ('occurred_at', 'timestamptz', True),
                             ('created_at', 'timestamptz', True),
                             ('state_kind', 'text', True),
                             ('attempt_count', 'bigint', True),
                             ('next_attempt_at', 'timestamptz', False),
                             ('claim_id', 'uuid', False),
                             ('claimed_at', 'timestamptz', False),
                             ('claim_expires_at', 'timestamptz', False),
                             ('failure_kind', 'text', False),
                             ('failure_retry_after_seconds',
                              'bigint',
                              False),
                             ('suppression_reason', 'text', False),
                             ('terminal_at', 'timestamptz', False),
                             ('terminal_kind', 'text', False),
                             ('generation', 'bigint', True),
                             ('last_operation_id', 'uuid', False),
                             ('last_operation_kind', 'text', False),
                             ('last_operation_at',
                              'timestamptz',
                              False),
                             ('last_claim_id', 'uuid', False),
                             ('last_eligibility_class', 'text', False),
                             ('last_observed_at', 'timestamptz', False),
                             ('last_attempt', 'bigint', False),
                             ('last_claim_expires_at',
                              'timestamptz',
                              False),
                             ('last_reclaimed_attempt',
                              'bigint',
                              False),
                             ('last_outcome_kind', 'text', False),
                             ('last_failure_kind', 'text', False),
                             ('last_failure_retry_after_seconds',
                              'bigint',
                              False),
                             ('last_jitter_seconds', 'bigint', False),
                             ('last_applied_backoff_seconds',
                              'bigint',
                              False),
                             ('last_next_attempt_at',
                              'timestamptz',
                              False),
                             ('last_reason', 'text', False),
                             ('last_attempts_done', 'bigint', False),
                             ('resulting_generation', 'bigint', False)],
 'notification_delivery_undeleted_refs': [('delivery_id', 'uuid', True),
                                          ('ref_kind', 'text', True),
                                          ('ref_space_id',
                                           'uuid',
                                           False)]}
EXPECTED_CONSTRAINTS_0014 = {'notification_deliveries': ['pk_notification_deliveries',
                             'fk_notification_deliveries_recipient_account',
                             'fk_notification_deliveries_context_space',
                             'fk_notification_deliveries_context_account',
                             'ck_notification_deliveries_ids_not_nil',
                             'ck_notification_deliveries_policy',
                             'ck_notification_deliveries_closed_sets',
                             'ck_notification_deliveries_kind_matrix',
                             'ck_notification_deliveries_state_matrix',
                             'ck_notification_deliveries_whole_seconds',
                             'ck_notification_deliveries_instant_order',
                             'ck_notification_deliveries_operation_matrix',
                             'ck_notification_deliveries_feasible_generation'],
 'notification_delivery_undeleted_refs': ['uq_notification_delivery_undeleted_refs_key',
                                          'fk_notification_delivery_undeleted_refs_delivery',
                                          'fk_notification_delivery_undeleted_refs_space',
                                          'ck_notification_delivery_undeleted_refs_ids',
                                          'ck_notification_delivery_undeleted_refs_matrix']}
EXPECTED_HASHES_0014 = {'constraint:notification_deliveries.ck_notification_deliveries_closed_sets': '226b164451837679',
 'constraint:notification_deliveries.ck_notification_deliveries_feasible_generation': 'e66f3f2f96484b62',
 'constraint:notification_deliveries.ck_notification_deliveries_ids_not_nil': '41aef9103a7fc6bb',
 'constraint:notification_deliveries.ck_notification_deliveries_instant_order': 'e9400b2f434775e9',
 'constraint:notification_deliveries.ck_notification_deliveries_kind_matrix': '1a0ee1cd6ffec0e9',
 'constraint:notification_deliveries.ck_notification_deliveries_operation_matrix': '267eb04c267da362',
 'constraint:notification_deliveries.ck_notification_deliveries_policy': '5600b79e72748b89',
 'constraint:notification_deliveries.ck_notification_deliveries_state_matrix': 'cabb820d6b565e82',
 'constraint:notification_deliveries.ck_notification_deliveries_whole_seconds': 'b5e309ac44dba57f',
 'constraint:notification_deliveries.fk_notification_deliveries_context_account': 'f34c10a4a5a97b05',
 'constraint:notification_deliveries.fk_notification_deliveries_context_space': 'e1a2a507036f597e',
 'constraint:notification_deliveries.fk_notification_deliveries_recipient_account': '27e413cb8124b709',
 'constraint:notification_deliveries.pk_notification_deliveries': 'c636cbdc6738ed72',
 'constraint:notification_delivery_undeleted_refs.ck_notification_delivery_undeleted_refs_ids': 'ffafa32a6f5ac06c',
 'constraint:notification_delivery_undeleted_refs.ck_notification_delivery_undeleted_refs_matrix': 'be625556442b5da0',
 'constraint:notification_delivery_undeleted_refs.fk_notification_delivery_undeleted_refs_delivery': '728612bf25512c49',
 'constraint:notification_delivery_undeleted_refs.fk_notification_delivery_undeleted_refs_space': 'de726708e7a96e82',
 'constraint:notification_delivery_undeleted_refs.uq_notification_delivery_undeleted_refs_key': 'a17e8227f9811556',
 'function-body:guard_notification_deliveries': '6da4d34857be97dc',
 'function-body:guard_notification_delivery_undeleted_refs': '2f7843c3eb4f8c41',
 'function-body:validate_notification_delivery': '0b4aaeaaa9122a41',
 'function:guard_notification_deliveries': '55397ffd153baad4',
 'function:guard_notification_delivery_undeleted_refs': '13f024547a6f1b18',
 'function:validate_notification_delivery': '5a53cb745a90a122',
 'index:ix_notification_deliveries_claim_expiry': '3d1aca33ed06b7c7',
 'index:ix_notification_deliveries_due': 'ef69d7e6f9acc091',
 'index:ix_notification_deliveries_terminal_purge': '6f5dc8d4f3075cfc',
 'index:uq_notification_deliveries_dedupe': '0ac4a790b4613909',
 'migration:normalized': '0c9b9c4ceda4e28f',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:notification_deliveries': '1eef819beb8443ca',
 'table:notification_delivery_undeleted_refs': '403f481b3f6ada17',
 'trigger:trg_notification_deliveries_guard': '15ea8fe3300e2131',
 'trigger:trg_notification_deliveries_valid': '648866f4d04c12a6',
 'trigger:trg_notification_delivery_undeleted_refs_guard': '509c3d1d82da5536',
 'trigger:trg_notification_delivery_undeleted_refs_valid': '9490cf772f6a959b'}
EXPECTED_TABLES_0014 = set(EXPECTED_COLUMNS_0014)
EXPECTED_INDEXES_0014 = {'ix_notification_deliveries_claim_expiry',
 'ix_notification_deliveries_due',
 'ix_notification_deliveries_terminal_purge',
 'uq_notification_deliveries_dedupe'}
EXPECTED_FUNCTIONS_0014 = ['guard_notification_deliveries',
 'guard_notification_delivery_undeleted_refs',
 'validate_notification_delivery']
EXPECTED_TRIGGERS_0014 = {'trg_notification_deliveries_guard': (False,
                                       'BEFORE INSERT OR UPDATE OR '
                                       'DELETE',
                                       'notification_deliveries',
                                       False,
                                       'guard_notification_deliveries'),
 'trg_notification_deliveries_valid': (True,
                                       'AFTER INSERT OR UPDATE',
                                       'notification_deliveries',
                                       True,
                                       'validate_notification_delivery'),
 'trg_notification_delivery_undeleted_refs_guard': (False,
                                                    'BEFORE INSERT OR '
                                                    'UPDATE OR DELETE',
                                                    'notification_delivery_undeleted_refs',
                                                    False,
                                                    'guard_notification_delivery_undeleted_refs'),
 'trg_notification_delivery_undeleted_refs_valid': (True,
                                                    'AFTER INSERT',
                                                    'notification_delivery_undeleted_refs',
                                                    True,
                                                    'validate_notification_delivery')}
EXPECTED_KINDS_0014 = ['begin',
 'table',
 'table',
 'index',
 'index',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0014 = {
    'guard_notification_deliveries': 1,
    'guard_notification_delivery_undeleted_refs': 1,
    'validate_notification_delivery': 1,
}

# Slice 0014 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the delivery row
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; the closed recipient and reason literals carrying
# those words are stripped with the string literals, and the
# prefixed and suffixed variants are asserted separately in
# validate_0014. The channel and priority axes are derived and
# never stored, so both words are absent from the code; the
# eligibility word rides only the fingerprint axis the domain
# records.
FORBIDDEN_WORDS_0014 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "channel", "priority", "otp",
]
MARKERS_0014 = [('ND-B1 genesis pending', "NEW.state_kind <> 'pending'", 1),
 ('ND-B1 genesis generation 1', 'NEW.generation <> 1', 1),
 ('ND-B1 genesis attempt 0', 'NEW.attempt_count <> 0', 1),
 ('ND-B1 genesis next at occurred null-safe',
  'NEW.next_attempt_at IS DISTINCT FROM NEW.occurred_at',
  1),
 ('ND-B1 genesis no last operation',
  'NEW.last_operation_id IS NOT NULL',
  1),
 ('ND-B2 CAS exactly +1', 'NEW.generation <> OLD.generation + 1', 1),
 ('ND-B2 operation identifier fresh against recorded',
  'NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_operation_id',
  1),
 ('ND-B2 operation identifier distinct from source null-safe',
  'NEW.last_operation_id IS NOT DISTINCT FROM '
  'NEW.source_operation_id',
  1),
 ('ND-B2 operation identifier distinct from current claim '
  'null-safe',
  'NEW.last_operation_id IS NOT DISTINCT FROM OLD.claim_id',
  1),
 ('ND-B2 operation identifier distinct from recorded claim '
  'null-safe',
  'NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_claim_id',
  1),
 ('ND-B2 record fingerprint carries no claim expiry',
  'num_nonnulls(last_eligibility_class, last_observed_at, '
  'last_claim_expires_at, last_reclaimed_attempt, last_reason, '
  'last_attempts_done) = 0',
  1),
 ('ND-B2 operation instant never backwards',
  'NEW.last_operation_at < COALESCE(OLD.last_operation_at, '
  'OLD.created_at)',
  1),
 ('ND-B2 claim eligibility exact derived',
  'NEW.last_eligibility_class IS DISTINCT FROM (CASE WHEN',
  1),
 ('ND-B2 claim observed exact claim instant',
  'NEW.last_observed_at IS DISTINCT FROM NEW.last_operation_at',
  1),
 ('ND-B2 claim due pending or retry',
  "OLD.state_kind IN ('pending', 'retry_scheduled') AND NEW.state_kind "
  "= 'claimed'",
  1),
 ('ND-B2 reclaim expired claim only',
  'NEW.last_operation_at > OLD.claim_expires_at',
  2),
 ('ND-B2 reclaim final attempt dead-letters',
  'OLD.attempt_count = OLD.policy_max_attempts AND NEW.state_kind = '
  "'dead_letter'",
  2),
 ('ND-B2 record current claim only',
  'NEW.last_claim_id IS DISTINCT FROM OLD.claim_id',
  1),
 ('ND-B2 record attempt exact null-safe',
  'NEW.last_attempt IS DISTINCT FROM OLD.attempt_count',
  1),
 ('ND-B2 suppress non-terminal only',
  "OLD.state_kind NOT IN ( 'pending', 'retry_scheduled', 'claimed' )",
  1),
 ('ND-B2 suppress unreachable never direct null-safe',
  "NEW.last_reason IS NOT DISTINCT FROM 'recipient_unreachable'",
  1),
 ('ND-B2 suppress reason pinned not null',
  'NEW.last_reason IS NULL',
  1),
 ('ND-B2 observe expiry past age',
  "OLD.state_kind IN ('pending', 'retry_scheduled') AND NEW.state_kind "
  "= 'expired'",
  1),
 ('ND-B2 purge terminal only',
  "OLD.state_kind NOT IN ( 'delivered', 'dead_letter', 'suppressed', "
  "'expired' )",
  1),
 ('ND-B2 purge summary kind retained null-safe',
  'NEW.terminal_kind IS DISTINCT FROM OLD.state_kind',
  1),
 ('ND-B2 purge terminal instant retained',
  'NEW.terminal_at IS DISTINCT FROM OLD.terminal_at',
  1),
 ('ND-B2 DELETE banned both guards', "TG_OP = 'DELETE'", 2),
 ('ND-B2 child immutable', "TG_OP = 'DELETE' OR TG_OP = 'UPDATE'", 1),
 ('ND-B2 child genesis parent pending null-safe',
  "parent_state IS DISTINCT FROM 'pending'", 1),
 ('ND-B2 child genesis parent generation 1 null-safe',
  'parent_generation IS DISTINCT FROM 1',
  1),
 ('ND-B2 child parent share lock',
  'FROM app.notification_deliveries WHERE delivery_id = '
  'NEW.delivery_id FOR SHARE',
  1),
 ('ND-B5 validator child count',
  'SELECT COUNT(*) INTO child_count FROM '
  'app.notification_delivery_undeleted_refs',
  1),
 ('ND-B5 validator outcome exact',
  "COALESCE(parent_outcome = 'some_objects_undeleted', false)",
  1),
 ('ND-B2 primary key delivery', 'PRIMARY KEY (delivery_id)', 1),
 ('ND-B2 child key nulls not distinct',
  'UNIQUE NULLS NOT DISTINCT (delivery_id, ref_kind, ref_space_id)',
  1),
 ('ND-B2 dedupe key nulls not distinct', ') NULLS NOT DISTINCT;', 1),
 ('ND-B2 due worker predicate',
  "WHERE state_kind IN ('pending', 'retry_scheduled')",
  1),
 ('ND-B2 claim expiry worker predicate',
  "WHERE state_kind = 'claimed'",
  1),
 ('ND-B2 terminal purge worker predicate',
  "WHERE state_kind IN ( 'delivered', 'dead_letter', 'suppressed', "
  "'expired' )",
  1),
 ('ND-B2 resulting generation exact',
  'resulting_generation = generation',
  1),
 ('ND-B2 core axes all-or-none',
  'num_nonnulls(last_operation_id, last_operation_kind, '
  'last_operation_at, resulting_generation) IN (0, 4)',
  1),
 ('ND-B2 generation ceiling 19', 'generation BETWEEN 1 AND 19', 1),
 ('ND-B2 pending next equals occurred',
  'next_attempt_at = occurred_at',
  1),
 ('ND-B2 claim expiry ttl exact',
  'EXTRACT(EPOCH FROM claim_expires_at) - EXTRACT(EPOCH FROM '
  'claimed_at) = policy_claim_ttl_seconds',
  1),
 ('ND-B2 backoff ceiling least',
  'last_applied_backoff_seconds = LEAST(policy_max_backoff_seconds,',
  1),
 ('ND-B2 chosen schedule ceiling end of 9999', '253402300799', 1),
 ('ND-B2 closure outcome closed set',
  "'all_obligations_completed', 'some_objects_undeleted'",
  1),
 ('ND-B2 recipient closed set',
  "'push_device', 'email_identity', 'former_owner_email', "
  "'retained_closure_contact'",
  1),
 ('ND-B2 state closed set',
  "'pending', 'claimed', 'retry_scheduled', 'delivered', "
  "'dead_letter', 'suppressed', 'expired', 'deleted'",
  1),
 ('ND-B2 kind state operation feasible matrices demand true',
  'CHECK ((', 4),
 ('ND-B2 matrices and guard shapes demand true total',
  'IS TRUE', 6),
 ('ND-B2 claim observe guard shapes demand true',
  'NOT ((', 2),
 ('ND-B2 claim identifier distinct from current claim null-safe',
  'NEW.last_claim_id IS NOT DISTINCT FROM OLD.claim_id', 1),
 ('ND-B2 operation instant pinned not null',
  'NEW.last_operation_at IS NULL', 1),
 ('ND-B2 claim observed instant pinned not null',
  'NEW.last_observed_at IS NULL', 1),
 ('ND-B2 claim identifier pinned not null both branches',
  'NEW.last_claim_id IS NULL', 2),
 ('ND-B2 purge old terminal instant pinned not null',
  'OLD.terminal_at IS NULL', 1),
 ('ND-B2 child parent created instant pinned not null',
  'parent_created_at IS NULL', 1)]
BOUND_MARKERS_0014 = [('attempts ceiling 8', 'policy_max_attempts BETWEEN 1 AND 8', 1),
 ('initial backoff ceiling 60',
  'policy_initial_backoff_seconds BETWEEN 1 AND 60',
  1),
 ('max backoff ceiling 21600',
  'policy_max_backoff_seconds BETWEEN policy_initial_backoff_seconds '
  'AND 21600',
  1),
 ('jitter ceiling 20', 'policy_jitter_percent BETWEEN 0 AND 20', 1),
 ('claim ttl ceiling 60',
  'policy_claim_ttl_seconds BETWEEN 1 AND 60',
  1),
 ('delivery age ceiling 259200',
  'policy_max_delivery_age_seconds BETWEEN 1 AND 259200',
  1),
 ('retention ceiling 7776000',
  'policy_terminal_retention_seconds BETWEEN 1 AND 7776000',
  1),
 ('clock future bound 60s',
  "clock_timestamp\\(\\) \\+ interval '60 seconds'",
  3),
 ('clock backdating bound 300s',
  "clock_timestamp\\(\\) - interval '300 seconds'",
  3),
 ('nil uuid literal', '00000000-0000-0000-0000-000000000000', 18),
 ('nulls not distinct twice', 'NULLS NOT DISTINCT', 2),
 ('whole second floors', 'FLOOR\\(EXTRACT\\(EPOCH FROM', 10)]


def validate_0014(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0014."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0014 no ALTER in slice 0014 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0014 ")
    check("after slice 0001" in lower,
          "0014 header states the slice dependency")
    _check_guard_markers(
        check, sql, "0014",
        ("ND-B1", "ND-B2", "ND-B3", "ND-B4", "ND-B5",
         "ND-B6"))

    check(kinds == EXPECTED_KINDS_0014,
          f"0014 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0014, "0014 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0014, EXPECTED_COLUMNS_0014,
        EXPECTED_CONSTRAINTS_0014, "0014 ",
        f"0014 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "channel", "priority",
                   "base_generation"):
        check(absent not in scan,
              f"0014 has no {absent} column or axis")
    check(set(re.findall(r"\b\w*eligibility\w*\b", scan))
          == {"last_eligibility_class"},
          "0014 eligibility rides only the fingerprint axis")

    check(set(indexes) == EXPECTED_INDEXES_0014,
          "0014 dedupe plus three worker indexes exact "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0014,
        "0014 ", "0014 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0014", 12)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0014,
                    "0014 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0014 deferred: the two bundle-validator constraint "
          "triggers only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0014,
        EXPECTED_RETURN_COUNTS_0014, len(EXPECTED_TRIGGERS_0014),
        "0014 ", "0014 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0014, BOUND_MARKERS_0014,
                   "0014 ")
    guard_body = strip_sql(function_bodies.get(
        "guard_notification_deliveries", ""), strip_strings=False)
    child_body = strip_sql(function_bodies.get(
        "guard_notification_delivery_undeleted_refs", ""),
        strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_notification_delivery", ""),
        strip_strings=False)
    check("FROM app." not in guard_body
          and child_body.count("FROM app.notification_deliveries")
              == 1
          and "FOR SHARE" in child_body
          and "app.notification_deliveries" in validator_body
          and "app.notification_delivery_undeleted_refs"
              in validator_body
          and "operation_ledger" not in flat,
          "0014 ND-B3 delivery guard reads no other table, "
          "child guard only its parent under share lock, "
          "validator both tables and no operation ledger")

    _check_references_and_instants(check, scan, "0014 ",
                                   expected_references=5)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0014, "0014 ")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "digest",
                     "password", "pii", "wipe", "evidence",
                     "grant", "verification", "name", "otp",
                     "channel", "priority"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0014 absent in code: identifier carrying "
              f"{fragment!r}")
    path_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "path" in token]
    check(all(token == "search_path" for token in path_tokens),
          "0014 path only inside search_path pins "
          f"(found {sorted(set(path_tokens))})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0014, EXPECTED_INDEXES_0014,
        EXPECTED_TRIGGERS_0014, EXPECTED_TABLES_0014,
        EXPECTED_FUNCTIONS_0014,
        "0014 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0014 identifiers fit the 63-byte PostgreSQL limit",
        "0014 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0014, "0014 ",
                   "0014 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0014(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0014."""
    once = _fixture_once(sql, "0014 ")
    nth = _fixture_nth(sql, "0014 ")

    def add_column(column: str) -> str:
        return once(
            "    delivery_id uuid NOT NULL,",
            f"    delivery_id uuid NOT NULL,\n"
            f"    {column} text,")

    def nested_comment_wrap(start_anchor: str,
                            end_anchor: str) -> str:
        """Wrap one object in ``/* /* */ <object> -- */``:
        PostgreSQL nests block comments, so the first */ only
        closes the inner comment, the object stays inside the
        outer comment (the -- ends nothing there) and the
        trailing */ closes it -- the object never exists. A
        checker that ends a block comment at the first */
        instead sees the live object plus a line comment and
        accepts, which is exactly the weakening rejected
        here. ``end_anchor`` is the first occurrence at or
        after ``start_anchor`` and is wrapped inclusive."""
        assert start_anchor in sql, (
            f"0014 fixture anchor missing: {start_anchor[:60]}")
        start = sql.index(start_anchor)
        end = sql.index(end_anchor, start) + len(end_anchor)
        return (sql[:start] + "/* /* */\n" + sql[start:end]
                + "\n-- */" + sql[end:])

    fixtures = [
        # Genesis: every axis wrong.
        ("0014 genesis claimed allowed rejected",
         once("IF NEW.state_kind <> 'pending'",
              "IF NEW.state_kind <> 'claimed'"), True),
        ("0014 genesis generation 2 allowed rejected",
         once("OR NEW.generation <> 1",
              "OR NEW.generation <> 2"), True),
        ("0014 genesis attempt spent allowed rejected",
         once("OR NEW.attempt_count <> 0",
              "OR NEW.attempt_count <> 1"), True),
        ("0014 genesis next null leak rejected",
         once("OR NEW.next_attempt_at IS DISTINCT FROM\n"
              "                NEW.occurred_at",
              "OR NEW.next_attempt_at <> NEW.occurred_at"), True),
        ("0014 genesis with last operation allowed rejected",
         once("OR NEW.last_operation_id IS NOT NULL",
              "OR NEW.last_operation_id IS NULL"), True),
        ("0014 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 1), True),
        ("0014 genesis future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 1), True),
        # Kind matrix: one family at a time.
        ("0014 lifecycle former owner recipient widened rejected",
         once("AND recipient_kind = 'former_owner_email')))",
              "AND recipient_kind = 'push_device')))"), True),
        ("0014 item progress subkind allowed rejected",
         once("AND subkind IN ('deletion_requested', 'restored',",
              "AND subkind IN ('deletion_requested', 'restored', "
              "'provider_deletion_started',"), True),
        ("0014 upload other subkind allowed rejected",
         once("AND subkind = 'item_added'",
              "AND subkind = 'item_removed'"), True),
        ("0014 new address initiated allowed rejected",
         once("subkind IN ('pending_change_cancelled', "
              "'change_completed')",
              "subkind IN ('pending_change_initiated', "
              "'pending_change_cancelled', 'change_completed')"),
         True),
        ("0014 counterparts same account allowed rejected",
         once("AND context_account_id <>\n"
              "                recipient_account_id",
              "AND context_account_id =\n"
              "                recipient_account_id"), True),
        ("0014 counterparts destination identity allowed rejected",
         once("FROM kind_to_identity_id)))",
              "FROM kind_subject_device_id)))"), True),
        ("0014 device rate warning subject push allowed rejected",
         once("OR recipient_device_id =\n"
              "                kind_primary_device_id",
              "OR recipient_device_id =\n"
              "                kind_subject_device_id"), True),
        ("0014 device primary pair equal allowed rejected",
         nth("kind_from_device_id <> kind_to_device_id",
             "kind_from_device_id = kind_to_device_id", 1), True),
        ("0014 cloud owner security subkind allowed rejected",
         once("AND subkind =\n"
              "                'disconnected_by_owner'",
              "AND subkind =\n"
              "                'connection_lost'"), True),
        ("0014 backup security other subkind allowed rejected",
         once("AND subkind = 'backup_disabled')))",
              "AND subkind = 'backup_failed')))"), True),
        ("0014 transfer pair equal allowed rejected",
         nth("kind_from_device_id <> kind_to_device_id",
             "kind_from_device_id = kind_to_device_id", 2), True),
        ("0014 migration account context allowed rejected",
         nth("AND context_kind = 'space'",
             "AND context_kind = 'account'", 4), True),
        ("0014 closure push recipient allowed rejected",
         once("AND recipient_kind = 'retained_closure_contact')",
              "AND recipient_kind = 'push_device')"), True),
        ("0014 recipient axes half null allowed rejected",
         once("AND recipient_device_id IS NOT NULL",
              "AND recipient_device_id IS NULL"), True),
        ("0014 context both axes allowed rejected",
         once("AND context_account_id IS NULL)",
              "AND context_account_id IS NOT NULL)"), True),
        # Policy ceilings.
        ("0014 attempts ceiling widened rejected",
         once("policy_max_attempts BETWEEN 1 AND 8",
              "policy_max_attempts BETWEEN 1 AND 9"), True),
        ("0014 initial backoff ceiling widened rejected",
         once("policy_initial_backoff_seconds BETWEEN 1 AND 60",
              "policy_initial_backoff_seconds BETWEEN 1 AND 61"),
         True),
        ("0014 max backoff below initial allowed rejected",
         once("BETWEEN policy_initial_backoff_seconds AND 21600",
              "BETWEEN 1 AND 21600"), True),
        ("0014 max backoff ceiling widened rejected",
         once("AND 21600", "AND 21601"), True),
        ("0014 jitter ceiling widened rejected",
         once("policy_jitter_percent BETWEEN 0 AND 20",
              "policy_jitter_percent BETWEEN 0 AND 21"), True),
        ("0014 claim ttl ceiling widened rejected",
         once("policy_claim_ttl_seconds BETWEEN 1 AND 60",
              "policy_claim_ttl_seconds BETWEEN 1 AND 61"), True),
        ("0014 delivery age ceiling widened rejected",
         once("policy_max_delivery_age_seconds BETWEEN 1 "
              "AND 259200",
              "policy_max_delivery_age_seconds BETWEEN 1 "
              "AND 259201"), True),
        ("0014 retention ceiling widened rejected",
         once("AND 7776000", "AND 7776001"), True),
        # State and operation matrices.
        ("0014 pending attempt spent allowed rejected",
         once("AND attempt_count = 0",
              "AND attempt_count = 1"), True),
        ("0014 dead letter unreachable allowed rejected",
         once("AND (failure_kind = 'permanent_provider'",
              "AND (failure_kind = 'recipient_unreachable' "
              "OR failure_kind = 'permanent_provider'"), True),
        ("0014 suppressed unreachable attempt zero allowed "
         "rejected",
         once("AND attempt_count >= 1)\n"
              "                    OR ((suppression_reason",
              "AND attempt_count >= 0)\n"
              "                    OR ((suppression_reason"), True),
        ("0014 expired final attempt allowed rejected",
         nth("AND attempt_count < policy_max_attempts",
             "AND attempt_count <= policy_max_attempts", 1), True),
        ("0014 deleted summary kind dropped rejected",
         once("AND terminal_kind IS NOT NULL",
              "AND terminal_kind IS NULL"), True),
        ("0014 retry after on other failure allowed rejected",
         once("AND failure_retry_after_seconds IS NULL)",
              "AND failure_retry_after_seconds IS NOT NULL)"),
         True),
        ("0014 core axes half null allowed rejected",
         once("resulting_generation) IN (0, 4)",
              "resulting_generation) IN (0, 1, 4)"), True),
        ("0014 resulting generation apart rejected",
         once("resulting_generation = generation",
              "resulting_generation <> generation"), True),
        ("0014 unknown failure literal allowed rejected",
         once("'recipient_unreachable', 'unknown_outcome',",
              "'recipient_unreachable', 'unknown_outcome', "
              "'unknown',"), True),
        ("0014 generation ceiling widened rejected",
         once("generation BETWEEN 1 AND 19",
              "generation BETWEEN 1 AND 20"), True),
        ("0014 feasible claim floor lowered rejected",
         once("AND generation - 1 BETWEEN attempt_count\n"
              "                            AND 2 * attempt_count - 2)",
              "AND generation - 1 BETWEEN attempt_count - 1\n"
              "                            AND 2 * attempt_count - 2)"),
         True),
        ("0014 feasible deleted ceiling widened rejected",
         once("AND 2 * attempt_count + 2)))))",
              "AND 2 * attempt_count + 3)))))"), True),
        # CAS and the five transitions.
        ("0014 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0014 operation identifier reuse allowed rejected",
         once("IS NOT DISTINCT FROM OLD.last_operation_id",
              "IS DISTINCT FROM OLD.last_operation_id"), True),
        ("0014 operation identifier reusing current claim "
         "allowed rejected",
         once("OR NEW.last_operation_id\n"
              "                IS NOT DISTINCT FROM OLD.claim_id",
              "OR NEW.last_operation_id\n"
              "                IS DISTINCT FROM OLD.claim_id"),
         True),
        ("0014 operation identifier reusing recorded claim "
         "allowed rejected",
         once("OR NEW.last_operation_id\n"
              "                IS NOT DISTINCT FROM "
              "OLD.last_claim_id",
              "OR NEW.last_operation_id\n"
              "                IS DISTINCT FROM OLD.last_claim_id"),
         True),
        ("0014 genesis axis rewrite allowed rejected",
         once("OR NEW.policy_max_attempts IS DISTINCT FROM\n"
              "                OLD.policy_max_attempts",
              "OR NEW.policy_max_attempts =\n"
              "                OLD.policy_max_attempts"), True),
        ("0014 operation instant moving backwards allowed "
         "rejected",
         once("OR NEW.last_operation_at\n"
              "                < COALESCE(OLD.last_operation_at, "
              "OLD.created_at)",
              "OR NEW.last_operation_at\n"
              "                < COALESCE(OLD.last_operation_at, "
              "OLD.created_at) - interval '1 second'"), True),
        ("0014 update future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 2), True),
        ("0014 claim before due allowed rejected",
         once("AND OLD.next_attempt_at\n"
              "                            <= NEW.last_operation_at",
              "AND OLD.next_attempt_at\n"
              "                            < NEW.last_operation_at"),
         True),
        ("0014 claim eligibility apart from derived rejected",
         once("IF NEW.last_eligibility_class\n"
              "                    IS DISTINCT FROM (CASE WHEN",
              "IF NEW.last_eligibility_class\n"
              "                    IS NOT DISTINCT FROM (CASE WHEN"),
         True),
        ("0014 claim observed stale allowed rejected",
         once("OR NEW.last_observed_at IS DISTINCT FROM "
              "NEW.last_operation_at",
              "OR NEW.last_observed_at > NEW.last_operation_at"),
         True),
        ("0014 claim observed check weakened rejected",
         once("AND last_observed_at = last_operation_at",
              "AND last_observed_at <= last_operation_at"),
         True),
        ("0014 reclaim live claim allowed rejected",
         nth("AND NEW.last_operation_at\n"
             "                            > OLD.claim_expires_at",
             "AND NEW.last_operation_at\n"
             "                            >= OLD.claim_expires_at", 1),
         True),
        ("0014 reclaim wrong attempt recorded rejected",
         once("AND NEW.last_reclaimed_attempt\n"
              "                                    = OLD.attempt_count",
              "AND NEW.last_reclaimed_attempt\n"
              "                                    = OLD.attempt_count + 1"),
         True),
        ("0014 record from pending allowed rejected",
         once("IF OLD.state_kind <> 'claimed'",
              "IF OLD.state_kind <> 'pending'"), True),
        ("0014 record wrong claim allowed rejected",
         once("OR NEW.last_claim_id IS DISTINCT FROM OLD.claim_id",
              "OR NEW.last_claim_id IS NOT DISTINCT FROM "
              "OLD.claim_id"), True),
        ("0014 record attempt apart rejected",
         once("OR NEW.last_attempt IS DISTINCT FROM\n"
              "                    OLD.attempt_count",
              "OR NEW.last_attempt = OLD.attempt_count"), True),
        ("0014 record fingerprint claim expiry allowed rejected",
         once("AND num_nonnulls(last_eligibility_class, "
              "last_observed_at,\n"
              "                    last_claim_expires_at, "
              "last_reclaimed_attempt,\n"
              "                    last_reason, last_attempts_done) "
              "= 0",
              "AND num_nonnulls(last_eligibility_class, "
              "last_observed_at,\n"
              "                    last_reclaimed_attempt, "
              "last_reason, last_attempts_done)\n"
              "                    = 0"), True),
        ("0014 backoff doubling weakened rejected",
         once("WHEN 7 THEN 64 ELSE 128 END",
              "WHEN 7 THEN 32 ELSE 128 END"), True),
        ("0014 jitter bound widened rejected",
         once("* policy_jitter_percent / 100)",
              "* policy_jitter_percent / 10)"), True),
        ("0014 retry schedule floor dropped rejected",
         once("last_failure_retry_after_seconds,\n"
              "                                                0),",
              "last_failure_retry_after_seconds,\n"
              "                                                1),"),
         True),
        ("0014 chosen schedule ceiling widened rejected",
         once("> 253402300799", "> 253402300800"), True),
        ("0014 suppress terminal allowed rejected",
         once("OLD.state_kind NOT IN (\n"
              "                    'pending', 'retry_scheduled', "
              "'claimed'\n                )",
              "OLD.state_kind NOT IN (\n"
              "                    'pending', 'retry_scheduled', "
              "'claimed', 'delivered'\n                )"), True),
        ("0014 suppress unreachable direct allowed rejected",
         once("OR NEW.last_reason\n"
              "                    IS NOT DISTINCT FROM "
              "'recipient_unreachable'",
              "OR NEW.last_reason <> 'recipient_unreachable'"),
         True),
        ("0014 observe before age allowed rejected",
         once("AND NEW.state_kind = 'expired'\n"
              "                        AND EXTRACT(EPOCH FROM "
              "NEW.last_operation_at)\n"
              "                            > EXTRACT(EPOCH FROM "
              "NEW.occurred_at)",
              "AND NEW.state_kind = 'expired'\n"
              "                        AND EXTRACT(EPOCH FROM "
              "NEW.last_operation_at)\n"
              "                            >= EXTRACT(EPOCH FROM "
              "NEW.occurred_at)"), True),
        ("0014 purge before retention allowed rejected",
         once("OR EXTRACT(EPOCH FROM OLD.terminal_at)\n"
              "                    + OLD.policy_terminal_retention_seconds\n"
              "                    > EXTRACT(EPOCH FROM "
              "NEW.last_operation_at)",
              "OR EXTRACT(EPOCH FROM OLD.terminal_at)\n"
              "                    + OLD.policy_terminal_retention_seconds\n"
              "                    < EXTRACT(EPOCH FROM "
              "NEW.last_operation_at)"), True),
        ("0014 purge summary rewritten rejected",
         once("OR NEW.terminal_kind IS DISTINCT FROM\n"
              "                    OLD.state_kind",
              "OR NEW.terminal_kind = OLD.state_kind"), True),
        ("0014 purge failure dropped rejected",
         once("OR NEW.failure_kind IS DISTINCT FROM "
              "OLD.failure_kind",
              "OR NEW.failure_kind IS NOT DISTINCT FROM "
              "OLD.failure_kind"), True),
        # Undeleted child rows and the validator.
        ("0014 child insert after genesis allowed rejected",
         once("OR parent_state IS DISTINCT FROM 'pending'",
              "OR parent_state IS DISTINCT FROM 'claimed'"), True),
        ("0014 child insert later generation allowed rejected",
         once("OR parent_generation IS DISTINCT FROM 1",
              "OR parent_generation IS DISTINCT FROM 2"), True),
        ("0014 child insert completed closure allowed rejected",
         once("'some_objects_undeleted'\n"
              "            OR parent_created_at",
              "'all_obligations_completed'\n"
              "            OR parent_created_at"), True),
        ("0014 child parent read without share lock rejected",
         once("        FOR SHARE;", ";"), True),
        ("0014 child backup with space allowed rejected",
         once("OR (ref_kind = 'backup' AND ref_space_id IS NULL)",
              "OR (ref_kind = 'backup' "
              "AND ref_space_id IS NOT NULL)"), True),
        ("0014 child duplicate backup allowed rejected",
         nth("NULLS NOT DISTINCT", "NULLS DISTINCT", 1), True),
        ("0014 validator empty undeleted allowed rejected",
         once("IF (child_count > 0)",
              "IF (child_count >= 0)"), True),
        ("0014 validator surplus undeleted allowed rejected",
         once("COALESCE(parent_outcome = "
              "'some_objects_undeleted',",
              "COALESCE(parent_outcome = "
              "'all_obligations_completed',"), True),
        ("0014 validator made immediate rejected",
         nth("    DEFERRABLE INITIALLY DEFERRED\n"
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_notification_delivery();",
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_notification_delivery();", 1), True),
        # NULL leak: removing the exactly-true demand from a
        # matrix or guard shape, or reverting a nullable guard
        # comparison to a plain equality or inequality, lets a
        # null axis pass a CHECK or an IF branch.
        ("0014 kind matrix true demand removed null leak rejected",
         nth(") IS TRUE", ")", 1), True),
        ("0014 state matrix true demand removed null leak rejected",
         nth(") IS TRUE", ")", 2), True),
        ("0014 operation matrix true demand removed null leak "
         "rejected",
         nth(") IS TRUE", ")", 3), True),
        ("0014 feasible matrix true demand removed null leak "
         "rejected",
         nth(") IS TRUE", ")", 4), True),
        ("0014 claim guard true demand removed null leak rejected",
         nth(") IS TRUE", ")", 5), True),
        ("0014 observe guard true demand removed null leak "
         "rejected",
         nth(") IS TRUE", ")", 6), True),
        ("0014 operation identifier source equality null leak "
         "rejected",
         once("OR NEW.last_operation_id\n"
              "                IS NOT DISTINCT FROM "
              "NEW.source_operation_id",
              "OR NEW.last_operation_id = "
              "NEW.source_operation_id"), True),
        ("0014 operation instant null pin dropped rejected",
         once("OR NEW.last_operation_at IS NULL\n            ", ""),
         True),
        ("0014 claim identifier current claim equality null leak "
         "rejected",
         once("OR NEW.last_claim_id\n"
              "                    IS NOT DISTINCT FROM OLD.claim_id",
              "OR NEW.last_claim_id = OLD.claim_id"), True),
        ("0014 claim identifier null pin dropped rejected",
         nth("OR NEW.last_claim_id IS NULL\n                ", "",
             1), True),
        ("0014 claim observed null pin dropped rejected",
         once("OR NEW.last_observed_at IS NULL\n                ",
              ""), True),
        ("0014 record attempt inequality null leak rejected",
         once("OR NEW.last_attempt IS DISTINCT FROM\n"
              "                    OLD.attempt_count",
              "OR NEW.last_attempt <> OLD.attempt_count"), True),
        ("0014 record claim identifier null pin dropped rejected",
         nth("OR NEW.last_claim_id IS NULL\n                ", "",
             2), True),
        ("0014 suppress reason equality null leak rejected",
         once("OR NEW.last_reason IS NULL\n"
              "                OR NEW.last_reason\n"
              "                    IS NOT DISTINCT FROM "
              "'recipient_unreachable'",
              "OR NEW.last_reason = 'recipient_unreachable'"),
         True),
        ("0014 purge summary kind inequality null leak rejected",
         once("OR NEW.terminal_kind IS DISTINCT FROM\n"
              "                    OLD.state_kind",
              "OR NEW.terminal_kind <> OLD.state_kind"), True),
        ("0014 purge old terminal null pin dropped rejected",
         once("OR OLD.terminal_at IS NULL\n                ", ""),
         True),
        ("0014 child parent state inequality null leak rejected",
         once("OR parent_state IS DISTINCT FROM 'pending'",
              "OR parent_state <> 'pending'"), True),
        ("0014 child parent generation inequality null leak "
         "rejected",
         once("OR parent_generation IS DISTINCT FROM 1",
              "OR parent_generation <> 1"), True),
        ("0014 child parent created null pin dropped rejected",
         once("OR parent_created_at IS NULL\n            ", ""),
         True),
        # Dedupe and worker indexes.
        ("0014 dedupe duplicate through nulls allowed rejected",
         nth("NULLS NOT DISTINCT", "NULLS DISTINCT", 2), True),
        ("0014 dedupe context in key rejected",
         once("        recipient_closure_id\n"
              "    ) NULLS NOT DISTINCT;",
              "        recipient_closure_id, context_space_id\n"
              "    ) NULLS NOT DISTINCT;"), True),
        ("0014 due index predicate dropped rejected",
         once("    WHERE state_kind IN ('pending', "
              "'retry_scheduled');",
              "    WHERE state_kind IN ('pending');"), True),
        ("0014 claim expiry predicate dropped rejected",
         once("    WHERE state_kind = 'claimed';",
              "    WHERE state_kind = 'pending';"), True),
        ("0014 terminal purge predicate widened rejected",
         once("        'delivered', 'dead_letter', 'suppressed', "
              "'expired'\n    );",
              "        'delivered', 'dead_letter', 'suppressed', "
              "'expired', 'deleted'\n    );"), True),
        # DELETE, forbidden columns and lexing.
        ("0014 delivery DELETE allowed rejected",
         nth("    IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();",
             "    IF TG_OP = 'DELETE' THEN\n"
             "        RETURN OLD;", 1), True),
        ("0014 child DELETE allowed rejected",
         once("    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN\n"
              "        PERFORM app.guard_fail();",
              "    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN\n"
              "        RETURN OLD;"), True),
        ("0014 access token column rejected",
         add_column("access_token"), True),
        ("0014 address column rejected",
         add_column("email_address"), True),
        ("0014 push token column rejected",
         add_column("push_token"), True),
        ("0014 channel column rejected",
         add_column("channel"), True),
        ("0014 priority column rejected",
         add_column("priority"), True),
        ("0014 digest column rejected",
         add_column("digest"), True),
        ("0014 otp column rejected",
         add_column("otp_code"), True),
        ("0014 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_delivery FOREIGN KEY "
              "(space_id) REFERENCES "
              "app.notification_deliveries (context_space_id);"
              "\n\nCOMMIT;"), True),
        ("0014 quoted mixed-case identifier rejected",
         once("    delivery_id uuid NOT NULL,",
              '    "Delivery_Id" uuid NOT NULL,'), True),
        ("0014 non-breaking space separator rejected",
         once("NEW.state_kind <> 'pending'",
              "NEW.state_kind\u00a0<>\u00a0'pending'"), True),
        ("0014 vertical tab separator rejected",
         once("NEW.state_kind <> 'pending'",
              "NEW.state_kind\v<>\v'pending'"), True),
        ("0014 Kelvin sign identifier lookalike rejected",
         once("    delivery_id uuid NOT NULL,",
              "    delivery_id uuid NOT NULL,\n"
              "    \u212aey text,"), True),
        ("0014 dedupe index hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE UNIQUE INDEX "
             "uq_notification_deliveries_dedupe",
             ") NULLS NOT DISTINCT;"), True),
        ("0014 guard trigger hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TRIGGER trg_notification_deliveries_guard",
             "EXECUTE FUNCTION "
             "app.guard_notification_deliveries();"), True),
        ("0014 kind matrix constraint hidden in nested block "
         "comment rejected",
         nested_comment_wrap(
             "    CONSTRAINT "
             "ck_notification_deliveries_kind_matrix CHECK ((",
             "    ) IS TRUE),"), True),
        ("0014 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence "
              "'push_token_missing'\n"
              "\nCOMMIT;"), False),
        ("0014 reformat-only accepted",
         once("CREATE TABLE app.notification_deliveries (\n"
              "    delivery_id uuid NOT NULL,",
              'create\n    table "app".'
              '"notification_deliveries" (\n'
              '        "delivery_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0014 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0014 ")
    _assert_fixtures_mutated(sql, fixtures, "0014 ")
    return fixtures


EXPECTED_COLUMNS_0015 = {'account_closure_connections': [('account_id', 'uuid', True),
                                 ('connection_id', 'uuid', True),
                                 ('retained', 'boolean', True)],
 'account_closure_obligations': [('account_id', 'uuid', True),
                                 ('item_kind', 'text', True),
                                 ('space_id', 'uuid', False),
                                 ('connection_id', 'uuid', False),
                                 ('transfer_id', 'uuid', False),
                                 ('leave_choice', 'text', False),
                                 ('backup_disposition', 'text', False),
                                 ('status_kind', 'text', True),
                                 ('completed_kind', 'text', False),
                                 ('failed_kind', 'text', False)],
 'account_closures': [('account_id', 'uuid', True),
                      ('generation', 'bigint', True),
                      ('created_at', 'timestamptz', True),
                      ('last_event_at', 'timestamptz', True),
                      ('state_kind', 'text', True),
                      ('closure_id', 'uuid', False),
                      ('closed_at', 'timestamptz', False),
                      ('deletion_deadline', 'timestamptz', False),
                      ('contact_identity_id', 'uuid', False),
                      ('task_kind', 'text', True),
                      ('finished_at', 'timestamptz', False),
                      ('task_outcome', 'text', False),
                      ('last_operation_id', 'uuid', False),
                      ('last_operation_kind', 'text', False),
                      ('last_operation_device_id', 'uuid', False),
                      ('last_operation_method', 'text', False),
                      ('last_operation_contact_identity_id', 'uuid', False),
                      ('last_operation_obligation_kind', 'text', False),
                      ('last_operation_target_space_id', 'uuid', False),
                      ('last_operation_target_backup', 'boolean', False),
                      ('last_operation_connection_id', 'uuid', False)]}
EXPECTED_CONSTRAINTS_0015 = {'account_closure_connections': ['pk_account_closure_connections',
                                 'fk_account_closure_connections_head',
                                 'fk_account_closure_connections_connection',
                                 'ck_account_closure_connections_ids_not_nil'],
 'account_closure_obligations': ['fk_account_closure_obligations_head',
                                 'fk_account_closure_obligations_space',
                                 'fk_account_closure_obligations_connection',
                                 'ck_account_closure_obligations_ids_not_nil',
                                 'ck_account_closure_obligations_closed_sets',
                                 'ck_account_closure_obligations_item_matrix',
                                 'ck_account_closure_obligations_status_matrix'],
 'account_closures': ['pk_account_closures',
                      'fk_account_closures_account',
                      'ck_account_closures_ids_not_nil',
                      'ck_account_closures_generation',
                      'ck_account_closures_closed_sets',
                      'ck_account_closures_whole_seconds',
                      'ck_account_closures_state_matrix',
                      'ck_account_closures_operation_matrix']}
EXPECTED_HASHES_0015 = {'constraint:account_closure_connections.ck_account_closure_connections_ids_not_nil': '8487c146acb732fe',
 'constraint:account_closure_connections.fk_account_closure_connections_connection': 'dd55ad574d9489f6',
 'constraint:account_closure_connections.fk_account_closure_connections_head': '5ee07d4082815a85',
 'constraint:account_closure_connections.pk_account_closure_connections': '46042166e8931a4f',
 'constraint:account_closure_obligations.ck_account_closure_obligations_closed_sets': '70bf47704c1da73a',
 'constraint:account_closure_obligations.ck_account_closure_obligations_ids_not_nil': 'fe8b01ddc95f9b9d',
 'constraint:account_closure_obligations.ck_account_closure_obligations_item_matrix': '764d0724e20f4089',
 'constraint:account_closure_obligations.ck_account_closure_obligations_status_matrix': '8fcd437cbfd3c474',
 'constraint:account_closure_obligations.fk_account_closure_obligations_connection': 'f20ccc74e292a3c3',
 'constraint:account_closure_obligations.fk_account_closure_obligations_head': '4065a14b886fa691',
 'constraint:account_closure_obligations.fk_account_closure_obligations_space': '8c5200a1767f4420',
 'constraint:account_closures.ck_account_closures_closed_sets': 'f8057b12132818a6',
 'constraint:account_closures.ck_account_closures_generation': '8b98a74c0a7f7611',
 'constraint:account_closures.ck_account_closures_ids_not_nil': '2e2ee2265fb6800b',
 'constraint:account_closures.ck_account_closures_operation_matrix': 'ec57b9c75732da36',
 'constraint:account_closures.ck_account_closures_state_matrix': 'ab6eddf8a49c1363',
 'constraint:account_closures.ck_account_closures_whole_seconds': '2c0d21a00691a74f',
 'constraint:account_closures.fk_account_closures_account': '6555cec021c31b7a',
 'constraint:account_closures.pk_account_closures': '157688506bb60ffe',
 'function-body:guard_account_closure_connections': '6133961398f5e60f',
 'function-body:guard_account_closure_obligations': '8a9ef9a4ccc53577',
 'function-body:guard_account_closures': '47069bd625662af9',
 'function-body:validate_account_closure': '183aff1db4e65c9b',
 'function:guard_account_closure_connections': 'b3de5f3cccc22b6a',
 'function:guard_account_closure_obligations': 'ebee8b83b826f677',
 'function:guard_account_closures': 'c242aabb2d94d957',
 'function:validate_account_closure': 'bf453e27a1ecacbe',
 'index:uq_account_closure_obligations_backup': '253507b63c61888f',
 'index:uq_account_closure_obligations_space': 'b5c33ffbec8cad84',
 'index:uq_account_closure_obligations_transfer': '532fd3ec9800613d',
 'migration:normalized': '9db44383877a718a',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_closure_connections': '3a3a462480cc99d6',
 'table:account_closure_obligations': '8d85b1d5dcd119d0',
 'table:account_closures': '47d035ba69867334',
 'trigger:trg_account_closure_connections_guard': '3db9df43ca0144e2',
 'trigger:trg_account_closure_connections_valid': 'adcbcb06f31dd574',
 'trigger:trg_account_closure_obligations_guard': '985932132d2e7cf2',
 'trigger:trg_account_closure_obligations_valid': 'f427025eab1511eb',
 'trigger:trg_account_closures_guard': '51c361990f8491a9',
 'trigger:trg_account_closures_valid': '19882be1f781fa3e'}
EXPECTED_INDEXES_0015 = {'uq_account_closure_obligations_backup',
 'uq_account_closure_obligations_space',
 'uq_account_closure_obligations_transfer'}
EXPECTED_FUNCTIONS_0015 = ['guard_account_closures',
 'guard_account_closure_obligations',
 'guard_account_closure_connections',
 'validate_account_closure']
EXPECTED_TRIGGERS_0015 = {'trg_account_closure_connections_guard': (False,
                                           'BEFORE INSERT OR UPDATE OR '
                                           'DELETE',
                                           'account_closure_connections',
                                           False,
                                           'guard_account_closure_connections'),
 'trg_account_closure_connections_valid': (True,
                                           'AFTER INSERT OR UPDATE',
                                           'account_closure_connections',
                                           True,
                                           'validate_account_closure'),
 'trg_account_closure_obligations_guard': (False,
                                           'BEFORE INSERT OR UPDATE OR '
                                           'DELETE',
                                           'account_closure_obligations',
                                           False,
                                           'guard_account_closure_obligations'),
 'trg_account_closure_obligations_valid': (True,
                                           'AFTER INSERT OR UPDATE',
                                           'account_closure_obligations',
                                           True,
                                           'validate_account_closure'),
 'trg_account_closures_guard': (False,
                                'BEFORE INSERT OR UPDATE OR DELETE',
                                'account_closures',
                                False,
                                'guard_account_closures'),
 'trg_account_closures_valid': (True,
                                'AFTER INSERT OR UPDATE',
                                'account_closures',
                                True,
                                'validate_account_closure')}
EXPECTED_KINDS_0015 = ['begin',
 'table',
 'table',
 'table',
 'index',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'trigger',
 'commit']
EXPECTED_TABLES_0015 = set(EXPECTED_COLUMNS_0015)
EXPECTED_RETURN_COUNTS_0015 = {
    'guard_account_closures': 1,
    'guard_account_closure_obligations': 1,
    'guard_account_closure_connections': 1,
    'validate_account_closure': 1,
}

# Slice 0015 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the closure rows
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; the closed method literal carrying one of those words
# is stripped with the string literals, and the prefixed and
# suffixed variants are asserted separately in validate_0015.
# The retained contact is one opaque identity identifier, so
# the contact axis itself is allowed; the plan size ceiling is
# not ratified, so no policy axis exists at all.
FORBIDDEN_WORDS_0015 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence", "otp",
]
MARKERS_0015 = [
    ('ACL-B1 genesis active', "NEW.state_kind <> 'active'", 1),
    ('ACL-B1 genesis generation 1', 'NEW.generation <> 1', 1),
    ('ACL-B1 genesis accounts share lock',
     'FROM app.accounts WHERE account_id = NEW.account_id '
     'FOR SHARE', 1),
    ('ACL-B1 genesis created equals account created',
     'NEW.created_at <> account_created_at', 1),
    ('ACL-B2 CAS exactly +1',
     'NEW.generation <> OLD.generation + 1', 1),
    ('ACL-B2 operation identifier fresh against recorded',
     'NEW.last_operation_id IS NOT DISTINCT FROM '
     'OLD.last_operation_id', 2),
    ('ACL-B2 confirm from active only',
     "OLD.state_kind <> 'active'", 1),
    ('ACL-B2 confirm generation 2', 'NEW.generation <> 2', 1),
    ('ACL-B2 observe and expiry from pending only',
     "OLD.task_kind <> 'pending'", 2),
    ('ACL-B2 observe before deletion deadline',
     'NEW.last_event_at >= OLD.deletion_deadline', 1),
    ('ACL-B2 expiry at or after deletion deadline',
     'NEW.last_event_at < OLD.deletion_deadline', 1),
    ('ACL-B2 expiry outcome some undeleted',
     "NEW.task_outcome IS DISTINCT FROM "
     "'some_objects_undeleted'", 1),
    ('ACL-B2 closed axes immutable',
     'NEW.closure_id IS DISTINCT FROM OLD.closure_id', 1),
    ('ACL-B2 phantom observe target share lock',
     'FROM app.account_closure_obligations WHERE '
     'account_id = NEW.account_id AND '
     '((NEW.last_operation_target_space_id IS NOT NULL', 1),
    ('ACL-B2 phantom provider source phase',
     "NEW.last_operation_obligation_kind = "
     "'provider_deletion_confirmed' AND target_status_kind = "
     "'pending_deletion'", 1),
    ('ACL-B2 phantom transfer commit source phase',
     "NEW.last_operation_obligation_kind = "
     "'transfer_committed' AND target_item_kind = "
     "'owned_space_transfer' AND target_status_kind = "
     "'pending_transfer'", 1),
    ('ACL-B2 phantom source deletion source phase',
     "NEW.last_operation_obligation_kind = "
     "'source_deletion_confirmed' AND target_item_kind = "
     "'owned_space_transfer' AND target_status_kind = "
     "'pending_source_deletion'", 1),
    ('ACL-B2 phantom transfer timeout source phase',
     "NEW.last_operation_obligation_kind = "
     "'transfer_timed_out' AND target_item_kind = "
     "'owned_space_transfer' AND target_status_kind = "
     "'pending_transfer'", 1),
    ('ACL-B2 phantom backup target obligation',
     'NEW.last_operation_target_backup IS TRUE AND '
     "item_kind = 'backup'", 1),
    ('ACL-B2 phantom revoked pending share lock order',
     "ORDER BY (item_kind = 'backup'), space_id FOR SHARE", 2),
    ('ACL-B2 phantom revoked at least one pending',
     'revoked_pending_total >= 1', 1),
    ('ACL-B2 phantom revoked connection in plan set',
     'FROM app.account_closure_connections WHERE '
     'account_id = NEW.account_id AND connection_id = '
     'NEW.last_operation_connection_id FOR SHARE', 1),
    ('ACL-B2 previous operation trace gate',
     'IF OLD.last_operation_kind IS NOT NULL THEN', 1),
    ('ACL-B2 previous trace obligations then connections '
     'share lock order',
     "ORDER BY (item_kind = 'backup'), space_id FOR SHARE; "
     'PERFORM 1 FROM app.account_closure_connections WHERE '
     'account_id = OLD.account_id ORDER BY connection_id '
     'FOR SHARE;', 1),
    ('ACL-B2 previous confirm trace backup and initial',
     'trace_ok := trace_backup_total >= 1 AND '
     'trace_noninitial_total = 0', 1),
    ('ACL-B2 previous confirm trace initial matrix',
     "count(*) FILTER ( WHERE NOT (( (item_kind = "
     "'owned_space_delete' AND status_kind = "
     "'pending_deletion') OR (item_kind = "
     "'owned_space_transfer' AND status_kind = "
     "'pending_transfer') OR (item_kind = "
     "'joined_space_departure' AND status_kind = 'completed' "
     "AND completed_kind = 'departed')", 1),
    ('ACL-B2 previous provider trace completed deleted',
     "OLD.last_operation_obligation_kind = "
     "'provider_deletion_confirmed' AND trace_status_kind = "
     "'completed' AND trace_completed_kind = 'deleted'", 1),
    ('ACL-B2 previous transfer committed trace pending source',
     "OLD.last_operation_obligation_kind = "
     "'transfer_committed' AND trace_item_kind = "
     "'owned_space_transfer' AND trace_status_kind = "
     "'pending_source_deletion'", 1),
    ('ACL-B2 previous source deletion trace transferred',
     "OLD.last_operation_obligation_kind = "
     "'source_deletion_confirmed' AND trace_item_kind = "
     "'owned_space_transfer' AND trace_status_kind = "
     "'completed' AND trace_completed_kind = 'transferred'",
     1),
    ('ACL-B2 previous transfer timeout trace pending deletion',
     "OLD.last_operation_obligation_kind = "
     "'transfer_timed_out' AND trace_item_kind = "
     "'owned_space_transfer' AND trace_status_kind = "
     "'pending_deletion'", 1),
    ('ACL-B2 previous revoked trace mark and no pending',
     'trace_ok := trace_connection_id IS NOT NULL AND '
     'trace_mark_total >= 1 AND trace_pending_total = 0', 1),
    ('ACL-B2 previous revoked trace mark kind',
     "count(*) FILTER ( WHERE failed_kind = "
     "'authorization_revoked' )", 1),
    ('ACL-B2 previous revoked trace connection in plan set',
     'FROM app.account_closure_connections WHERE '
     'account_id = OLD.account_id AND connection_id = '
     'OLD.last_operation_connection_id FOR SHARE', 1),
    ('ACL-B2 previous trace failure generic guard error',
     'IF NOT trace_ok THEN PERFORM app.guard_fail(); END IF;',
     1),
    ('ACL-B3 child insert head generation 2 null-safe',
     'head_generation IS DISTINCT FROM 2', 2),
    ('ACL-B3 child insert head confirm null-safe',
     "head_kind IS DISTINCT FROM 'confirm_closure'", 2),
    ('ACL-B3 child guards head share lock',
     'FROM app.account_closures WHERE account_id = '
     'NEW.account_id FOR SHARE', 3),
    ('ACL-B3 obligation plan kind immutable',
     'NEW.item_kind IS DISTINCT FROM OLD.item_kind', 1),
    ('ACL-B3 obligation status tuple moves',
     'IS NOT DISTINCT FROM (OLD.status_kind, '
     'OLD.completed_kind, OLD.failed_kind)', 1),
    ('ACL-B3 retained releases true only',
     'OLD.retained IS DISTINCT FROM TRUE', 1),
    ('ACL-B3 retained releases to false only',
     'NEW.retained IS DISTINCT FROM FALSE', 1),
    ('ACL-B3 DELETE banned all guards', "TG_OP = 'DELETE'", 3),
    ('ACL-B5 validator exactly one backup',
     'backup_total <> 1', 1),
    ('ACL-B5 validator minimum generation',
     'h.generation < minimum_generation', 1),
    ('ACL-B5 validator ledger snapshot entry',
     'FROM app.account_operation_ledger_entries WHERE '
     'account_id = NEW.account_id AND operation_id = '
     'NEW.last_operation_id', 1),
    ('ACL-B5 validator connection owner exact',
     'cc.owner_account_id <> NEW.account_id', 1),
    ('ACL-B2 deletion deadline exact thirty days',
     'EXTRACT(EPOCH FROM deletion_deadline) = '
     'EXTRACT(EPOCH FROM closed_at) + 2592000', 1),
    ('ACL-B2 head primary key', 'PRIMARY KEY (account_id)', 1),
    ('ACL-B3 connection primary key',
     'PRIMARY KEY (account_id, connection_id)', 1),
    ('ACL-B3 space unique partial predicate',
     'WHERE space_id IS NOT NULL', 1),
    ('ACL-B3 backup unique partial predicate',
     "ON app.account_closure_obligations (account_id) "
     "WHERE item_kind = 'backup'", 1),
    ('ACL-B3 transfer unique partial predicate',
     'WHERE transfer_id IS NOT NULL', 1),
    ('ACL-B2 confirm fingerprint axes exact',
     'num_nonnulls( last_operation_device_id, '
     'last_operation_method, '
     'last_operation_contact_identity_id ) = 3', 1),
    ('ACL-B2 observe target backup flag true',
     'last_operation_target_backup IS TRUE', 4),
    ('ACL-B2 matrices demand true', 'CHECK ((', 4),
    ('ACL-B2 matrices and guard shapes demand true total',
     'IS TRUE', 15),
]
BOUND_MARKERS_0015 = [
    ('deletion deadline 2592000 seconds', '2592000', 1),
    ('transfer deadline 604800 seconds', '604800', 9),
    ('generation ceiling 1000000000',
     'generation BETWEEN 1 AND 1000000000', 1),
    ('clock future bound 60s',
     "clock_timestamp\\(\\) \\+ interval '60 seconds'", 4),
    ('clock backdating bound 300s',
     "clock_timestamp\\(\\) - interval '300 seconds'", 4),
    ('nil uuid literal',
     '00000000-0000-0000-0000-000000000000', 14),
    ('whole second floors', 'FLOOR\\(EXTRACT\\(EPOCH FROM', 5),
]


def validate_0015(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0015."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0015 no ALTER in slice 0015 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0015 ")
    check("after slice 0001" in lower and "slice 0011" in lower,
          "0015 header states the slice dependencies")
    _check_guard_markers(
        check, sql, "0015",
        ("ACL-B1", "ACL-B2", "ACL-B3", "ACL-B4", "ACL-B5",
         "ACL-B6"))

    check(kinds == EXPECTED_KINDS_0015,
          f"0015 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0015, "0015 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0015, EXPECTED_COLUMNS_0015,
        EXPECTED_CONSTRAINTS_0015, "0015 ",
        f"0015 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "base_generation",
                   "resulting_generation", "recorded_at",
                   "policy", "transfer_deadline"):
        check(absent not in scan,
              f"0015 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0015,
          "0015 three unique partial indexes exact "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0015,
        "0015 ", "0015 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0015", 19)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0015,
                    "0015 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 3,
          "0015 deferred: the three bundle-validator constraint "
          "triggers only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0015,
        EXPECTED_RETURN_COUNTS_0015, len(EXPECTED_TRIGGERS_0015),
        "0015 ", "0015 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0015, BOUND_MARKERS_0015,
                   "0015 ")
    head_body = strip_sql(function_bodies.get(
        "guard_account_closures", ""), strip_strings=False)
    obligation_body = strip_sql(function_bodies.get(
        "guard_account_closure_obligations", ""),
        strip_strings=False)
    connection_body = strip_sql(function_bodies.get(
        "guard_account_closure_connections", ""),
        strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_account_closure", ""), strip_strings=False)
    check(head_body.count("FROM app.accounts") == 1
          and head_body.count(
              "FROM app.account_closure_obligations") == 7
          and head_body.count(
              "FROM app.account_closure_connections") == 3
          and "operation_ledger" not in head_body
          and obligation_body.count(
              "FROM app.account_closures") == 2
          and connection_body.count(
              "FROM app.account_closures") == 1
          and connection_body.count(
              "FROM app.account_closure_obligations") == 1
          and "app.account_closures" in validator_body
          and "app.account_closure_obligations" in validator_body
          and "app.account_closure_connections" in validator_body
          and "app.account_cloud_connections" in validator_body
          and "app.account_operation_ledger_entries"
              in validator_body,
          "0015 ACL-B2/B3 head guard reads accounts at genesis, "
          "the previous operation trace obligations then "
          "connections and the observe target under share lock, "
          "child guards the head "
          "under share lock, validator all three tables plus "
          "cloud connections and the ledger")

    _check_references_and_instants(check, scan, "0015 ",
                                   expected_references=6)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0015, "0015 ")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "digest",
                     "password", "pii", "wipe", "evidence",
                     "grant", "otp"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0015 absent in code: identifier carrying "
              f"{fragment!r}")
    name_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "name" in token]
    check(all(token == "tg_table_name" for token in name_tokens)
          and len(name_tokens) == 1,
          "0015 name only inside the tg_table_name snapshot "
          f"discriminator (found {sorted(set(name_tokens))})")
    path_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "path" in token]
    check(all(token == "search_path" for token in path_tokens),
          "0015 path only inside search_path pins "
          f"(found {sorted(set(path_tokens))})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0015, EXPECTED_INDEXES_0015,
        EXPECTED_TRIGGERS_0015, EXPECTED_TABLES_0015,
        EXPECTED_FUNCTIONS_0015,
        "0015 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0015 identifiers fit the 63-byte PostgreSQL limit",
        "0015 ")

    _check_balance(check, bare, EXPECTED_FUNCTIONS_0015, "0015 ",
                   "0015 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0015(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0015."""
    once = _fixture_once(sql, "0015 ")
    nth = _fixture_nth(sql, "0015 ")

    def add_column(column: str) -> str:
        return once(
            "    account_id uuid NOT NULL,\n"
            "    generation bigint NOT NULL,",
            "    account_id uuid NOT NULL,\n"
            f"    {column} text,\n"
            "    generation bigint NOT NULL,")

    def nested_comment_wrap(start_anchor: str,
                            end_anchor: str) -> str:
        """Wrap one object in ``/* /* */ <object> -- */``:
        PostgreSQL nests block comments, so the first */ only
        closes the inner comment, the object stays inside the
        outer comment (the -- ends nothing there) and the
        trailing */ closes it -- the object never exists. A
        checker that ends a block comment at the first */
        instead sees the live object plus a line comment and
        accepts, which is exactly the weakening rejected
        here. ``end_anchor`` is the first occurrence at or
        after ``start_anchor`` and is wrapped inclusive."""
        assert start_anchor in sql, (
            f"0015 fixture anchor missing: {start_anchor[:60]}")
        start = sql.index(start_anchor)
        end = sql.index(end_anchor, start) + len(end_anchor)
        return (sql[:start] + "/* /* */\n" + sql[start:end]
                + "\n-- */" + sql[end:])

    fixtures = [
        # Genesis: every axis wrong.
        ("0015 genesis closed allowed rejected",
         once("IF NEW.state_kind <> 'active'",
              "IF NEW.state_kind <> 'closed'"), True),
        ("0015 genesis generation 2 allowed rejected",
         once("OR NEW.generation <> 1",
              "OR NEW.generation <> 2"), True),
        ("0015 genesis created apart from event allowed "
         "rejected",
         once("OR NEW.created_at <> NEW.last_event_at",
              "OR NEW.created_at = NEW.last_event_at"), True),
        ("0015 genesis created apart from account allowed "
         "rejected",
         once("OR NEW.created_at <> account_created_at",
              "OR NEW.created_at = account_created_at"), True),
        ("0015 genesis account read without share lock "
         "rejected",
         nth("        FOR SHARE;", ";", 1), True),
        ("0015 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '3000 seconds'", 1), True),
        ("0015 genesis future window widened rejected",
         nth("interval '60 seconds'",
             "interval '600 seconds'", 1), True),
        # Head state and operation matrices.
        ("0015 deletion deadline one second late rejected",
         once("+ 2592000", "+ 2592001"), True),
        ("0015 deletion deadline one second early rejected",
         once("+ 2592000", "+ 2591999"), True),
        ("0015 contact retained when finished rejected",
         once("(task_kind = 'finished'\n"
              "                    AND contact_identity_id "
              "IS NULL",
              "(task_kind = 'finished'\n"
              "                    AND contact_identity_id "
              "IS NOT NULL"), True),
        ("0015 contact retained when not required rejected",
         once("OR (task_kind = 'not_required'\n"
              "                    AND num_nonnulls(\n"
              "                        contact_identity_id, "
              "finished_at,\n"
              "                        task_outcome\n"
              "                    ) = 0",
              "OR (task_kind = 'not_required'\n"
              "                    AND num_nonnulls(\n"
              "                        contact_identity_id, "
              "finished_at,\n"
              "                        task_outcome\n"
              "                    ) = 1"), True),
        ("0015 contact dropped while pending rejected",
         once("AND ((task_kind = 'pending'\n"
              "                    AND contact_identity_id "
              "IS NOT NULL",
              "AND ((task_kind = 'pending'\n"
              "                    AND contact_identity_id "
              "IS NULL"), True),
        ("0015 confirm fingerprint axis dropped rejected",
         once("            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method,\n"
              "                "
              "last_operation_contact_identity_id\n"
              "            ) = 3",
              "            AND num_nonnulls(\n"
              "                last_operation_device_id, "
              "last_operation_method,\n"
              "                "
              "last_operation_contact_identity_id\n"
              "            ) = 2"), True),
        ("0015 observe both targets allowed rejected",
         once("(last_operation_target_space_id IS NOT NULL\n"
              "                    AND "
              "last_operation_target_backup IS NULL)",
              "(last_operation_target_space_id IS NOT NULL\n"
              "                    AND "
              "last_operation_target_backup IS NOT NULL)"),
         True),
        ("0015 last operation null before deadline rejected",
         once("AND finished_at >= deletion_deadline",
              "AND finished_at < deletion_deadline"), True),
        ("0015 generation ceiling widened rejected",
         once("generation BETWEEN 1 AND 1000000000",
              "generation BETWEEN 1 AND 1000000001"), True),
        # CAS and the four transitions.
        ("0015 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0015 operation identifier reuse allowed rejected",
         nth("IS NOT DISTINCT FROM OLD.last_operation_id",
             "IS DISTINCT FROM OLD.last_operation_id", 1), True),
        ("0015 reclosure allowed rejected",
         once("IF OLD.state_kind <> 'active'",
              "IF OLD.state_kind <> 'closed'"), True),
        ("0015 observe from finished allowed rejected",
         nth("OR OLD.task_kind <> 'pending'",
             "OR OLD.task_kind <> 'finished'", 1), True),
        ("0015 observe at deletion deadline allowed rejected",
         once("OR NEW.last_event_at >= OLD.deletion_deadline",
              "OR NEW.last_event_at > OLD.deletion_deadline"),
         True),
        ("0015 observe time early allowed rejected",
         once("OR NEW.last_event_at < OLD.deletion_deadline",
              "OR NEW.last_event_at < OLD.closed_at"), True),
        ("0015 transfer commit at transfer deadline allowed "
         "rejected",
         once("AND EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                        >= EXTRACT(EPOCH FROM "
              "OLD.closed_at)",
              "AND EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                        > EXTRACT(EPOCH FROM "
              "OLD.closed_at)"), True),
        ("0015 transfer timeout before transfer deadline "
         "allowed rejected",
         once("AND EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                        < EXTRACT(EPOCH FROM "
              "OLD.closed_at)",
              "AND EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                        <= EXTRACT(EPOCH FROM "
              "OLD.closed_at)"), True),
        ("0015 closure identifier rewrite allowed rejected",
         once("NEW.closure_id IS DISTINCT FROM OLD.closure_id",
              "NEW.closure_id = OLD.closure_id"), True),
        # Phantom observe: target already in the recorded
        # result, no child update, fresh operation identifier.
        ("0015 phantom provider deletion confirmed rejected",
         once("'provider_deletion_confirmed'\n"
              "                        AND target_status_kind\n"
              "                            = 'pending_deletion'",
              "'provider_deletion_confirmed'\n"
              "                        AND target_status_kind\n"
              "                            = 'completed'"), True),
        ("0015 phantom transfer committed rejected",
         once("'transfer_committed'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = 'pending_transfer'",
              "'transfer_committed'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = "
              "'pending_source_deletion'"), True),
        ("0015 phantom source deletion confirmed rejected",
         once("'source_deletion_confirmed'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = "
              "'pending_source_deletion'",
              "'source_deletion_confirmed'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = 'completed'"), True),
        ("0015 phantom transfer timed out rejected",
         once("'transfer_timed_out'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = 'pending_transfer'",
              "'transfer_timed_out'\n"
              "                        AND target_item_kind\n"
              "                            = 'owned_space_transfer'\n"
              "                        AND target_status_kind\n"
              "                            = 'pending_deletion'"), True),
        ("0015 phantom revoked without pending rejected",
         once("revoked_pending_total >= 1",
              "revoked_pending_total >= 0"), True),
        ("0015 phantom revoked connection outside plan set "
         "rejected",
         once("SELECT connection_id INTO plan_connection_id\n"
              "                FROM "
              "app.account_closure_connections\n"
              "                WHERE account_id = NEW.account_id\n"
              "                    AND connection_id\n"
              "                        = "
              "NEW.last_operation_connection_id\n"
              "                FOR SHARE;",
              "SELECT connection_id INTO plan_connection_id\n"
              "                FROM "
              "app.account_closure_connections\n"
              "                WHERE account_id = NEW.account_id\n"
              "                    AND connection_id\n"
              "                        <> "
              "NEW.last_operation_connection_id\n"
              "                FOR SHARE;"), True),
        ("0015 phantom observe target without share lock "
         "rejected",
         nth("                            AND item_kind = "
             "'backup'))\n"
             "                FOR SHARE;",
             "                            AND item_kind = "
             "'backup'));", 2), True),
        ("0015 phantom revoked pending lock order reversed "
         "rejected",
         nth("ORDER BY (item_kind = 'backup'), space_id",
             "ORDER BY space_id, (item_kind = 'backup')", 2),
         True),
        # Previous operation trace: a head observe or expiry
        # step must not overwrite the recorded fingerprint
        # until the child trace of that operation exists, so
        # consecutive head observes with no child write between
        # them cannot inflate the generation or mask a phantom
        # intermediate operation behind the final one.
        ("0015 masking previous trace gate inverted rejected",
         once("IF OLD.last_operation_kind IS NOT NULL THEN",
              "IF OLD.last_operation_kind IS NULL THEN"), True),
        ("0015 masking previous trace failure inverted "
         "rejected",
         once("IF NOT trace_ok THEN",
              "IF trace_ok THEN"), True),
        ("0015 previous trace lock order connections first "
         "rejected",
         once("            PERFORM 1\n"
              "            FROM "
              "app.account_closure_obligations\n"
              "            WHERE account_id = OLD.account_id\n"
              "            ORDER BY (item_kind = 'backup'), "
              "space_id\n"
              "            FOR SHARE;\n"
              "            PERFORM 1\n"
              "            FROM "
              "app.account_closure_connections\n"
              "            WHERE account_id = OLD.account_id\n"
              "            ORDER BY connection_id\n"
              "            FOR SHARE;",
              "            PERFORM 1\n"
              "            FROM "
              "app.account_closure_connections\n"
              "            WHERE account_id = OLD.account_id\n"
              "            ORDER BY connection_id\n"
              "            FOR SHARE;\n"
              "            PERFORM 1\n"
              "            FROM "
              "app.account_closure_obligations\n"
              "            WHERE account_id = OLD.account_id\n"
              "            ORDER BY (item_kind = 'backup'), "
              "space_id\n"
              "            FOR SHARE;"), True),
        ("0015 previous trace obligations lock order reversed "
         "rejected",
         nth("ORDER BY (item_kind = 'backup'), space_id",
             "ORDER BY space_id, (item_kind = 'backup')", 1),
         True),
        ("0015 previous trace target without share lock "
         "rejected",
         nth("                            AND item_kind = "
             "'backup'))\n"
             "                FOR SHARE;",
             "                            AND item_kind = "
             "'backup'));", 1), True),
        ("0015 previous confirm trace before plan insert "
         "rejected",
         once("trace_backup_total >= 1",
              "trace_backup_total >= 0"), True),
        ("0015 previous confirm trace noninitial allowed "
         "rejected",
         once("trace_noninitial_total = 0",
              "trace_noninitial_total >= 0"), True),
        ("0015 previous confirm trace initial status widened "
         "rejected",
         once("WHERE NOT ((\n"
              "                            (item_kind = "
              "'owned_space_delete'\n"
              "                                AND status_kind\n"
              "                                    = "
              "'pending_deletion')",
              "WHERE NOT ((\n"
              "                            (item_kind = "
              "'owned_space_delete'\n"
              "                                AND status_kind\n"
              "                                    = "
              "'completed')"), True),
        ("0015 previous provider trace without child rejected",
         once("'provider_deletion_confirmed'\n"
              "                        AND trace_status_kind "
              "= 'completed'\n"
              "                        AND trace_completed_kind "
              "= 'deleted'",
              "'provider_deletion_confirmed'\n"
              "                        AND trace_status_kind "
              "= 'pending_deletion'\n"
              "                        AND trace_completed_kind "
              "= 'deleted'"), True),
        ("0015 previous transfer committed trace without child "
         "rejected",
         once("'transfer_committed'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind\n"
              "                            = "
              "'pending_source_deletion'",
              "'transfer_committed'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind\n"
              "                            = "
              "'pending_transfer'"), True),
        ("0015 previous source deletion trace without child "
         "rejected",
         once("'source_deletion_confirmed'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind "
              "= 'completed'\n"
              "                        AND trace_completed_kind\n"
              "                            = 'transferred'",
              "'source_deletion_confirmed'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind "
              "= 'pending_source_deletion'\n"
              "                        AND trace_completed_kind\n"
              "                            = 'transferred'"), True),
        ("0015 previous transfer timeout trace without child "
         "rejected",
         once("'transfer_timed_out'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind\n"
              "                            = 'pending_deletion'",
              "'transfer_timed_out'\n"
              "                        AND trace_item_kind\n"
              "                            = "
              "'owned_space_transfer'\n"
              "                        AND trace_status_kind\n"
              "                            = 'pending_transfer'"),
         True),
        ("0015 previous trace backup target dropped rejected",
         once("(OLD.last_operation_target_backup\n"
              "                                IS TRUE",
              "(OLD.last_operation_target_backup\n"
              "                                IS NULL"), True),
        ("0015 previous revoked trace none marked rejected",
         once("trace_mark_total >= 1",
              "trace_mark_total >= 0"), True),
        ("0015 previous revoked trace partial pending rejected",
         once("trace_pending_total = 0",
              "trace_pending_total >= 0"), True),
        ("0015 previous revoked trace mark kind wrong rejected",
         once("WHERE failed_kind\n"
              "                            = "
              "'authorization_revoked'",
              "WHERE failed_kind\n"
              "                            = "
              "'deadline_expired'"), True),
        ("0015 previous revoked trace connection outside plan "
         "rejected",
         once("SELECT connection_id INTO "
              "trace_connection_id\n"
              "                FROM "
              "app.account_closure_connections\n"
              "                WHERE account_id = OLD.account_id\n"
              "                    AND connection_id\n"
              "                        = "
              "OLD.last_operation_connection_id\n"
              "                FOR SHARE;",
              "SELECT connection_id INTO "
              "trace_connection_id\n"
              "                FROM "
              "app.account_closure_connections\n"
              "                WHERE account_id = OLD.account_id\n"
              "                    AND connection_id\n"
              "                        <> "
              "OLD.last_operation_connection_id\n"
              "                FOR SHARE;"), True),
        # Obligation matrices, initial statuses and uniques.
        ("0015 joined status incompatible rejected",
         once("AND completed_kind = 'departed')",
              "AND completed_kind = 'kept')"), True),
        ("0015 backup keep status incompatible rejected",
         once("AND completed_kind = 'kept')",
              "AND completed_kind = 'deleted')"), True),
        ("0015 owned delete status incompatible rejected",
         once("OR (item_kind = 'owned_space_delete'\n"
              "                AND (status_kind = "
              "'pending_deletion'\n"
              "                    OR (status_kind = 'completed'\n"
              "                        AND completed_kind = "
              "'deleted')",
              "OR (item_kind = 'owned_space_delete'\n"
              "                AND (status_kind = "
              "'pending_deletion'\n"
              "                    OR (status_kind = 'completed'\n"
              "                        AND completed_kind = "
              "'transferred')"), True),
        ("0015 transfer status incompatible rejected",
         once("AND completed_kind IN (\n"
              "                            'deleted', "
              "'transferred'\n"
              "                        )",
              "AND completed_kind IN (\n"
              "                            'deleted', "
              "'transferred', 'departed'\n"
              "                        )"), True),
        ("0015 backup server connection dropped rejected",
         once("AND ((backup_disposition = 'delete_via_server'\n"
              "                    AND connection_id IS NOT NULL)",
              "AND ((backup_disposition = 'delete_via_server'\n"
              "                    AND connection_id IS NULL)"),
         True),
        ("0015 second backup allowed rejected",
         once("WHERE item_kind = 'backup'",
              "WHERE item_kind = 'owned_space_delete'"), True),
        ("0015 duplicate space roles allowed rejected",
         once("    WHERE space_id IS NOT NULL;",
              "    WHERE space_id IS NULL;"), True),
        ("0015 duplicate transfer allowed rejected",
         once("    WHERE transfer_id IS NOT NULL;",
              "    WHERE transfer_id IS NULL;"), True),
        ("0015 obligation insert after confirm allowed "
         "rejected",
         nth("head_generation IS DISTINCT FROM 2",
             "head_generation IS DISTINCT FROM 3", 1), True),
        ("0015 obligation initial status wrong rejected",
         once("(NEW.item_kind = 'owned_space_delete'\n"
              "                    AND NEW.status_kind = "
              "'pending_deletion')",
              "(NEW.item_kind = 'owned_space_delete'\n"
              "                    AND NEW.status_kind = "
              "'completed')"), True),
        ("0015 plan axis edit allowed rejected",
         once("OR NEW.item_kind IS DISTINCT FROM OLD.item_kind",
              "OR NEW.item_kind = OLD.item_kind"), True),
        ("0015 provider outcome wrong completed kind rejected",
         once("AND NEW.completed_kind = 'deleted')\n"
              "                        OR (head_obligation_kind",
              "AND NEW.completed_kind = 'transferred')\n"
              "                        OR (head_obligation_kind"),
         True),
        ("0015 revoked wrong connection allowed rejected",
         once("AND OLD.connection_id = head_connection",
              "AND OLD.connection_id <> head_connection"), True),
        ("0015 expiry obligation early allowed rejected",
         once("AND head_finished_at >= head_deadline",
              "AND head_finished_at >= head_closed_at"), True),
        # Connection rows and the retained flag.
        ("0015 retained mismatch at insert allowed rejected",
         once("OR NEW.retained IS DISTINCT FROM EXISTS (",
              "OR NEW.retained IS NOT DISTINCT FROM EXISTS ("),
         True),
        ("0015 retained false to true allowed rejected",
         once("OR OLD.retained IS DISTINCT FROM TRUE",
              "OR OLD.retained IS DISTINCT FROM FALSE"), True),
        ("0015 connection insert after confirm allowed "
         "rejected",
         nth("head_generation IS DISTINCT FROM 2",
             "head_generation IS DISTINCT FROM 3", 2), True),
        # The deferred validator.
        ("0015 validator zero backup allowed rejected",
         once("IF backup_total <> 1", "IF backup_total > 1"),
         True),
        ("0015 validator referenced connection outside set "
         "allowed rejected",
         once("AND NOT EXISTS (\n"
              "                        SELECT 1\n"
              "                        FROM "
              "app.account_closure_connections AS c",
              "AND EXISTS (\n"
              "                        SELECT 1\n"
              "                        FROM "
              "app.account_closure_connections AS c"), True),
        ("0015 validator connection owner mismatch allowed "
         "rejected",
         once("AND cc.owner_account_id <> NEW.account_id",
              "AND cc.owner_account_id = NEW.account_id"), True),
        ("0015 validator retained mismatch allowed rejected",
         once("AND c.retained IS DISTINCT FROM EXISTS (",
              "AND c.retained IS NOT DISTINCT FROM EXISTS ("),
         True),
        ("0015 validator pending task without pending "
         "allowed rejected",
         once("(h.task_kind = 'pending' AND pending_total = 0)",
              "(h.task_kind = 'pending' AND pending_total < 0)"),
         True),
        ("0015 validator finished outcome against failed "
         "inverted rejected",
         once("= (failed_total > 0))", "= (failed_total = 0))"),
         True),
        ("0015 validator minimum generation lowered rejected",
         once("2 + COALESCE(sum(CASE",
              "1 + COALESCE(sum(CASE"), True),
        ("0015 validator revoked mutations ungrouped rejected",
         once("count(DISTINCT connection_id)",
              "count(connection_id)"), True),
        ("0015 validator pending on revoked connection "
         "allowed rejected",
         once("AND marked.failed_kind\n"
              "                        = 'authorization_revoked'",
              "AND marked.failed_kind\n"
              "                        = 'deadline_expired'"), True),
        ("0015 validator transfer deletion early allowed "
         "rejected",
         once("AND EXTRACT(EPOCH FROM h.last_event_at)\n"
              "                    < EXTRACT(EPOCH FROM "
              "h.closed_at) + 604800)",
              "AND EXTRACT(EPOCH FROM h.last_event_at)\n"
              "                    < EXTRACT(EPOCH FROM "
              "h.closed_at))"), True),
        ("0015 validator ledger entry dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id = NEW.account_id"), True),
        ("0015 validator confirm generation widened rejected",
         once("(h.last_operation_kind = 'confirm_closure'\n"
              "                AND (h.generation <> 2",
              "(h.last_operation_kind = 'confirm_closure'\n"
              "                AND (h.generation <> 3"), True),
        ("0015 validator made immediate rejected",
         nth("    DEFERRABLE INITIALLY DEFERRED\n"
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_account_closure();",
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_account_closure();", 1), True),
        # DELETE on each table, forbidden columns and lexing.
        ("0015 head DELETE allowed rejected",
         nth("    IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();",
             "    IF TG_OP = 'DELETE' THEN\n"
             "        RETURN OLD;", 1), True),
        ("0015 obligation DELETE allowed rejected",
         nth("    IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();",
             "    IF TG_OP = 'DELETE' THEN\n"
             "        RETURN OLD;", 2), True),
        ("0015 connection DELETE allowed rejected",
         nth("    IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();",
             "    IF TG_OP = 'DELETE' THEN\n"
             "        RETURN OLD;", 3), True),
        ("0015 access token column rejected",
         add_column("access_token"), True),
        ("0015 address column rejected",
         add_column("email_address"), True),
        ("0015 password column rejected",
         add_column("password_hash"), True),
        ("0015 digest column rejected",
         add_column("digest"), True),
        ("0015 otp column rejected",
         add_column("otp_code"), True),
        ("0015 push token column rejected",
         add_column("push_token"), True),
        ("0015 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_closure FOREIGN KEY "
              "(space_id) REFERENCES "
              "app.account_closures (account_id);"
              "\n\nCOMMIT;"), True),
        ("0015 quoted mixed-case identifier rejected",
         once("    account_id uuid NOT NULL,\n"
              "    generation bigint NOT NULL,",
              '    "Account_Id" uuid NOT NULL,\n'
              "    generation bigint NOT NULL,"), True),
        ("0015 non-breaking space separator rejected",
         once("NEW.state_kind <> 'active'",
              "NEW.state_kind\u00a0<>\u00a0'active'"), True),
        ("0015 vertical tab separator rejected",
         once("NEW.state_kind <> 'active'",
              "NEW.state_kind\v<>\v'active'"), True),
        ("0015 Kelvin sign identifier lookalike rejected",
         once("    account_id uuid NOT NULL,\n"
              "    generation bigint NOT NULL,",
              "    account_id uuid NOT NULL,\n"
              "    \u212aey text,\n"
              "    generation bigint NOT NULL,"), True),
        ("0015 backup unique index hidden in nested block "
         "comment rejected",
         nested_comment_wrap(
             "CREATE UNIQUE INDEX "
             "uq_account_closure_obligations_backup",
             "WHERE item_kind = 'backup';"), True),
        ("0015 guard trigger hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TRIGGER trg_account_closures_guard",
             "EXECUTE FUNCTION app.guard_account_closures();"),
         True),
        ("0015 state matrix constraint hidden in nested "
         "block comment rejected",
         nested_comment_wrap(
             "    CONSTRAINT ck_account_closures_state_matrix "
             "CHECK ((",
             "    ) IS TRUE),"), True),
        ("0015 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence "
              "'vault_password'\n"
              "\nCOMMIT;"), False),
        ("0015 reformat-only accepted",
         once("CREATE TABLE app.account_closures (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_closures" (\n'
              '        "account_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0015 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0015 ")
    _assert_fixtures_mutated(sql, fixtures, "0015 ")
    return fixtures



EXPECTED_COLUMNS_0016 = {'account_vault_backup_pruned_marks': [('account_id', 'uuid', True),
                                       ('snapshot_id', 'uuid', True),
                                       ('sequence', 'bigint', True),
                                       ('marked_at',
                                        'timestamptz',
                                        True),
                                       ('operation_id', 'uuid', True)],
 'account_vault_backup_snapshots': [('account_id', 'uuid', True),
                                    ('snapshot_id', 'uuid', True),
                                    ('sequence', 'bigint', True),
                                    ('started_at', 'timestamptz', True),
                                    ('device_id', 'uuid', False),
                                    ('completed_at',
                                     'timestamptz',
                                     False),
                                    ('ciphertext_bytes',
                                     'bigint',
                                     False),
                                    ('format_version', 'bigint', False),
                                    ('failed_at', 'timestamptz', False),
                                    ('failure_cause', 'text', False),
                                    ('marked_at',
                                     'timestamptz',
                                     False)],
 'account_vault_backups': [('account_id', 'uuid', True),
                           ('generation', 'bigint', True),
                           ('created_at', 'timestamptz', True),
                           ('last_event_at', 'timestamptz', True),
                           ('state_kind', 'text', True),
                           ('state_since', 'timestamptz', False),
                           ('settings_mode', 'text', False),
                           ('settings_network', 'text', False),
                           ('destination_id', 'uuid', False),
                           ('destination_kind', 'text', False),
                           ('next_sequence', 'bigint', True),
                           ('pruned_through_sequence', 'bigint', True),
                           ('pin_snapshot_id', 'uuid', False),
                           ('pin_sequence', 'bigint', False),
                           ('pin_device_id', 'uuid', False),
                           ('pin_operation_id', 'uuid', False),
                           ('pin_started_at', 'timestamptz', False),
                           ('last_operation_id', 'uuid', True),
                           ('last_operation_kind', 'text', True),
                           ('last_operation_outcome', 'text', True),
                           ('last_operation_device_id', 'uuid', False),
                           ('last_operation_method', 'text', False),
                           ('last_operation_snapshot_id',
                            'uuid',
                            False),
                           ('last_operation_sequence', 'bigint', False),
                           ('last_operation_network', 'text', False),
                           ('last_operation_ciphertext_bytes',
                            'bigint',
                            False),
                           ('last_operation_format_version',
                            'bigint',
                            False),
                           ('last_operation_failure_cause',
                            'text',
                            False),
                           ('last_operation_cleanup_kind',
                            'text',
                            False),
                           ('last_operation_key_kind', 'text', False),
                           ('last_operation_app_max_format_version',
                            'bigint',
                            False)]}
EXPECTED_CONSTRAINTS_0016 = {'account_vault_backup_pruned_marks': ['pk_account_vault_backup_pruned_marks',
                                       'fk_account_vault_backup_pruned_marks_head',
                                       'ck_account_vault_backup_pruned_marks_ids_not_nil',
                                       'ck_account_vault_backup_pruned_marks_bounds',
                                       'ck_account_vault_backup_pruned_marks_whole_seconds'],
 'account_vault_backup_snapshots': ['pk_account_vault_backup_snapshots',
                                    'fk_account_vault_backup_snapshots_head',
                                    'ck_account_vault_backup_snapshots_ids_not_nil',
                                    'ck_account_vault_backup_snapshots_bounds',
                                    'ck_account_vault_backup_snapshots_closed_sets',
                                    'ck_account_vault_backup_snapshots_whole_seconds',
                                    'ck_account_vault_backup_snapshots_state_matrix'],
 'account_vault_backups': ['pk_account_vault_backups',
                           'fk_account_vault_backups_account',
                           'ck_account_vault_backups_ids_not_nil',
                           'ck_account_vault_backups_generation',
                           'ck_account_vault_backups_sequence_bounds',
                           'ck_account_vault_backups_closed_sets',
                           'ck_account_vault_backups_whole_seconds',
                           'ck_account_vault_backups_state_matrix',
                           'ck_account_vault_backups_pin_matrix',
                           'ck_account_vault_backups_operation_matrix']}
EXPECTED_HASHES_0016 = {'constraint:account_vault_backup_pruned_marks.ck_account_vault_backup_pruned_marks_bounds': '757a75f38cfd1842',
 'constraint:account_vault_backup_pruned_marks.ck_account_vault_backup_pruned_marks_ids_not_nil': 'f781afc4027ad06b',
 'constraint:account_vault_backup_pruned_marks.ck_account_vault_backup_pruned_marks_whole_seconds': '58992bd0c427e1e6',
 'constraint:account_vault_backup_pruned_marks.fk_account_vault_backup_pruned_marks_head': 'b75f28cfba9eec8e',
 'constraint:account_vault_backup_pruned_marks.pk_account_vault_backup_pruned_marks': '652f72c4badbdb35',
 'constraint:account_vault_backup_snapshots.ck_account_vault_backup_snapshots_bounds': '9ed059f2c60cf8b5',
 'constraint:account_vault_backup_snapshots.ck_account_vault_backup_snapshots_closed_sets': '3f95c12d4677f7ab',
 'constraint:account_vault_backup_snapshots.ck_account_vault_backup_snapshots_ids_not_nil': '310845e82b652c92',
 'constraint:account_vault_backup_snapshots.ck_account_vault_backup_snapshots_state_matrix': 'fde4fa5e0f1b1fe5',
 'constraint:account_vault_backup_snapshots.ck_account_vault_backup_snapshots_whole_seconds': 'bc35873bdf37856d',
 'constraint:account_vault_backup_snapshots.fk_account_vault_backup_snapshots_head': '89ac081e5f46e047',
 'constraint:account_vault_backup_snapshots.pk_account_vault_backup_snapshots': 'e3b7eff6013e275b',
 'constraint:account_vault_backups.ck_account_vault_backups_closed_sets': '4b601064f5c7c3c8',
 'constraint:account_vault_backups.ck_account_vault_backups_generation': '254c33f148d2b11c',
 'constraint:account_vault_backups.ck_account_vault_backups_ids_not_nil': 'a7a8f11a199ff5b6',
 'constraint:account_vault_backups.ck_account_vault_backups_operation_matrix': '2919dcd6b033a7ab',
 'constraint:account_vault_backups.ck_account_vault_backups_pin_matrix': '236df44d4bba16fc',
 'constraint:account_vault_backups.ck_account_vault_backups_sequence_bounds': 'ab027a6f0ed7c271',
 'constraint:account_vault_backups.ck_account_vault_backups_state_matrix': '0f659018d744a8d1',
 'constraint:account_vault_backups.ck_account_vault_backups_whole_seconds': '8298592238851202',
 'constraint:account_vault_backups.fk_account_vault_backups_account': '73756ed8a3c8c581',
 'constraint:account_vault_backups.pk_account_vault_backups': '632fc600db2137f7',
 'function-body:guard_account_vault_backup_pruned_marks': '552e470334ee858b',
 'function-body:guard_account_vault_backup_snapshots': '61735fedb402e500',
 'function-body:guard_account_vault_backups': '4140c48ce3e9b1e3',
 'function-body:validate_account_vault_backup': '14f497eb56a6b847',
 'function:guard_account_vault_backup_pruned_marks': '68a8032bfdfb0933',
 'function:guard_account_vault_backup_snapshots': '08d414c7b9fef08f',
 'function:guard_account_vault_backups': 'fb61eb2f43588b10',
 'function:validate_account_vault_backup': '60032a1aca7d97d9',
 'index:uq_account_vault_backup_snapshots_snapshot': 'd6e98493f371ea1c',
 'migration:normalized': 'd279ded1263aadd4',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_vault_backup_pruned_marks': '84531ed6fef6113c',
 'table:account_vault_backup_snapshots': '5d2aca682b9d9cde',
 'table:account_vault_backups': '1900ef0e0d224e98',
 'trigger:trg_account_vault_backup_pruned_marks_guard': 'ccb59abcf61851b7',
 'trigger:trg_account_vault_backup_pruned_marks_valid': '4dbbd0b1ddd0e61b',
 'trigger:trg_account_vault_backup_snapshots_guard': '52f8682f131ce6fb',
 'trigger:trg_account_vault_backup_snapshots_valid': '4e01404a1be7fe78',
 'trigger:trg_account_vault_backups_guard': 'a05c5a77ae080d88',
 'trigger:trg_account_vault_backups_valid': '8a29736d4cecf68e'}
EXPECTED_INDEXES_0016 = {'uq_account_vault_backup_snapshots_snapshot'}
EXPECTED_FUNCTIONS_0016 = ['guard_account_vault_backups',
 'guard_account_vault_backup_snapshots',
 'guard_account_vault_backup_pruned_marks',
 'validate_account_vault_backup']
EXPECTED_TRIGGERS_0016 = {'trg_account_vault_backup_pruned_marks_guard': (False,
                                                 'BEFORE INSERT OR '
                                                 'UPDATE OR DELETE',
                                                 'account_vault_backup_pruned_marks',
                                                 False,
                                                 'guard_account_vault_backup_pruned_marks'),
 'trg_account_vault_backup_pruned_marks_valid': (True,
                                                 'AFTER INSERT',
                                                 'account_vault_backup_pruned_marks',
                                                 True,
                                                 'validate_account_vault_backup'),
 'trg_account_vault_backup_snapshots_guard': (False,
                                              'BEFORE INSERT OR UPDATE '
                                              'OR DELETE',
                                              'account_vault_backup_snapshots',
                                              False,
                                              'guard_account_vault_backup_snapshots'),
 'trg_account_vault_backup_snapshots_valid': (True,
                                              'AFTER INSERT OR UPDATE '
                                              'OR DELETE',
                                              'account_vault_backup_snapshots',
                                              True,
                                              'validate_account_vault_backup'),
 'trg_account_vault_backups_guard': (False,
                                     'BEFORE INSERT OR UPDATE OR '
                                     'DELETE',
                                     'account_vault_backups',
                                     False,
                                     'guard_account_vault_backups'),
 'trg_account_vault_backups_valid': (True,
                                     'AFTER INSERT OR UPDATE',
                                     'account_vault_backups',
                                     True,
                                     'validate_account_vault_backup')}
EXPECTED_KINDS_0016 = ['begin',
 'table',
 'table',
 'table',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'trigger',
 'commit']
EXPECTED_TABLES_0016 = set(EXPECTED_COLUMNS_0016)
EXPECTED_RETURN_COUNTS_0016 = {'guard_account_vault_backup_pruned_marks': 1,
 'guard_account_vault_backup_snapshots': 2,
 'guard_account_vault_backups': 1,
 'validate_account_vault_backup': 1}

# Slice 0016 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the vault backup
# rows must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; the closed method and key-kind literals carrying one
# of those words are stripped with the string literals, and
# the prefixed and suffixed variants, plus the address,
# provider, content, credential, session, key-material and
# contact axes, are asserted separately as identifier
# fragments in validate_0016. The destination, device and
# snapshot axes are opaque identifiers, the ciphertext axis a
# byte size only, and no policy axis exists at all, so the
# bare fragments "key" and "ciphertext" are deliberately not
# scanned: last_operation_key_kind and ciphertext_bytes are
# legitimate axes, and only the compound key-material forms
# (key_material, master_key, wrapped_key, private_key,
# api_key) are forbidden.
FORBIDDEN_WORDS_0016 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence", "otp",
    "manifest",
]
MARKERS_0016 = [('VB-B1 genesis not configured',
  "NEW.state_kind <> 'not_configured'",
  1),
 ('VB-B1 genesis generation 1', 'NEW.generation <> 1', 1),
 ('VB-B1 genesis accounts share lock',
  'FROM app.accounts WHERE account_id = NEW.account_id FOR SHARE',
  1),
 ('VB-B1 genesis created equals account created',
  'NEW.created_at <> account_created_at',
  1),
 ('VB-B1/B5 create kind genesis and ledger exception',
  "NEW.last_operation_kind <> 'create'",
  2),
 ('VB-B2 CAS exactly +1', 'NEW.generation <> OLD.generation + 1', 1),
 ('VB-B2 operation identifier fresh',
  'NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_operation_id',
  1),
 ('VB-B2 destination immutable after first snapshot',
  'OLD.next_sequence > 1 AND (NEW.destination_id IS DISTINCT FROM '
  'OLD.destination_id',
  1),
 ('VB-B2 configure no-change exact',
  "NEW.last_operation_outcome = 'no_change'",
  1),
 ('VB-B2 disable from enabled only', "OLD.state_kind <> 'enabled'", 4),
 ('VB-B2 start no writing row', 'pre_state_ok := writing_total = 0', 1),
 ('VB-B2 start tracked ceiling escape',
  'present_total < 6 OR (complete_total = present_total AND '
  'complete_total >= 3)',
  1),
 ('VB-B2 start network allowed',
  "OLD.settings_network = 'wifi_only' AND NEW.last_operation_network = "
  "'wifi'",
  1),
 ('VB-B2 start next sequence advances',
  'NEW.next_sequence <> OLD.next_sequence + 1',
  1),
 ('VB-B2 complete format not downgraded',
  'NEW.last_operation_format_version >= highest_format',
  1),
 ('VB-B2 confirm oldest prune-pending',
  'oldest_prune_pending_sequence = NEW.last_operation_sequence',
  1),
 ('VB-B2 watermark exact prefix',
  'NEW.pruned_through_sequence IS DISTINCT FROM expected_watermark',
  1),
 ('VB-B2 begin restore no pin held',
  'OLD.pin_snapshot_id IS NOT NULL',
  1),
 ('VB-B2 begin restore format ceiling',
  'target_format <= NEW.last_operation_app_max_format_version',
  1),
 ('VB-B2 restore finish pin ceiling',
  'EXTRACT(EPOCH FROM OLD.pin_started_at) >= 2592000',
  1),
 ('VB-B2 observe time pin elapsed',
  'EXTRACT(EPOCH FROM OLD.pin_started_at) < 1',
  1),
 ('VB-B2 child share lock order',
  'ORDER BY sequence FOR SHARE; PERFORM 1 FROM '
  'app.account_vault_backup_pruned_marks WHERE account_id = '
  'OLD.account_id ORDER BY sequence FOR SHARE;',
  1),
 ('VB-B2 previous trace failure generic',
  'IF NOT trace_ok THEN PERFORM app.guard_fail(); END IF;',
  1),
 ('VB-B2 previous create trace empty',
  'trace_ok := present_total = 0 AND mark_total = 0',
  1),
 ('VB-B2 previous disable trace no writing',
  'trace_ok := writing_total = 0',
  1),
 ('VB-B2 previous start trace writing',
  'trace_target_device = OLD.last_operation_device_id',
  1),
 ('VB-B2 previous complete trace retention',
  'trace_mark_total = 0 OR complete_total BETWEEN 2 AND 5',
  1),
 ('VB-B2 previous confirm trace mark',
  "OLD.last_operation_cleanup_kind = 'pruned_snapshot_deletion' AND "
  'EXISTS ( SELECT 1 FROM app.account_vault_backup_pruned_marks',
  1),
 ('VB-B3 snapshot insert at start only',
  "head_kind IS DISTINCT FROM 'start'",
  1),
 ('VB-B3 snapshot prune update pin skipped',
  'OLD.sequence IS DISTINCT FROM head_pin_sequence',
  1),
 ('VB-B3 snapshot delete at confirm only',
  "head_kind IS DISTINCT FROM 'confirm_cleanup'",
  1),
 ('VB-B3 mark insert at complete only',
  "head_kind IS DISTINCT FROM 'complete'",
  1),
 ('VB-B3 mark insert-only', "IF TG_OP <> 'INSERT' THEN", 1),
 ('VB-B3 DELETE banned guards and validator branch',
  "TG_OP = 'DELETE'",
  3),
 ('VB-B5 validator ledger snapshot entry',
  'FROM app.account_operation_ledger_entries WHERE account_id = '
  'NEW.account_id AND operation_id = NEW.last_operation_id',
  1),
 ('VB-B5 validator ledger create excepted',
  "NEW.last_operation_kind <> 'create'",
  2),
 ('VB-B5 validator retention complete at least two',
  'complete_total < 2',
  1),
 ('VB-B5 validator complete ceiling five', 'complete_total > 5', 1),
 ('VB-B5 validator tracked ceiling six', 'present_total > 6', 1),
 ('VB-B5 validator floor missing sequences', '2 * missing_total', 1),
 ('VB-B5 validator floor generation', 'h.generation < floor_total', 1),
 ('VB-B5 validator skipped complete at most one',
  'skipped_total > 1',
  1),
 ('VB-B5 validator mark operation last complete',
  'm.operation_id = h.last_operation_id AND h.last_operation_kind <> '
  "'complete'",
  1),
 ('VB-B2 head primary key', 'PRIMARY KEY (account_id)', 1),
 ('VB-B3 snapshot primary key',
  'PRIMARY KEY (account_id, sequence)',
  2),
 ('VB-B3 snapshot identifier unique index',
  'ON app.account_vault_backup_snapshots (account_id, snapshot_id)',
  1),
 ('VB-B2 matrices demand true', 'CHECK ((', 4),
 ('VB-B2 matrices and guard shapes demand true total', 'IS TRUE', 23)]
BOUND_MARKERS_0016 = [
    ('pin ceiling 2592000 seconds', '2592000', 1),
    ('generation ceiling 1000000000',
     'generation BETWEEN 1 AND 1000000000', 1),
    ('next sequence ceiling 1000000001', '1000000001', 1),
    ('format version ceiling 4294967295', '4294967295', 3),
    ('clock future bound 60s',
     "clock_timestamp\\(\\) \\+ interval '60 seconds'", 6),
    ('clock backdating bound 300s',
     "clock_timestamp\\(\\) - interval '300 seconds'", 6),
    ('nil uuid literal',
     '00000000-0000-0000-0000-000000000000', 14),
    ('whole second floors', 'FLOOR\\(EXTRACT\\(EPOCH FROM', 9),
]


def validate_0016(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0016."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0016 no ALTER in slice 0016 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0016 ")
    check("after slice 0001" in lower,
          "0016 header states the slice dependency")
    _check_guard_markers(
        check, sql, "0016",
        ("VB-B1", "VB-B2", "VB-B3", "VB-B4", "VB-B5",
         "VB-B6"))

    check(kinds == EXPECTED_KINDS_0016,
          f"0016 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0016, "0016 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0016, EXPECTED_COLUMNS_0016,
        EXPECTED_CONSTRAINTS_0016, "0016 ",
        f"0016 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "base_generation",
                   "resulting_generation", "resulting_state",
                   "resulting_settings", "resulting_next_sequence",
                   "recorded_at", "policy",
                   "snapshot_state_kind"):
        check(absent not in scan,
              f"0016 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0016,
          "0016 one unique index exact "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0016,
        "0016 ", "0016 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0016", 38)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0016,
                    "0016 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 3,
          "0016 deferred: the three bundle-validator constraint "
          "triggers only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0016,
        EXPECTED_RETURN_COUNTS_0016, len(EXPECTED_TRIGGERS_0016),
        "0016 ", "0016 EXECUTE only as trigger EXECUTE FUNCTION",
        early_return_function=
            "guard_account_vault_backup_snapshots",
        early_return_marker="return old;",
        early_label_suffix=" beyond the frozen delete return")

    _check_markers(check, flat, MARKERS_0016, BOUND_MARKERS_0016,
                   "0016 ")
    head_body = strip_sql(function_bodies.get(
        "guard_account_vault_backups", ""), strip_strings=False)
    snapshot_body = strip_sql(function_bodies.get(
        "guard_account_vault_backup_snapshots", ""),
        strip_strings=False)
    mark_body = strip_sql(function_bodies.get(
        "guard_account_vault_backup_pruned_marks", ""),
        strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_account_vault_backup", ""),
        strip_strings=False)
    check(head_body.count("FROM app.accounts") == 1
          and head_body.count(
              "FROM app.account_vault_backup_snapshots") == 13
          and head_body.count(
              "FROM app.account_vault_backup_pruned_marks") == 7
          and "operation_ledger" not in head_body
          and snapshot_body.count(
              "FROM app.account_vault_backups") == 2
          and mark_body.count(
              "FROM app.account_vault_backups") == 1
          and mark_body.count(
              "FROM app.account_vault_backup_snapshots") == 1
          and "app.account_vault_backups" in validator_body
          and "app.account_vault_backup_snapshots"
              in validator_body
          and "app.account_vault_backup_pruned_marks"
              in validator_body
          and "app.account_operation_ledger_entries"
              in validator_body,
          "0016 VB-B2/B3 head guard reads accounts at genesis, "
          "the previous operation trace and the target "
          "pre-state snapshots then marks under share lock, "
          "child guards the head under share lock, validator "
          "all three tables plus the ledger")

    _check_references_and_instants(check, scan, "0016 ",
                                   expected_references=3)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0016, "0016 ")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "digest",
                     "password", "pii", "wipe", "evidence",
                     "grant", "otp", "manifest",
                     "address", "provider", "content",
                     "payload", "credential", "session",
                     "cookie", "seed", "mnemonic", "auth",
                     "bearer", "jwt", "salt", "nonce",
                     "endpoint", "url", "phone", "location",
                     "private", "label", "material", "blob",
                     "key_material", "master_key",
                     "wrapped_key", "private_key", "api_key"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0016 absent in code: identifier carrying "
              f"{fragment!r}")
    name_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "name" in token]
    check(all(token == "tg_table_name" for token in name_tokens)
          and len(name_tokens) == 1,
          "0016 name only inside the tg_table_name snapshot "
          f"discriminator (found {sorted(set(name_tokens))})")
    path_tokens = [
        token for token in re.findall(r"[a-z][a-z0-9_]*", scan)
        if "path" in token]
    check(all(token == "search_path" for token in path_tokens),
          "0016 path only inside search_path pins "
          f"(found {sorted(set(path_tokens))})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0016, EXPECTED_INDEXES_0016,
        EXPECTED_TRIGGERS_0016, EXPECTED_TABLES_0016,
        EXPECTED_FUNCTIONS_0016,
        "0016 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0016 identifiers fit the 63-byte PostgreSQL limit",
        "0016 ")
    _check_balance(check, bare, EXPECTED_FUNCTIONS_0016, "0016 ",
                   "0016 dollar-quote markers pair with "
                   "function bodies")
    return checker.checks, checker.failures


def mutation_fixtures_0016(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0016."""
    once = _fixture_once(sql, "0016 ")
    nth = _fixture_nth(sql, "0016 ")

    def add_column(column: str) -> str:
        return once(
            "    account_id uuid NOT NULL,\n"
            "    generation bigint NOT NULL,",
            "    account_id uuid NOT NULL,\n"
            f"    {column} text,\n"
            "    generation bigint NOT NULL,")

    def nested_comment_wrap(start_anchor: str,
                            end_anchor: str) -> str:
        """Wrap one object in ``/* /* */ <object> -- */``:
        PostgreSQL nests block comments, so the first */ only
        closes the inner comment, the object stays inside the
        outer comment (the -- ends nothing there) and the
        trailing */ closes it -- the object never exists."""
        assert start_anchor in sql, (
            f"0016 fixture anchor missing: {start_anchor[:60]}")
        start = sql.index(start_anchor)
        end = sql.index(end_anchor, start) + len(end_anchor)
        return (sql[:start] + "/* /* */\n" + sql[start:end]
                + "\n-- */" + sql[end:])

    fixtures = [
        # Genesis: every axis wrong.
        ("0016 genesis enabled allowed rejected",
         once("IF NEW.state_kind <> 'not_configured'",
              "IF NEW.state_kind <> 'enabled'"), True),
        ("0016 genesis generation 2 allowed rejected",
         once("OR NEW.generation <> 1",
              "OR NEW.generation <> 2"), True),
        ("0016 genesis next sequence 2 allowed rejected",
         once("OR NEW.next_sequence <> 1",
              "OR NEW.next_sequence <> 2"), True),
        ("0016 genesis configure kind allowed rejected",
         once("OR NEW.last_operation_kind <> 'create'",
              "OR NEW.last_operation_kind <> 'configure'"), True),
        ("0016 genesis created apart from event allowed "
         "rejected",
         once("OR NEW.created_at <> NEW.last_event_at",
              "OR NEW.created_at > NEW.last_event_at"), True),
        ("0016 genesis created apart from account allowed "
         "rejected",
         once("OR NEW.created_at <> account_created_at",
              "OR NEW.created_at > account_created_at"), True),
        ("0016 genesis account read without share lock "
         "rejected",
         once("        FROM app.accounts\n"
              "        WHERE account_id = NEW.account_id\n"
              "        FOR SHARE;",
              "        FROM app.accounts\n"
              "        WHERE account_id = NEW.account_id;"),
         True),
        ("0016 genesis future window widened rejected",
         nth("interval '60 seconds'", "interval '61 seconds'",
             1), True),
        ("0016 genesis backdating window widened rejected",
         nth("interval '300 seconds'", "interval '301 seconds'",
             1), True),
        # Head matrices and bounds.
        ("0016 generation ceiling widened rejected",
         once("generation BETWEEN 1 AND 1000000000",
              "generation BETWEEN 1 AND 1000000001"), True),
        ("0016 watermark at next sequence allowed rejected",
         once("AND pruned_through_sequence < next_sequence",
              "AND pruned_through_sequence <= next_sequence"),
         True),
        ("0016 unknown destination kind allowed rejected",
         once("'icloud_device_only'\n            ))",
              "'icloud_device_only', 'unknown'\n            ))"),
         True),
        ("0016 unknown network observation allowed rejected",
         once("OR last_operation_network IN ('wifi', 'cellular')",
              "OR last_operation_network IN "
              "('wifi', 'cellular', 'unknown')"), True),
        ("0016 unknown failure cause allowed rejected",
         once("'cancelled_by_disable', 'aborted_by_owner'",
              "'cancelled_by_disable', 'aborted_by_owner', "
              "'unknown'"), True),
        ("0016 no-change outcome beyond configure rejected",
         once("(last_operation_outcome = 'applied'\n"
              "            OR last_operation_kind = 'configure')",
              "(last_operation_outcome = 'applied'\n"
              "            OR last_operation_kind IN "
              "('configure', 'disable'))"), True),
        ("0016 pin operation relation inverted rejected",
         once("AND pin_operation_id <> last_operation_id",
              "AND pin_operation_id = last_operation_id"), True),
        ("0016 observe time device axis allowed rejected",
         once("AND num_nonnulls(\n"
              "                    last_operation_snapshot_id,\n"
              "                    last_operation_sequence\n"
              "                ) = 2",
              "AND num_nonnulls(\n"
              "                    last_operation_device_id,\n"
              "                    last_operation_snapshot_id,\n"
              "                    last_operation_sequence\n"
              "                ) = 3"), True),
        ("0016 snapshot writing with completion allowed "
         "rejected",
         once("        (device_id IS NOT NULL\n"
              "            AND num_nonnulls(\n"
              "                completed_at, ciphertext_bytes, "
              "format_version,\n"
              "                failed_at, failure_cause, "
              "marked_at\n"
              "            ) = 0)",
              "        (device_id IS NOT NULL\n"
              "            AND num_nonnulls(\n"
              "                ciphertext_bytes, format_version,\n"
              "                failed_at, failure_cause, "
              "marked_at\n"
              "            ) = 0)"), True),
        ("0016 mark sequence zero allowed rejected",
         once("        CHECK (sequence >= 1)",
              "        CHECK (sequence >= 0)"), True),
        ("0016 snapshot identifier duplicate allowed rejected",
         once("CREATE UNIQUE INDEX "
              "uq_account_vault_backup_snapshots_snapshot",
              "CREATE INDEX "
              "uq_account_vault_backup_snapshots_snapshot"),
         True),
        # CAS and the eleven transitions.
        ("0016 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0016 operation identifier reuse allowed rejected",
         once("OR NEW.last_operation_id\n"
              "                IS NOT DISTINCT FROM "
              "OLD.last_operation_id",
              "OR NEW.last_operation_id\n"
              "                IS DISTINCT FROM "
              "OLD.last_operation_id"), True),
        ("0016 event instant backwards allowed rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at > OLD.last_event_at"), True),
        ("0016 destination change after snapshot allowed "
         "rejected",
         once("OR (OLD.next_sequence > 1",
              "OR (OLD.next_sequence > 2"), True),
        ("0016 configure no-change outcome inverted rejected",
         once("= 'no_change'))", "= 'applied'))"), True),
        ("0016 configure state instant moved in enabled "
         "rejected",
         once("OR (OLD.state_kind = 'enabled'\n"
              "                    AND NEW.state_since\n"
              "                        IS DISTINCT FROM "
              "OLD.state_since)",
              "OR (OLD.state_kind = 'enabled'\n"
              "                    AND NEW.state_since\n"
              "                        IS DISTINCT FROM "
              "NEW.last_event_at)"), True),
        ("0016 disable from disabled allowed rejected",
         nth("IF OLD.state_kind <> 'enabled'",
             "IF OLD.state_kind <> 'disabled'", 1), True),
        ("0016 start with writing row allowed rejected",
         once("pre_state_ok := writing_total = 0",
              "pre_state_ok := writing_total >= 0"), True),
        ("0016 start tracked ceiling widened rejected",
         once("AND (present_total < 6",
              "AND (present_total < 7"), True),
        ("0016 start network policy widened rejected",
         once("AND NEW.last_operation_network = 'wifi')",
              "AND NEW.last_operation_network "
              "IN ('wifi', 'cellular'))"), True),
        ("0016 start snapshot identifier reuse allowed "
         "rejected",
         once("AND NEW.last_operation_snapshot_id\n"
              "                    IS DISTINCT FROM\n"
              "                        "
              "OLD.last_operation_snapshot_id;",
              "AND NEW.last_operation_snapshot_id\n"
              "                    IS NOT DISTINCT FROM\n"
              "                        "
              "OLD.last_operation_snapshot_id;"), True),
        ("0016 start next sequence step widened rejected",
         once("OR NEW.next_sequence <> OLD.next_sequence + 1",
              "OR NEW.next_sequence <> OLD.next_sequence + 2"),
         True),
        ("0016 complete format downgrade allowed rejected",
         once("OR NEW.last_operation_format_version\n"
              "                                >= highest_format",
              "OR NEW.last_operation_format_version\n"
              "                                >= 0"), True),
        ("0016 complete writing device mismatch allowed "
         "rejected",
         once("OR (target_device\n"
              "                            = "
              "NEW.last_operation_device_id",
              "OR (target_device\n"
              "                            IS DISTINCT FROM "
              "NEW.last_operation_device_id"), True),
        ("0016 phantom complete target complete allowed "
         "rejected",
         once("AND target_completed IS NULL\n"
              "                AND target_failed IS NULL\n"
              "                AND target_marked IS NULL\n"
              "                AND (NEW.last_operation_kind "
              "<> 'complete'",
              "AND target_failed IS NULL\n"
              "                AND target_marked IS NULL\n"
              "                AND (NEW.last_operation_kind "
              "<> 'complete'"), True),
        ("0016 confirm cleanup younger prune-pending allowed "
         "rejected",
         once("AND oldest_prune_pending_sequence\n"
              "                            = "
              "NEW.last_operation_sequence",
              "AND oldest_prune_pending_sequence\n"
              "                            <= "
              "NEW.last_operation_sequence"), True),
        ("0016 watermark advance inexact rejected",
         once("AND NEW.pruned_through_sequence\n"
              "                        IS DISTINCT FROM "
              "expected_watermark",
              "AND NEW.pruned_through_sequence\n"
              "                        IS DISTINCT FROM "
              "OLD.pruned_through_sequence"), True),
        ("0016 watermark moves at incomplete cleanup rejected",
         once("AND NEW.pruned_through_sequence\n"
              "                        <> "
              "OLD.pruned_through_sequence)\n"
              "                OR (NEW.last_operation_cleanup_kind",
              "AND NEW.pruned_through_sequence\n"
              "                        <= "
              "OLD.pruned_through_sequence)\n"
              "                OR (NEW.last_operation_cleanup_kind"),
         True),
        ("0016 begin restore with pin held allowed rejected",
         once("OR OLD.pin_snapshot_id IS NOT NULL",
              "OR OLD.pin_snapshot_id IS NULL"), True),
        ("0016 begin restore format above ceiling allowed "
         "rejected",
         once("AND target_format\n"
              "                    <= "
              "NEW.last_operation_app_max_format_version",
              "AND target_format\n"
              "                    >= "
              "NEW.last_operation_app_max_format_version"),
         True),
        ("0016 restore finish wrong pin device allowed "
         "rejected",
         once("OR OLD.pin_device_id\n"
              "                    IS DISTINCT FROM "
              "NEW.last_operation_device_id",
              "OR OLD.pin_device_id\n"
              "                    IS NOT DISTINCT FROM "
              "NEW.last_operation_device_id"), True),
        ("0016 restore finish expired pin ceiling widened "
         "rejected",
         once(">= 2592000", ">= 2592001"), True),
        ("0016 observe time unexpired pin allowed rejected",
         once("                    < 1\n"
              "                OR NEW.state_kind",
              "                    < 0\n"
              "                OR NEW.state_kind"), True),
        ("0016 create as update transition allowed rejected",
         once("        ELSE\n"
              "            PERFORM app.guard_fail();\n"
              "        END IF;\n"
              "    END IF;\n"
              "    RETURN NEW;",
              "        ELSIF NEW.last_operation_kind = 'create' "
              "THEN\n"
              "            NULL;\n"
              "        ELSE\n"
              "            PERFORM app.guard_fail();\n"
              "        END IF;\n"
              "    END IF;\n"
              "    RETURN NEW;"), True),
        # Previous operation trace.
        ("0016 previous trace gate inverted rejected",
         once("IF NOT trace_ok THEN",
              "IF trace_ok THEN"), True),
        ("0016 previous trace lock order marks first rejected",
         once("        PERFORM 1\n"
              "        FROM app.account_vault_backup_snapshots\n"
              "        WHERE account_id = OLD.account_id\n"
              "        ORDER BY sequence\n"
              "        FOR SHARE;\n"
              "        PERFORM 1\n"
              "        FROM "
              "app.account_vault_backup_pruned_marks\n"
              "        WHERE account_id = OLD.account_id\n"
              "        ORDER BY sequence\n"
              "        FOR SHARE;",
              "        PERFORM 1\n"
              "        FROM "
              "app.account_vault_backup_pruned_marks\n"
              "        WHERE account_id = OLD.account_id\n"
              "        ORDER BY sequence\n"
              "        FOR SHARE;\n"
              "        PERFORM 1\n"
              "        FROM app.account_vault_backup_snapshots\n"
              "        WHERE account_id = OLD.account_id\n"
              "        ORDER BY sequence\n"
              "        FOR SHARE;"), True),
        ("0016 previous create trace child allowed rejected",
         once("trace_ok := present_total = 0 AND mark_total = 0;",
              "trace_ok := present_total >= 0;"), True),
        ("0016 previous disable trace writing allowed rejected",
         once("trace_ok := writing_total = 0;",
              "trace_ok := writing_total >= 0;"), True),
        ("0016 previous start trace device mismatch rejected",
         once("AND trace_target_device\n"
              "                    = OLD.last_operation_device_id",
              "AND trace_target_device\n"
              "                    IS DISTINCT FROM "
              "OLD.last_operation_device_id"), True),
        ("0016 previous complete trace retention lowered "
         "rejected",
         once("OR complete_total BETWEEN 2 AND 5)",
              "OR complete_total BETWEEN 1 AND 5)"), True),
        ("0016 previous complete trace bad mark allowed "
         "rejected",
         once("AND trace_bad_total = 0",
              "AND trace_bad_total >= 0"), True),
        ("0016 previous fail trace cause mismatch rejected",
         once("AND trace_target_cause\n"
              "                    = "
              "OLD.last_operation_failure_cause",
              "AND trace_target_cause\n"
              "                    IS DISTINCT FROM "
              "OLD.last_operation_failure_cause"), True),
        ("0016 previous confirm trace entry present allowed "
         "rejected",
         once("trace_ok := trace_target_id IS NULL",
              "trace_ok := trace_target_id IS NOT NULL"), True),
        ("0016 previous restore trace target prune-pending "
         "allowed rejected",
         once("AND trace_target_completed IS NOT NULL\n"
              "                AND trace_target_marked IS NULL",
              "AND trace_target_completed IS NOT NULL"), True),
        # Child rows.
        ("0016 snapshot insert at complete allowed rejected",
         once("IF head_kind IS DISTINCT FROM 'start'",
              "IF head_kind IS DISTINCT FROM 'complete'"), True),
        ("0016 snapshot insert complete row allowed rejected",
         once("OR NEW.device_id IS NULL\n"
              "            OR num_nonnulls(\n"
              "                NEW.completed_at, "
              "NEW.ciphertext_bytes,",
              "OR num_nonnulls(\n"
              "                NEW.ciphertext_bytes,"), True),
        ("0016 snapshot insert window widened rejected",
         nth("interval '60 seconds'", "interval '61 seconds'",
             4), True),
        ("0016 snapshot update window widened rejected",
         nth("interval '60 seconds'", "interval '61 seconds'",
             5), True),
        ("0016 snapshot axis edit allowed rejected",
         once("OR NEW.sequence IS DISTINCT FROM OLD.sequence",
              "OR NEW.sequence = OLD.sequence"), True),
        ("0016 snapshot complete bytes mismatch allowed "
         "rejected",
         once("AND NEW.ciphertext_bytes = head_bytes",
              "AND NEW.ciphertext_bytes > head_bytes"), True),
        ("0016 snapshot prune pinned row allowed rejected",
         once("AND OLD.sequence\n"
              "                        IS DISTINCT FROM "
              "head_pin_sequence",
              "AND OLD.sequence\n"
              "                        IS NOT DISTINCT FROM "
              "head_pin_sequence"), True),
        ("0016 snapshot disable cause wrong rejected",
         once("AND NEW.failure_cause\n"
              "                        = 'cancelled_by_disable'",
              "AND NEW.failure_cause\n"
              "                        = 'aborted_by_owner'"),
         True),
        ("0016 snapshot fail cause mismatch allowed rejected",
         once("AND NEW.failure_cause = head_cause",
              "AND NEW.failure_cause IS DISTINCT FROM "
              "head_cause"), True),
        ("0016 snapshot delete at complete allowed rejected",
         once("IF head_kind IS DISTINCT FROM 'confirm_cleanup'",
              "IF head_kind IS DISTINCT FROM 'complete'"), True),
        ("0016 snapshot delete wrong phase allowed rejected",
         once("AND OLD.failed_at IS NOT NULL)",
              "AND OLD.completed_at IS NOT NULL)"), True),
        ("0016 mark insert at start allowed rejected",
         once("IF head_kind IS DISTINCT FROM 'complete'",
              "IF head_kind IS DISTINCT FROM 'start'"), True),
        ("0016 mark insert wrong operation allowed rejected",
         once("OR head_operation_id IS DISTINCT FROM "
              "NEW.operation_id",
              "OR head_operation_id IS NOT DISTINCT FROM "
              "NEW.operation_id"), True),
        ("0016 mark insert completed sequence allowed rejected",
         once("OR NEW.sequence >= head_sequence",
              "OR NEW.sequence > head_sequence"), True),
        ("0016 mark update allowed rejected",
         once("IF TG_OP <> 'INSERT' THEN",
              "IF TG_OP = 'DELETE' THEN"), True),
        # The deferred validator.
        ("0016 validator ledger create demanded rejected",
         once("IF NEW.last_operation_kind <> 'create'",
              "IF NEW.last_operation_kind = 'create'"), True),
        ("0016 validator ledger entry dropped rejected",
         once("AND operation_id = NEW.last_operation_id",
              "AND operation_id = NEW.account_id"), True),
        ("0016 validator tracked ceiling widened rejected",
         once("OR present_total > 6", "OR present_total > 7"),
         True),
        ("0016 validator complete ceiling widened rejected",
         once("OR complete_total > 5", "OR complete_total > 6"),
         True),
        ("0016 validator two writing rows allowed rejected",
         once("OR writing_total > 1", "OR writing_total > 2"),
         True),
        ("0016 validator entry at watermark allowed rejected",
         once("AND (s.sequence <= h.pruned_through_sequence",
              "AND (s.sequence < h.pruned_through_sequence"),
         True),
        ("0016 validator format downgrade allowed rejected",
         once("AND a.format_version > b.format_version",
              "AND a.format_version < b.format_version"), True),
        ("0016 validator pin on prune-pending allowed rejected",
         once("AND s.completed_at IS NOT NULL\n"
              "                AND s.marked_at IS NULL\n"
              "                AND h.pin_started_at "
              ">= s.completed_at",
              "AND s.completed_at IS NOT NULL\n"
              "                AND h.pin_started_at "
              ">= s.completed_at"), True),
        ("0016 validator mark without retained row match "
         "rejected",
         once("OR s.marked_at <> m.marked_at",
              "OR s.marked_at = m.marked_at"), True),
        ("0016 validator prune-pending without mark allowed "
         "rejected",
         nth("AND NOT EXISTS (\n"
             "                    SELECT 1\n"
             "                    FROM "
             "app.account_vault_backup_pruned_marks",
             "AND EXISTS (\n"
             "                    SELECT 1\n"
             "                    FROM "
             "app.account_vault_backup_pruned_marks", 1),
         True),
        ("0016 validator complete pruned set inexact rejected",
         once("AND s.sequence\n"
              "                                < "
              "h.last_operation_sequence",
              "AND s.sequence\n"
              "                                <= "
              "h.last_operation_sequence"), True),
        ("0016 validator retention floor lowered rejected",
         once("AND complete_total < 2",
              "AND complete_total < 1"), True),
        ("0016 validator skipped complete two allowed rejected",
         once("IF skipped_total > 1 THEN",
              "IF skipped_total > 2 THEN"), True),
        ("0016 validator floor missing sequences lowered "
         "rejected",
         once("+ 2 * missing_total;", "+ missing_total;"),
         True),
        ("0016 validator floor configure no-change dropped "
         "rejected",
         once("        floor_total := floor_total + 1;\n"
              "    END IF;\n"
              "    floor_total := floor_total + (CASE",
              "        floor_total := floor_total + 0;\n"
              "    END IF;\n"
              "    floor_total := floor_total + (CASE"), True),
        ("0016 validator floor restore cycle lowered rejected",
         once("            THEN 3\n"
              "        WHEN h.pin_snapshot_id IS NOT NULL THEN 1",
              "            THEN 2\n"
              "        WHEN h.pin_snapshot_id IS NOT NULL THEN 1"),
         True),
        ("0016 validator floor generation lowered rejected",
         once("IF h.generation < floor_total THEN",
              "IF h.generation < floor_total - 1 THEN"), True),
        ("0016 validator made immediate rejected",
         nth("    DEFERRABLE INITIALLY DEFERRED\n"
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_account_vault_backup();",
             "    FOR EACH ROW\n"
             "    EXECUTE FUNCTION "
             "app.validate_account_vault_backup();", 1), True),
        # DELETE, forbidden columns and lexing.
        ("0016 head DELETE allowed rejected",
         nth("    IF TG_OP = 'DELETE' THEN\n"
             "        PERFORM app.guard_fail();",
             "    IF TG_OP = 'DELETE' THEN\n"
             "        RETURN OLD;", 1), True),
        ("0016 mark DELETE allowed rejected",
         once("    IF TG_OP <> 'INSERT' THEN\n"
              "        PERFORM app.guard_fail();\n"
              "    END IF;",
              "    IF TG_OP = 'UPDATE' THEN\n"
              "        PERFORM app.guard_fail();\n"
              "    END IF;"), True),
        ("0016 secret column rejected",
         add_column("vault_secret"), True),
        ("0016 plaintext column rejected",
         add_column("plaintext"), True),
        ("0016 token column rejected",
         add_column("access_token"), True),
        ("0016 address column rejected",
         add_column("email_address"), True),
        ("0016 digest column rejected",
         add_column("digest"), True),
        ("0016 manifest column rejected",
         add_column("manifest"), True),
        ("0016 path column rejected",
         add_column("provider_path"), True),
        ("0016 provider endpoint column rejected",
         add_column("provider_endpoint"), True),
        ("0016 destination url column rejected",
         add_column("destination_url"), True),
        ("0016 content payload column rejected",
         add_column("content_payload"), True),
        ("0016 session cookie column rejected",
         add_column("session_cookie"), True),
        ("0016 mnemonic seed column rejected",
         add_column("mnemonic_seed"), True),
        ("0016 key material column rejected",
         add_column("key_material"), True),
        ("0016 master key column rejected",
         add_column("master_key"), True),
        ("0016 default value rejected",
         once("    generation bigint NOT NULL,",
              "    generation bigint NOT NULL DEFAULT 1,"),
         True),
        ("0016 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_vault_backup FOREIGN KEY "
              "(space_id) REFERENCES "
              "app.account_vault_backups (account_id);"
              "\n\nCOMMIT;"), True),
        ("0016 security definer rejected",
         once("    LANGUAGE plpgsql\n"
              "    SET search_path = ''\n"
              "AS $$\n"
              "DECLARE\n"
              "    account_created_at timestamptz;",
              "    LANGUAGE plpgsql\n"
              "    SECURITY DEFINER\n"
              "    SET search_path = ''\n"
              "AS $$\n"
              "DECLARE\n"
              "    account_created_at timestamptz;"), True),
        ("0016 dynamic execute rejected",
         once("    RETURN NEW;\n"
              "END;\n"
              "$$;\n"
              "\n"
              "CREATE TRIGGER trg_account_vault_backups_guard",
              "    EXECUTE 'SELECT 1';\n"
              "    RETURN NEW;\n"
              "END;\n"
              "$$;\n"
              "\n"
              "CREATE TRIGGER trg_account_vault_backups_guard"),
         True),
        ("0016 cascade delete rejected",
         nth("ON DELETE RESTRICT ON UPDATE NO ACTION",
             "ON DELETE CASCADE ON UPDATE NO ACTION", 1), True),
        ("0016 quoted mixed-case identifier rejected",
         once("    account_id uuid NOT NULL,\n"
              "    generation bigint NOT NULL,",
              '    "Account_Id" uuid NOT NULL,\n'
              "    generation bigint NOT NULL,"), True),
        ("0016 non-breaking space separator rejected",
         once("NEW.state_kind <> 'not_configured'",
              "NEW.state_kind\u00a0<>\u00a0'not_configured'"),
         True),
        ("0016 Kelvin sign identifier lookalike rejected",
         once("    account_id uuid NOT NULL,\n"
              "    generation bigint NOT NULL,",
              "    account_id uuid NOT NULL,\n"
              "    \u212aey text,\n"
              "    generation bigint NOT NULL,"), True),
        ("0016 snapshot unique index hidden in nested block "
         "comment rejected",
         nested_comment_wrap(
             "CREATE UNIQUE INDEX "
             "uq_account_vault_backup_snapshots_snapshot",
             "(account_id, snapshot_id);"), True),
        ("0016 guard trigger hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TRIGGER trg_account_vault_backups_guard",
             "EXECUTE FUNCTION "
             "app.guard_account_vault_backups();"), True),
        ("0016 state matrix constraint hidden in nested "
         "block comment rejected",
         nested_comment_wrap(
             "    CONSTRAINT ck_account_vault_backups_state_matrix"
             " CHECK ((",
             "    ) IS TRUE),"), True),
        ("0016 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence "
              "manifest 'vault_password'\n"
              "\nCOMMIT;"), False),
        ("0016 reformat-only accepted",
         once("CREATE TABLE app.account_vault_backups (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_vault_backups" (\n'
              '        "account_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0016 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(sql, "0016 ")
    _assert_fixtures_mutated(sql, fixtures, "0016 ")
    return fixtures


EXPECTED_COLUMNS_0017 = {'space_lifecycles': [('space_id', 'uuid', True),
                      ('owner_account_id', 'uuid', True),
                      ('member_account_id', 'uuid', False),
                      ('delete_mode', 'text', True),
                      ('phase_kind', 'text', True),
                      ('delete_cause', 'text', False),
                      ('delete_requester', 'text', False),
                      ('recovery_requested_at', 'timestamptz', False),
                      ('recovery_deadline', 'timestamptz', False),
                      ('recovery_member_present', 'boolean', False),
                      ('provider_progress_total_bytes',
                       'numeric',
                       False),
                      ('provider_progress_deleted_bytes',
                       'numeric',
                       False),
                      ('provider_definitive_failure', 'boolean', False),
                      ('deleted_at', 'timestamptz', False),
                      ('transfer_id', 'uuid', False),
                      ('transfer_to_member_account_id', 'uuid', False),
                      ('transfer_requested_at', 'timestamptz', False),
                      ('transfer_origin', 'text', False),
                      ('copy_started_at', 'timestamptz', False),
                      ('closure_deadline', 'timestamptz', False),
                      ('required_copy_total_bytes', 'numeric', False),
                      ('security_lock', 'boolean', True),
                      ('cloud_quota_policy_lock', 'boolean', True),
                      ('over_limit_since', 'timestamptz', False),
                      ('over_limit_resolve_by', 'timestamptz', False),
                      ('over_limit_overdue_noted', 'boolean', False),
                      ('expired_awaiting_extension', 'boolean', True),
                      ('epoch', 'bigint', True),
                      ('policy_version', 'bigint', True),
                      ('generation', 'bigint', True),
                      ('last_event_at', 'timestamptz', True),
                      ('pending_source_transfer_id', 'uuid', False),
                      ('pending_source_former_owner_account_id',
                       'uuid',
                       False),
                      ('pending_source_failure_noted',
                       'boolean',
                       False),
                      ('last_source_deletion_confirmed_transfer_id',
                       'uuid',
                       False),
                      ('provider_failure_kind', 'text', False),
                      ('retained_copy_transfer_id', 'uuid', False),
                      ('retained_copy_former_owner_account_id',
                       'uuid',
                       False),
                      ('retained_copy_until', 'timestamptz', False),
                      ('retained_source_transfer_id', 'uuid', False),
                      ('retained_source_former_owner_account_id',
                       'uuid',
                       False),
                      ('retained_source_until', 'timestamptz', False),
                      ('retained_provider_former_owner_account_id',
                       'uuid',
                       False),
                      ('retained_provider_until', 'timestamptz', False),
                      ('last_operation_id', 'uuid', False),
                      ('last_operation_kind', 'text', False),
                      ('last_operation_actor_account_id',
                       'uuid',
                       False),
                      ('last_operation_outcome', 'text', False),
                      ('last_operation_resulting_policy_version',
                       'bigint',
                       False),
                      ('last_param_transfer_id', 'uuid', False),
                      ('last_param_member_account_id', 'uuid', False),
                      ('last_param_delete_mode', 'text', False),
                      ('last_param_new_deadline', 'timestamptz', False),
                      ('last_param_expiry_deadline',
                       'timestamptz',
                       False),
                      ('last_param_expiry_behavior', 'text', False),
                      ('last_param_cloud_policy_state', 'text', False),
                      ('last_param_readiness_available_bytes',
                       'numeric',
                       False),
                      ('last_param_readiness_required_bytes',
                       'numeric',
                       False),
                      ('last_param_commit_total_bytes',
                       'numeric',
                       False),
                      ('last_param_commit_used_after_bytes',
                       'numeric',
                       False),
                      ('last_param_commit_limit_bytes',
                       'numeric',
                       False),
                      ('last_param_commit_owned_spaces_before',
                       'bigint',
                       False),
                      ('last_param_commit_max_owned_spaces',
                       'bigint',
                       False),
                      ('last_param_within_owned_spaces',
                       'bigint',
                       False),
                      ('last_param_within_max_owned_spaces',
                       'bigint',
                       False),
                      ('last_param_within_used_bytes',
                       'numeric',
                       False),
                      ('last_param_within_limit_bytes',
                       'numeric',
                       False)]}
EXPECTED_CONSTRAINTS_0017 = {'space_lifecycles': ['pk_space_lifecycles',
                      'fk_space_lifecycles_space',
                      'fk_space_lifecycles_space_owner',
                      'fk_space_lifecycles_member',
                      'fk_space_lifecycles_transfer_recipient',
                      'fk_space_lifecycles_pending_source_former',
                      'fk_space_lifecycles_retained_copy_former',
                      'fk_space_lifecycles_retained_source_former',
                      'fk_space_lifecycles_retained_provider_former',
                      'fk_space_lifecycles_last_actor',
                      'fk_space_lifecycles_last_param_member',
                      'ck_space_lifecycles_ids_not_nil',
                      'ck_space_lifecycles_bounds',
                      'ck_space_lifecycles_numeric_u64',
                      'ck_space_lifecycles_whole_seconds',
                      'ck_space_lifecycles_closed_sets',
                      'ck_space_lifecycles_phase_matrix',
                      'ck_space_lifecycles_conditions',
                      'ck_space_lifecycles_generation',
                      'ck_space_lifecycles_last_operation_matrix',
                      'ck_space_lifecycles_last_operation_feasible']}
EXPECTED_HASHES_0017 = {'constraint:space_lifecycles.ck_space_lifecycles_bounds': 'e5d0e357954b1b25',
 'constraint:space_lifecycles.ck_space_lifecycles_closed_sets': '4a3d41316bf018d9',
 'constraint:space_lifecycles.ck_space_lifecycles_conditions': '5a22dac22ece5e1c',
 'constraint:space_lifecycles.ck_space_lifecycles_generation': 'f6e41bc973ae478c',
 'constraint:space_lifecycles.ck_space_lifecycles_ids_not_nil': 'a2541609abb2092b',
 'constraint:space_lifecycles.ck_space_lifecycles_last_operation_feasible': '9cf754d766e55f16',
 'constraint:space_lifecycles.ck_space_lifecycles_last_operation_matrix': '75da991329736fb9',
 'constraint:space_lifecycles.ck_space_lifecycles_numeric_u64': '9df33856b1d96934',
 'constraint:space_lifecycles.ck_space_lifecycles_phase_matrix': 'd7dd9da45357a1a1',
 'constraint:space_lifecycles.ck_space_lifecycles_whole_seconds': '577c90bd2f8df49f',
 'constraint:space_lifecycles.fk_space_lifecycles_last_actor': '28f38f17ad3c1552',
 'constraint:space_lifecycles.fk_space_lifecycles_last_param_member': 'a602a9e7d40b345d',
 'constraint:space_lifecycles.fk_space_lifecycles_member': 'ac91e7f37a6edf56',
 'constraint:space_lifecycles.fk_space_lifecycles_pending_source_former': 'ed14401a9dabc1a6',
 'constraint:space_lifecycles.fk_space_lifecycles_retained_copy_former': '7882cfb4e4afd4fb',
 'constraint:space_lifecycles.fk_space_lifecycles_retained_provider_former': 'b646f05f7b9aef2c',
 'constraint:space_lifecycles.fk_space_lifecycles_retained_source_former': '3680a17f91af2feb',
 'constraint:space_lifecycles.fk_space_lifecycles_space': 'be34b16e6c152826',
 'constraint:space_lifecycles.fk_space_lifecycles_space_owner': '33b0f014095a8f35',
 'constraint:space_lifecycles.fk_space_lifecycles_transfer_recipient': '650a455050708514',
 'constraint:space_lifecycles.pk_space_lifecycles': '36c08c5002c5b220',
 'function-body:guard_space_lifecycles': '98e9d2b2139acedb',
 'function-body:validate_space_lifecycle': '96560525628c9da5',
 'function:guard_space_lifecycles': 'b0a8630a3981104b',
 'function:validate_space_lifecycle': '3ab54b6ababb2bf7',
 'migration:normalized': 'e2c0128999e91e13',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:space_lifecycles': 'e8ffe6f8af4ff7c8',
 'trigger:trg_space_lifecycles_guard': '57cdc5a2fce14154',
 'trigger:trg_space_lifecycles_valid': 'ea91478cd4c98d8e'}

EXPECTED_TABLES_0017 = set(EXPECTED_COLUMNS_0017)
EXPECTED_INDEXES_0017 = set()
EXPECTED_FUNCTIONS_0017 = ['guard_space_lifecycles',
                           'validate_space_lifecycle']
EXPECTED_TRIGGERS_0017 = {
    'trg_space_lifecycles_guard': (
        False, 'BEFORE INSERT OR UPDATE OR DELETE',
        'space_lifecycles', False,
        'guard_space_lifecycles'),
    'trg_space_lifecycles_valid': (
        True, 'AFTER INSERT OR UPDATE',
        'space_lifecycles', True,
        'validate_space_lifecycle')}
EXPECTED_KINDS_0017 = ['begin',
 'table',
 'function',
 'trigger',
 'function',
 'trigger',
 'commit']
EXPECTED_RETURN_COUNTS_0017 = {
    'guard_space_lifecycles': 1,
    'validate_space_lifecycle': 1,
}

# Slice 0017 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the lifecycle
# row must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; validate_0017 additionally rejects every identifier
# carrying those fragments and the wider fragment set. The
# provider and policy fragments are the recorded domain axes
# (progress sizes, the definitive flag, the failure kind, the
# retained provider obligation, the policy version and the
# cloud policy fingerprint state), asserted as exact token
# sets in validate_0017 instead of banned.
FORBIDDEN_WORDS_0017 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "digest", "pii", "path", "wipe", "evidence",
    "verification", "otp", "manifest",
]
MARKERS_0017 = [
    ("LC-B1 genesis generation 0",
     "NEW.generation = 0", 1),
    ("LC-B1 genesis event equals spaces created instant",
     "NEW.last_event_at = space_created_at", 1),
    ("LC-B1/B2/B3/B4 spaces read under share lock twice",
     "FROM app.spaces WHERE space_id = NEW.space_id "
     "FOR SHARE", 2),
    ("LC-B2 CAS exactly +1",
     "NEW.generation = OLD.generation + 1", 1),
    ("LC-B2 operation identifier fresh",
     "NEW.last_operation_id IS DISTINCT FROM "
     "OLD.last_operation_id", 1),
    ("LC-B2 resulting policy is the new policy",
     "NEW.last_operation_resulting_policy_version "
     "= NEW.policy_version", 1),
    ("LC-B1/B2 owner exact against spaces row twice",
     "NEW.owner_account_id = space_owner", 2),
    ("LC-B1/B2 epoch exact against spaces row twice",
     "NEW.epoch = space_epoch", 2),
    ("LC-B1/B2 policy exact against spaces row twice",
     "NEW.policy_version = space_policy_version", 2),
    ("LC-B2/B3/B4 policy plus one shapes",
     "NEW.policy_version = OLD.policy_version + 1", 22),
    ("LC-B2/B3/B4 policy relation mentions",
     "NEW.policy_version = OLD.policy_version", 37),
    ("LC-B2 epoch plus one recover commit departed",
     "NEW.epoch = OLD.epoch + 1", 3),
    ("LC-B2/B3/B4 epoch relation mentions",
     "NEW.epoch = OLD.epoch", 20),
    ("LC-B2/B3 DELETE banned", "TG_OP = 'DELETE'", 1),
    ("LC-B3 last operation exact group",
     "last_operation_exact", 4),
    ("LC-B3/B4 state exact group", "state_exact", 4),
    ("LC-B2/B3 conditions exact group",
     "conditions_exact", 16),
    ("LC-B2/B3 obligations exact group",
     "obligations_exact", 19),
    ("LC-B3 observation strictly later event",
     "NEW.last_event_at > OLD.last_event_at", 1),
    ("LC-B2/B3 event never backwards",
     "NEW.last_event_at >= OLD.last_event_at", 2),
    ("LC-B4 fence spaces updated at or after event",
     "space_updated_at >= NEW.last_event_at", 1),
    ("LC-B5 ledger entry for a recorded last operation",
     "FROM app.space_operation_ledger_entries "
     "WHERE space_id = NEW.space_id "
     "AND operation_id = NEW.last_operation_id", 1),
    ("LC-B2 primary key space", "PRIMARY KEY (space_id)", 1),
    ("LC-B2 composite space owner foreign key deferred",
     "FOREIGN KEY (space_id, owner_account_id) "
     "REFERENCES app.spaces (space_id, owner_account_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION "
     "DEFERRABLE INITIALLY DEFERRED", 1),
    ("LC-B2 closed operation kind head",
     "'request_delete', 'recover', 'request_transfer'", 1),
    ("LC-B2 progress deleted at or under total",
     "provider_progress_deleted_bytes "
     "<= provider_progress_total_bytes", 1),
    ("LC-B2 retained copy until bound",
     "retained_copy_until <= last_event_at "
     "+ interval '604800 seconds'", 1),
    ("LC-B2 retained provider until bound",
     "retained_provider_until <= last_event_at "
     "+ interval '2592000 seconds'", 1),
    ("LC-B2 recovery deadline exact twice",
     "NEW.recovery_deadline = NEW.last_event_at "
     "+ interval '86400 seconds'", 2),
    ("LC-B2 closure deadline exact",
     "NEW.closure_deadline = NEW.last_event_at "
     "+ interval '604800 seconds'", 1),
    ("LC-B2 retained provider until exact",
     "NEW.retained_provider_until = NEW.last_event_at "
     "+ interval '2592000 seconds'", 1),
    ("LC-B3 timeout retained provider until greatest",
     "GREATEST( OLD.retained_copy_until, "
     "OLD.transfer_requested_at "
     "+ interval '2592000 seconds' )", 1),
]
BOUND_MARKERS_0017 = [
    ("generation range 0..1000000000",
     r"generation BETWEEN 0 AND 1000000000", 1),
    ("epoch range 1..4294967295",
     r"epoch BETWEEN 1 AND 4294967295", 1),
    ("policy ranges 1..1000000000 twice",
     r"policy_version BETWEEN 1 AND 1000000000", 2),
    ("owned count ranges 0..4294967295 four times",
     r"BETWEEN 0 AND 4294967295", 4),
    ("u64 ceiling on ten numeric axes",
     r"18446744073709551615", 10),
    ("numeric infinity bound on ten axes",
     r"'Infinity'::numeric", 10),
    ("trunc integer check on ten axes", r"trunc\(", 10),
    ("clock future bound 60s four points",
     r"clock_timestamp\(\) \+ interval '60 seconds'", 4),
    ("clock backdating bound 300s four points",
     r"clock_timestamp\(\) - interval '300 seconds'", 4),
    ("nil uuid literal",
     r"00000000-0000-0000-0000-000000000000", 17),
    ("whole second floor on fourteen instants",
     r"FLOOR\(EXTRACT", 14),
    ("finite instant upper bound fourteen times",
     r"'infinity'::timestamptz", 14),
    ("finite instant lower bound fourteen times",
     r"'-infinity'::timestamptz", 14),
    ("recovery hold 86400 seconds", r"86400", 3),
    ("closure and over-limit 604800 seconds",
     r"604800", 7),
    ("retained provider 2592000 seconds", r"2592000", 3),
    ("null-safe check wrapper ten constraints",
     r"IS TRUE", 10),
    ("null-safe guard shape wrapper",
     r"IS NOT TRUE", 24),
    ("all-or-none groups", r"num_nonnulls\(", 79),
]


def validate_0017(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0017."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified

    def tokens_containing(fragment: str) -> list[str]:
        return sorted({
            token
            for token in re.findall(r"[a-z][a-z0-9_]*", scan)
            if fragment in token})

    check(not alters,
          f"0017 no ALTER in slice 0017 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0017 ")
    check("after slice 0001" in lower,
          "0017 header states the slice dependency")
    _check_guard_markers(
        check, sql, "0017",
        ("LC-B1", "LC-B2", "LC-B3", "LC-B4", "LC-B5",
         "LC-B6"))

    check(kinds == EXPECTED_KINDS_0017,
          f"0017 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0017, "0017 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0017, EXPECTED_COLUMNS_0017,
        EXPECTED_CONSTRAINTS_0017, "0017 ",
        f"0017 table set exact (found {sorted(tables)})")
    column_names = [name for name, _type, _nn
                    in EXPECTED_COLUMNS_0017["space_lifecycles"]]
    check(len(column_names) == 67,
          "0017 exactly sixty-seven columns")
    for absent in ("updated_at", "created_at",
                   "effective_status", "state_version",
                   "membership_version", "manifest_version",
                   "transfer_from_owner", "recorded_at",
                   "resulting_generation", "base_generation"):
        check(absent not in column_names,
              f"0017 has no {absent} column")
    for absent in ("effective_status", "state_version",
                   "membership_version", "manifest_version",
                   "transfer_from_owner", "recorded_at",
                   "resulting_generation", "base_generation"):
        check(absent not in scan,
              f"0017 has no {absent} axis in code")
    created_tokens = tokens_containing("created_at")
    check(created_tokens == ["created_at", "space_created_at"],
          "0017 created_at only the spaces genesis read "
          f"(found {created_tokens})")
    updated_tokens = tokens_containing("updated_at")
    check(updated_tokens == ["space_updated_at", "updated_at"],
          "0017 updated_at only the spaces fence read "
          f"(found {updated_tokens})")

    check(set(indexes) == EXPECTED_INDEXES_0017,
          "0017 primary key only, no secondary index "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0017,
        "0017 ", "0017 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0017", 28)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0017,
                    "0017 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0017 deferred: composite space owner foreign key "
          "plus bundle-validator constraint trigger only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0017,
        EXPECTED_RETURN_COUNTS_0017, len(EXPECTED_TRIGGERS_0017),
        "0017 ", "0017 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0017, BOUND_MARKERS_0017,
                   "0017 ")
    guard_body = strip_sql(function_bodies.get(
        "guard_space_lifecycles", ""), strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_space_lifecycle", ""), strip_strings=False)
    check(flat.count("FOR SHARE") == 2
          and flat.count("FROM app.spaces") == 2
          and "FROM app.spaces" in guard_body
          and "space_operation_ledger_entries"
          not in guard_body
          and "app.space_operation_ledger_entries"
          in validator_body
          and "FROM app.spaces" not in validator_body
          and "FROM app.accounts" not in flat,
          "0017 LC-B1/B2 guard reads only the spaces row at "
          "genesis and every update under share lock, "
          "validator only the space operation ledger")

    _check_references_and_instants(check, scan, "0017 ",
                                   expected_references=10)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0017, "0017 ")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "digest",
                     "password", "pii", "wipe", "evidence",
                     "grant", "otp", "manifest", "address",
                     "content", "payload", "credential",
                     "session", "cookie", "seed", "mnemonic",
                     "auth", "bearer", "jwt", "salt", "nonce",
                     "endpoint", "url", "phone", "location",
                     "private", "label", "material", "blob",
                     "key_material", "master_key",
                     "wrapped_key", "private_key", "api_key",
                     "verification", "name"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0017 absent in code: identifier carrying "
              f"{fragment!r}")
    provider_tokens = tokens_containing("provider")
    check(provider_tokens == [
        "fk_space_lifecycles_retained_provider_former",
        "provider_definitive_failure",
        "provider_failure_kind",
        "provider_progress_deleted_bytes",
        "provider_progress_total_bytes",
        "retained_provider_exact",
        "retained_provider_former_owner_account_id",
        "retained_provider_until"],
        "0017 provider only the recorded domain axes "
        f"(found {provider_tokens})")
    policy_tokens = tokens_containing("policy")
    check(policy_tokens == [
        "cloud_quota_policy_lock",
        "last_operation_resulting_policy_version",
        "last_param_cloud_policy_state",
        "policy_version",
        "space_policy_version"],
        "0017 policy only the recorded domain axes "
        f"(found {policy_tokens})")
    path_tokens = tokens_containing("path")
    check(all(token == "search_path" for token in path_tokens),
          "0017 path only inside search_path pins "
          f"(found {path_tokens})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0017, EXPECTED_INDEXES_0017,
        EXPECTED_TRIGGERS_0017, EXPECTED_TABLES_0017,
        EXPECTED_FUNCTIONS_0017,
        "0017 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0017 identifiers fit the 63-byte PostgreSQL limit",
        "0017 ")
    _check_balance(check, bare, EXPECTED_FUNCTIONS_0017, "0017 ",
                   "0017 dollar-quote markers pair with "
                   "function inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0017(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0017."""
    once = _fixture_once(sql, "0017 ")
    nth = _fixture_nth(sql, "0017 ")

    def add_column(column: str) -> str:
        return once(
            "    space_id uuid NOT NULL,\n"
            "    owner_account_id uuid NOT NULL,",
            "    space_id uuid NOT NULL,\n"
            f"    {column} text,\n"
            "    owner_account_id uuid NOT NULL,")

    def nested_comment_wrap(start_anchor: str,
                            end_anchor: str) -> str:
        """Wrap one object in ``/* /* */ <object> -- */``:
        PostgreSQL nests block comments, so the first */ only
        closes the inner comment, the object stays inside the
        outer comment (the -- ends nothing there) and the
        trailing */ closes it -- the object never exists."""
        assert start_anchor in sql, (
            f"0017 fixture anchor missing: {start_anchor[:60]}")
        start = sql.index(start_anchor)
        end = sql.index(end_anchor, start) + len(end_anchor)
        return (sql[:start] + "/* /* */\n" + sql[start:end]
                + "\n-- */" + sql[end:])

    fixtures = [
        # Genesis: wrong shape, wrong spaces binding, widened
        # clock window, missing share lock.
        ("0017 genesis generation 1 allowed rejected",
         once("IF (NEW.generation = 0",
              "IF (NEW.generation = 1"), True),
        ("0017 genesis member allowed rejected",
         once("AND NEW.member_account_id IS NULL\n"
              "            AND NEW.epoch = 1",
              "AND NEW.member_account_id IS NOT NULL\n"
              "            AND NEW.epoch = 1"), True),
        ("0017 genesis epoch 2 allowed rejected",
         once("AND NEW.epoch = 1\n"
              "            AND NEW.policy_version = 1",
              "AND NEW.epoch = 2\n"
              "            AND NEW.policy_version = 1"), True),
        ("0017 genesis event apart from spaces created "
         "allowed rejected",
         once("AND NEW.last_event_at = space_created_at",
              "AND NEW.last_event_at > space_created_at"),
         True),
        ("0017 genesis spaces read without share lock "
         "rejected",
         nth("        FOR SHARE;", ";", 1), True),
        ("0017 genesis future window widened rejected",
         nth("interval '60 seconds'", "interval '61 seconds'",
             1), True),
        ("0017 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '301 seconds'", 1), True),
        # Bounds, closed sets and the phase matrix.
        ("0017 generation ceiling widened rejected",
         once("generation BETWEEN 0 AND 1000000000",
              "generation BETWEEN 0 AND 1000000001"), True),
        ("0017 epoch ceiling widened rejected",
         once("epoch BETWEEN 1 AND 4294967295",
              "epoch BETWEEN 1 AND 4294967296"), True),
        ("0017 owned count ceiling widened rejected",
         nth("BETWEEN 0 AND 4294967295",
             "BETWEEN 0 AND 4294967296", 1), True),
        ("0017 u64 ceiling widened rejected",
         nth("18446744073709551615", "18446744073709551616",
             1), True),
        ("0017 numeric infinity bound dropped rejected",
         nth("< 'Infinity'::numeric", "< 'NaN'::numeric", 1),
         True),
        ("0017 whole second floor dropped rejected",
         nth("= FLOOR(EXTRACT(", "= EXTRACT(", 1), True),
        ("0017 unknown delete mode allowed rejected",
         once("delete_mode IN ('immediate', 'recovery_24h')",
              "delete_mode IN ('immediate', 'recovery_24h', "
              "'unknown')"), True),
        ("0017 unknown phase allowed rejected",
         once("'transfer_pending_closure'\n        )",
              "'transfer_pending_closure', 'unknown'\n        )"),
         True),
        ("0017 unknown operation kind allowed rejected",
         once("'member_departed', 'change_delete_mode'",
              "'member_departed', 'change_delete_mode', "
              "'unknown'"), True),
        ("0017 unknown expiry behavior allowed rejected",
         once("'cease_access', 'delete_space'",
              "'cease_access', 'delete_space', 'unknown'"),
         True),
        ("0017 unknown cloud policy state allowed rejected",
         once("'locked', 'restored'",
              "'locked', 'restored', 'unknown'"), True),
        ("0017 recovery deadline widened rejected",
         nth("interval '86400 seconds'",
             "interval '86401 seconds'", 1), True),
        ("0017 closure deadline widened rejected",
         nth("interval '604800 seconds'",
             "interval '604801 seconds'", 1), True),
        ("0017 retained provider bound widened rejected",
         once("retained_provider_until\n"
              "                    <= last_event_at\n"
              "                        + interval '2592000 seconds'",
              "retained_provider_until\n"
              "                    <= last_event_at\n"
              "                        + interval '2592001 seconds'"),
         True),
        ("0017 hold member present relation inverted rejected",
         once("AND recovery_member_present\n"
              "                = (member_account_id IS NOT NULL)",
              "AND recovery_member_present\n"
              "                = (member_account_id IS NULL)"),
         True),
        ("0017 progress deleted above total allowed rejected",
         once("provider_progress_deleted_bytes\n"
              "                    <= provider_progress_total_bytes",
              "provider_progress_deleted_bytes\n"
              "                    >= provider_progress_total_bytes"),
         True),
        ("0017 deleted locks kept allowed rejected",
         once("AND security_lock = false\n"
              "            AND cloud_quota_policy_lock = false",
              "AND security_lock = true\n"
              "            AND cloud_quota_policy_lock = false"),
         True),
        ("0017 waiting recipient apart from member allowed "
         "rejected",
         once("AND transfer_to_member_account_id\n"
              "                IS NOT DISTINCT FROM "
              "member_account_id",
              "AND transfer_to_member_account_id\n"
              "                IS DISTINCT FROM "
              "member_account_id"), True),
        ("0017 over-limit resolve widened rejected",
         once("over_limit_resolve_by\n"
              "                    = over_limit_since",
              "over_limit_resolve_by\n"
              "                    >= over_limit_since"), True),
        ("0017 pending source former owner kept rejected",
         once("pending_source_former_owner_account_id\n"
              "                    <> owner_account_id",
              "pending_source_former_owner_account_id\n"
              "                    = owner_account_id"), True),
        ("0017 retained source apart from pending allowed "
         "rejected",
         once("AND retained_source_transfer_id\n"
              "                    IS NOT DISTINCT FROM\n"
              "                    pending_source_transfer_id",
              "AND retained_source_transfer_id\n"
              "                    IS DISTINCT FROM\n"
              "                    pending_source_transfer_id"),
         True),
        ("0017 generation zero with last operation allowed "
         "rejected",
         once("retained_provider_until, last_operation_id\n"
              "                ) = 0))",
              "retained_provider_until\n"
              "                ) = 0))"), True),
        ("0017 last operation feasibility phase widened "
         "rejected",
         once("AND phase_kind = 'open'\n"
              "        )\n"
              "        OR (\n"
              "            last_operation_kind "
              "= 'request_transfer'",
              "AND phase_kind IN ('open', 'deleted')\n"
              "        )\n"
              "        OR (\n"
              "            last_operation_kind "
              "= 'request_transfer'"), True),
        ("0017 no-change outcome beyond closed kinds "
         "rejected",
         once("AND last_operation_outcome = 'applied'\n"
              "            )\n"
              "            OR\n"
              "            (\n"
              "                last_operation_kind "
              "= 'set_security_lock'",
              "AND last_operation_outcome IN "
              "('applied', 'no_change')\n"
              "            )\n"
              "            OR\n"
              "            (\n"
              "                last_operation_kind "
              "= 'set_security_lock'"), True),
        # CAS common step and the eighteen kinds.
        ("0017 generation step widened to +2 rejected",
         once("NEW.generation = OLD.generation + 1",
              "NEW.generation = OLD.generation + 2"), True),
        ("0017 operation identifier reuse allowed rejected",
         once("AND NEW.last_operation_id IS DISTINCT FROM\n"
              "                OLD.last_operation_id",
              "AND NEW.last_operation_id IS NOT DISTINCT FROM\n"
              "                OLD.last_operation_id"), True),
        ("0017 event instant backwards allowed rejected",
         nth("NEW.last_event_at >= OLD.last_event_at",
             "NEW.last_event_at > OLD.last_event_at", 1), True),
        ("0017 resulting policy apart from new policy "
         "allowed rejected",
         once("AND NEW.last_operation_resulting_policy_version\n"
              "                    = NEW.policy_version",
              "AND NEW.last_operation_resulting_policy_version\n"
              "                    <= NEW.policy_version"), True),
        ("0017 spaces owner sync dropped rejected",
         nth("AND NEW.owner_account_id = space_owner",
             "AND NEW.owner_account_id <> space_owner", 2),
         True),
        ("0017 request delete from hold allowed rejected",
         once("AND (OLD.phase_kind IN (\n"
              "                            'open', "
              "'transfer_waiting')",
              "AND (OLD.phase_kind IN (\n"
              "                            'open', "
              "'recovery_hold', 'transfer_waiting')"),
         True),
        ("0017 request delete actor widened rejected",
         once("AND NEW.delete_requester = 'member')",
              "AND NEW.delete_requester = 'system')"), True),
        ("0017 close delete retained provider until widened "
         "rejected",
         once("AND NEW.retained_provider_until\n"
              "                        = NEW.last_event_at\n"
              "                            + interval "
              "'2592000 seconds'",
              "AND NEW.retained_provider_until\n"
              "                        = NEW.last_event_at\n"
              "                            + interval "
              "'2592001 seconds'"), True),
        ("0017 close delete progress reset allowed rejected",
         once("AND NEW.provider_progress_total_bytes\n"
              "                                IS NOT DISTINCT FROM\n"
              "                                OLD.provider_progress_total_bytes",
              "AND NEW.provider_progress_total_bytes\n"
              "                                IS DISTINCT FROM\n"
              "                                OLD.provider_progress_total_bytes"),
         True),
        ("0017 recover at deadline allowed rejected",
         once("AND NEW.last_event_at < OLD.recovery_deadline",
              "AND NEW.last_event_at <= OLD.recovery_deadline"),
         True),
        ("0017 recover epoch kept allowed rejected",
         nth("AND NEW.epoch = OLD.epoch + 1",
             "AND NEW.epoch = OLD.epoch", 1), True),
        ("0017 request transfer policy bump allowed rejected",
         once("AND NEW.policy_version = OLD.policy_version\n"
              "                    AND NEW.epoch = OLD.epoch\n"
              "                    AND NEW.owner_account_id\n"
              "                        = OLD.owner_account_id\n"
              "                    AND NEW.last_operation_actor_account_id\n"
              "                        = OLD.owner_account_id\n"
              "                    AND NEW.member_account_id\n"
              "                        IS NOT DISTINCT FROM\n"
              "                        OLD.member_account_id\n"
              "                    AND NEW.delete_mode "
              "= OLD.delete_mode\n"
              "                    AND conditions_exact "
              "AND obligations_exact\n"
              "                    AND OLD.phase_kind = 'open'",
              "AND NEW.policy_version "
              "= OLD.policy_version + 1\n"
              "                    AND NEW.epoch = OLD.epoch\n"
              "                    AND NEW.owner_account_id\n"
              "                        = OLD.owner_account_id\n"
              "                    AND NEW.last_operation_actor_account_id\n"
              "                        = OLD.owner_account_id\n"
              "                    AND NEW.member_account_id\n"
              "                        IS NOT DISTINCT FROM\n"
              "                        OLD.member_account_id\n"
              "                    AND NEW.delete_mode "
              "= OLD.delete_mode\n"
              "                    AND conditions_exact "
              "AND obligations_exact\n"
              "                    AND OLD.phase_kind = 'open'"),
         True),
        ("0017 cancel waiting policy bump allowed rejected",
         once("(OLD.phase_kind = 'transfer_waiting'\n"
              "                            AND NEW.policy_version\n"
              "                                = OLD.policy_version)",
              "(OLD.phase_kind = 'transfer_waiting'\n"
              "                            AND NEW.policy_version\n"
              "                                = OLD.policy_version "
              "+ 1)"), True),
        ("0017 begin copy readiness short allowed rejected",
         once("AND NEW.last_param_readiness_available_bytes\n"
              "                        >= NEW.last_param_readiness_required_bytes",
              "AND NEW.last_param_readiness_available_bytes\n"
              "                        < NEW.last_param_readiness_required_bytes"),
         True),
        ("0017 begin copy closure at deadline allowed "
         "rejected",
         once("AND NEW.last_event_at\n"
              "                                < OLD.closure_deadline",
              "AND NEW.last_event_at\n"
              "                                <= OLD.closure_deadline"),
         True),
        ("0017 commit total apart from required allowed "
         "rejected",
         once("AND NEW.last_param_commit_total_bytes\n"
              "                        IS NOT DISTINCT FROM\n"
              "                        OLD.required_copy_total_bytes",
              "AND NEW.last_param_commit_total_bytes\n"
              "                        IS DISTINCT FROM\n"
              "                        OLD.required_copy_total_bytes"),
         True),
        ("0017 commit over-limit shape inverted rejected",
         once("AND NEW.over_limit_overdue_noted\n"
              "                                = false)",
              "AND NEW.over_limit_overdue_noted\n"
              "                                = true)"), True),
        ("0017 commit retained source until moved rejected",
         once("AND NEW.retained_source_until\n"
              "                                IS NOT DISTINCT FROM\n"
              "                                OLD.retained_copy_until",
              "AND NEW.retained_source_until\n"
              "                                IS DISTINCT FROM\n"
              "                                OLD.retained_copy_until"),
         True),
        ("0017 begin closure retained copy apart rejected",
         once("AND NEW.retained_copy_until\n"
              "                        = NEW.closure_deadline",
              "AND NEW.retained_copy_until\n"
              "                        > NEW.closure_deadline"),
         True),
        ("0017 expiry cease no-change unexpired allowed "
         "rejected",
         once("AND OLD.expired_awaiting_extension\n"
              "                                = true\n"
              "                            AND expired_exact",
              "AND OLD.expired_awaiting_extension\n"
              "                                = false\n"
              "                            AND expired_exact"),
         True),
        ("0017 expiry delete no-change pending allowed "
         "rejected",
         once("AND OLD.phase_kind\n"
              "                                = 'recovery_hold'\n"
              "                            AND OLD.delete_cause\n"
              "                                = 'space_expiry'",
              "AND OLD.phase_kind\n"
              "                                = 'delete_pending_provider'\n"
              "                            AND OLD.delete_cause\n"
              "                                = 'space_expiry'"),
         True),
        ("0017 extend deadline not future allowed rejected",
         once("AND NEW.last_param_new_deadline\n"
              "                        > NEW.last_event_at",
              "AND NEW.last_param_new_deadline\n"
              "                        >= NEW.last_event_at"),
         True),
        ("0017 resolve within limit widened rejected",
         once("AND NEW.last_param_within_used_bytes\n"
              "                        <= NEW.last_param_within_limit_bytes",
              "AND NEW.last_param_within_used_bytes\n"
              "                        > NEW.last_param_within_limit_bytes"),
         True),
        ("0017 set security lock no-change inverted "
         "rejected",
         once("AND OLD.security_lock = true)\n"
              "                    )\n"
              "                ) IS NOT TRUE THEN\n"
              "                    PERFORM app.guard_fail();\n"
              "                END IF;\n"
              "            ELSIF NEW.last_operation_kind\n"
              "                    = 'clear_security_lock'",
              "AND OLD.security_lock = false)\n"
              "                    )\n"
              "                ) IS NOT TRUE THEN\n"
              "                    PERFORM app.guard_fail();\n"
              "                END IF;\n"
              "            ELSIF NEW.last_operation_kind\n"
              "                    = 'clear_security_lock'"),
         True),
        ("0017 clear cloud actor widened rejected",
         once("OR NEW.last_operation_actor_account_id\n"
              "                            = OLD.owner_account_id)",
              "OR NEW.last_operation_actor_account_id\n"
              "                            <> OLD.owner_account_id)"),
         True),
        ("0017 member joined over limit allowed rejected",
         once("AND OLD.over_limit_since IS NULL",
              "AND OLD.over_limit_since IS NOT NULL"), True),
        ("0017 member departed deleted allowed rejected",
         once("AND OLD.phase_kind <> 'deleted'",
              "AND OLD.phase_kind = 'deleted'"), True),
        ("0017 member departed hold flag kept rejected",
         once("AND NEW.recovery_member_present\n"
              "                                = false",
              "AND NEW.recovery_member_present\n"
              "                                = true"), True),
        ("0017 change delete mode same applied allowed "
         "rejected",
         once("AND OLD.delete_mode\n"
              "                                <> NEW.last_param_delete_mode",
              "AND OLD.delete_mode\n"
              "                                = NEW.last_param_delete_mode"),
         True),
        ("0017 conditions exact group dropped rejected",
         nth("AND conditions_exact AND obligations_exact",
             "AND obligations_exact", 1), True),
        # System shapes.
        ("0017 system last operation overwritten allowed "
         "rejected",
         once("        ELSIF last_operation_exact THEN",
              "        ELSIF NOT last_operation_exact THEN"),
         True),
        ("0017 observation same instant allowed rejected",
         once("AND NEW.last_event_at > OLD.last_event_at",
              "AND NEW.last_event_at >= OLD.last_event_at"),
         True),
        ("0017 observe time hold due widened rejected",
         nth("AND OLD.recovery_deadline\n"
             "                                        <= NEW.last_event_at",
             "AND OLD.recovery_deadline\n"
             "                                        < NEW.last_event_at",
             1), True),
        ("0017 observe time overdue only policy bump "
         "allowed rejected",
         once("-- Over-limit note only: no phase due.\n"
              "                            NEW.policy_version\n"
              "                                = OLD.policy_version",
              "-- Over-limit note only: no phase due.\n"
              "                            NEW.policy_version\n"
              "                                = OLD.policy_version "
              "+ 1"), True),
        ("0017 timeout retained provider until shrunk "
         "rejected",
         once("AND NEW.retained_provider_until\n"
              "                                = GREATEST(",
              "AND NEW.retained_provider_until\n"
              "                                < GREATEST("),
         True),
        ("0017 provider progress backwards allowed rejected",
         once("AND NEW.provider_progress_deleted_bytes\n"
              "                                >= OLD.provider_progress_deleted_bytes",
              "AND NEW.provider_progress_deleted_bytes\n"
              "                                <= OLD.provider_progress_deleted_bytes"),
         True),
        ("0017 provider definitive cleared on total only "
         "allowed rejected",
         once("AND NOT (\n"
              "                                OLD.provider_definitive_failure\n"
              "                                    = true\n"
              "                                AND OLD.provider_progress_deleted_bytes",
              "AND NOT (\n"
              "                                OLD.provider_definitive_failure\n"
              "                                    = false\n"
              "                                AND OLD.provider_progress_deleted_bytes"),
         True),
        ("0017 provider complete keeps lock allowed rejected",
         once("AND NEW.security_lock = false\n"
              "                    AND NEW.cloud_quota_policy_lock "
              "= false\n"
              "                    AND NEW.expired_awaiting_extension "
              "= false",
              "AND NEW.security_lock = true\n"
              "                    AND NEW.cloud_quota_policy_lock "
              "= false\n"
              "                    AND NEW.expired_awaiting_extension "
              "= false"), True),
        ("0017 provider complete policy kept allowed "
         "rejected",
         once("-- obligation cleared, and the pending source\n"
              "                    -- and retained source "
              "obligations exact.\n"
              "                    NEW.policy_version\n"
              "                        = OLD.policy_version + 1",
              "-- obligation cleared, and the pending source\n"
              "                    -- and retained source "
              "obligations exact.\n"
              "                    NEW.policy_version\n"
              "                        = OLD.policy_version"), True),
        ("0017 source failed repeat applied allowed rejected",
         once("AND OLD.pending_source_failure_noted\n"
              "                        = false",
              "AND OLD.pending_source_failure_noted\n"
              "                        = true"), True),
        ("0017 source complete keeps retained rejected",
         once("NEW.retained_source_until\n"
              "                    ) = 0\n"
              "                    AND NEW.last_source_deletion_confirmed_transfer_id",
              "NEW.retained_source_until\n"
              "                    ) = 3\n"
              "                    AND NEW.last_source_deletion_confirmed_transfer_id"),
         True),
        ("0017 source complete confirmed apart rejected",
         once("AND NEW.last_source_deletion_confirmed_transfer_id\n"
              "                        IS NOT DISTINCT FROM\n"
              "                        OLD.pending_source_transfer_id",
              "AND NEW.last_source_deletion_confirmed_transfer_id\n"
              "                        IS DISTINCT FROM\n"
              "                        OLD.pending_source_transfer_id"),
         True),
        # Fence synchronisation and validator.
        ("0017 fence synchronisation state change allowed "
         "rejected",
         once("        IF state_exact AND last_operation_exact",
              "        IF NOT state_exact "
              "AND last_operation_exact"), True),
        ("0017 fence synchronisation policy step widened "
         "rejected",
         once("AND NEW.policy_version "
              "= OLD.policy_version + 1\n"
              "        THEN\n"
              "            -- The database-only fence "
              "synchronisation",
              "AND NEW.policy_version "
              "= OLD.policy_version + 2\n"
              "        THEN\n"
              "            -- The database-only fence "
              "synchronisation"), True),
        ("0017 fence synchronisation stale spaces updated "
         "allowed rejected",
         once("AND space_updated_at >= NEW.last_event_at",
              "AND space_updated_at < NEW.last_event_at"),
         True),
        ("0017 validator ledger entry dropped rejected",
         once("            FROM app.space_operation_ledger_entries",
              "            FROM app.space_operation_ledgers"),
         True),
        ("0017 validator genesis demanded rejected",
         once("    IF NEW.last_operation_id IS NOT NULL",
              "    IF NEW.last_operation_id IS NULL"), True),
        ("0017 validator made immediate rejected",
         once("    DEFERRABLE INITIALLY DEFERRED\n"
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_lifecycle();",
              "    FOR EACH ROW\n"
              "    EXECUTE FUNCTION "
              "app.validate_space_lifecycle();"), True),
        ("0017 composite owner foreign key immediate "
         "rejected",
         nth("        DEFERRABLE INITIALLY DEFERRED,",
             ",", 1), True),
        ("0017 DELETE allowed rejected",
         once("    BEFORE INSERT OR UPDATE OR DELETE\n"
              "    ON app.space_lifecycles",
              "    BEFORE INSERT OR UPDATE\n"
              "    ON app.space_lifecycles"), True),
        # Forbidden columns and constructs.
        ("0017 secret column rejected",
         add_column("secret_value"), True),
        ("0017 plaintext column rejected",
         add_column("plaintext_value"), True),
        ("0017 token column rejected",
         add_column("retained_token_value"), True),
        ("0017 email column rejected",
         add_column("contact_email"), True),
        ("0017 digest column rejected",
         add_column("content_digest"), True),
        ("0017 assertion column rejected",
         add_column("assertion_value"), True),
        ("0017 evidence column rejected",
         add_column("evidence_value"), True),
        ("0017 grant column rejected",
         add_column("grant_value"), True),
        ("0017 otp column rejected",
         add_column("otp_value"), True),
        ("0017 push column rejected",
         add_column("push_value"), True),
        ("0017 manifest column rejected",
         add_column("manifest_value"), True),
        ("0017 session column rejected",
         add_column("session_value"), True),
        ("0017 credential column rejected",
         add_column("credential_value"), True),
        ("0017 auth column rejected",
         add_column("auth_value"), True),
        ("0017 bearer column rejected",
         add_column("bearer_value"), True),
        ("0017 jwt column rejected",
         add_column("jwt_value"), True),
        ("0017 seed column rejected",
         add_column("seed_value"), True),
        ("0017 mnemonic column rejected",
         add_column("mnemonic_value"), True),
        ("0017 salt column rejected",
         add_column("salt_value"), True),
        ("0017 nonce column rejected",
         add_column("nonce_value"), True),
        ("0017 endpoint column rejected",
         add_column("provider_endpoint"), True),
        ("0017 url column rejected",
         add_column("destination_url"), True),
        ("0017 phone column rejected",
         add_column("phone_value"), True),
        ("0017 location column rejected",
         add_column("location_value"), True),
        ("0017 private column rejected",
         add_column("private_value"), True),
        ("0017 blob column rejected",
         add_column("content_blob"), True),
        ("0017 key material column rejected",
         add_column("key_material"), True),
        ("0017 filename column rejected",
         add_column("file_filename"), True),
        ("0017 name column rejected",
         add_column("display_name"), True),
        ("0017 updated at column rejected",
         add_column("updated_at"), True),
        ("0017 effective status column rejected",
         add_column("effective_status"), True),
        ("0017 default value rejected",
         once("    generation bigint NOT NULL,",
              "    generation bigint NOT NULL DEFAULT 0,"),
         True),
        ("0017 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_lifecycle FOREIGN KEY (space_id) "
              "REFERENCES app.space_lifecycles (space_id);\n"
              "\nCOMMIT;"), True),
        ("0017 security definer rejected",
         nth("    SET search_path = ''",
             "    SECURITY DEFINER\n"
             "    SET search_path = ''", 1), True),
        ("0017 dynamic execute rejected",
         nth("        PERFORM app.guard_fail();",
             "        EXECUTE 'SELECT 1';\n"
             "        PERFORM app.guard_fail();", 1), True),
        ("0017 cascade delete rejected",
         nth("ON DELETE RESTRICT ON UPDATE NO ACTION",
             "ON DELETE CASCADE ON UPDATE NO ACTION", 1),
         True),
        ("0017 quoted mixed-case identifier rejected",
         once("    space_id uuid NOT NULL,",
              '    "Space_Id" uuid NOT NULL,'), True),
        ("0017 non-breaking space separator rejected",
         once("NEW.generation = 0",
              "NEW.generation\u00a0=\u00a00"), True),
        ("0017 Kelvin sign identifier lookalike rejected",
         add_column("\u212aey_value"), True),
        ("0017 guard trigger hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TRIGGER trg_space_lifecycles_guard",
             "EXECUTE FUNCTION "
             "app.guard_space_lifecycles();"), True),
        ("0017 phase matrix constraint hidden in nested "
         "block comment rejected",
         nested_comment_wrap(
             "    CONSTRAINT ck_space_lifecycles_phase_matrix"
             " CHECK ((",
             "    ) IS TRUE),"), True),
        ("0017 table hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TABLE app.space_lifecycles (",
             "    ) IS TRUE)\n);"), True),
        ("0017 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence "
              "manifest 'lifecycle_password'\n"
              "\nCOMMIT;"), False),
        ("0017 reformat-only accepted",
         once("CREATE TABLE app.space_lifecycles (\n"
              "    space_id uuid NOT NULL,",
              'create\n    table "app".'
              '"space_lifecycles" (\n'
              '        "space_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0017 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(
        sql, "0017 ")
    _assert_fixtures_mutated(sql, fixtures, "0017 ")
    return fixtures


EXPECTED_COLUMNS_0018 = {'account_access_ticket_entries': [('account_id', 'uuid', True),
                                   ('sequence', 'bigint', True),
                                   ('ticket_id', 'uuid', True),
                                   ('device_id', 'uuid', True),
                                   ('lease_id', 'uuid', True),
                                   ('space_id', 'uuid', True),
                                   ('item_id', 'uuid', True),
                                   ('object_kind', 'text', True),
                                   ('object_version', 'bigint', True),
                                   ('ciphertext_digest', 'bytea', True),
                                   ('object_ciphertext_size',
                                    'numeric',
                                    True),
                                   ('operation_kind', 'text', True),
                                   ('purpose_kind', 'text', True),
                                   ('range_start', 'numeric', False),
                                   ('range_len', 'numeric', False),
                                   ('audience_digest', 'bytea', True),
                                   ('fence_epoch', 'bigint', True),
                                   ('fence_policy_version',
                                    'bigint',
                                    True),
                                   ('fence_membership_version',
                                    'bigint',
                                    True),
                                   ('fence_manifest_version',
                                    'bigint',
                                    True),
                                   ('fence_state_version',
                                    'bigint',
                                    True),
                                   ('issued_at', 'timestamptz', True),
                                   ('expires_at', 'timestamptz', True),
                                   ('state_kind', 'text', True),
                                   ('abort_cause', 'text', False),
                                   ('state_at', 'timestamptz', False),
                                   ('issue_operation_id', 'uuid', True),
                                   ('consume_sequence',
                                    'bigint',
                                    False),
                                   ('consume_operation_id',
                                    'uuid',
                                    False),
                                   ('consume_body_digest',
                                    'bytea',
                                    False),
                                   ('consume_challenge_digest',
                                    'bytea',
                                    False),
                                   ('consume_observed_at',
                                    'timestamptz',
                                    False),
                                   ('consume_valid_until',
                                    'timestamptz',
                                    False),
                                   ('consumed_at',
                                    'timestamptz',
                                    False),
                                   ('destructive_kind', 'text', False),
                                   ('destructive_membership_role',
                                    'text',
                                    False),
                                   ('destructive_device_context',
                                    'text',
                                    False),
                                   ('destructive_observed_at',
                                    'timestamptz',
                                    False),
                                   ('destructive_valid_until',
                                    'timestamptz',
                                    False),
                                   ('finish_sequence', 'bigint', False),
                                   ('finish_operation_id',
                                    'uuid',
                                    False),
                                   ('finish_end_kind', 'text', False)],
 'account_access_ticket_mark_charges': [('account_id', 'uuid', True),
                                        ('mark_sequence',
                                         'bigint',
                                         True),
                                        ('ticket_id', 'uuid', True),
                                        ('device_id', 'uuid', True),
                                        ('space_id', 'uuid', True),
                                        ('membership_version',
                                         'bigint',
                                         True),
                                        ('epoch', 'bigint', True),
                                        ('charge_bytes',
                                         'numeric',
                                         True)],
 'account_access_ticket_mark_served': [('account_id', 'uuid', True),
                                       ('mark_sequence',
                                        'bigint',
                                        True),
                                       ('ticket_id', 'uuid', True),
                                       ('served_bytes',
                                        'numeric',
                                        True)],
 'account_access_ticket_refs': [('account_id', 'uuid', True),
                                ('ticket_id', 'uuid', False),
                                ('operation_id', 'uuid', False)],
 'account_access_ticket_revocation_marks': [('account_id',
                                             'uuid',
                                             True),
                                            ('sequence',
                                             'bigint',
                                             True),
                                            ('operation_id',
                                             'uuid',
                                             True),
                                            ('scope_kind',
                                             'text',
                                             True),
                                            ('scope_space_id',
                                             'uuid',
                                             False),
                                            ('scope_device_id',
                                             'uuid',
                                             False),
                                            ('scope_lock_cause',
                                             'text',
                                             False),
                                            ('fence_epoch',
                                             'bigint',
                                             True),
                                            ('fence_policy_version',
                                             'bigint',
                                             True),
                                            ('fence_membership_version',
                                             'bigint',
                                             True),
                                            ('fence_manifest_version',
                                             'bigint',
                                             True),
                                            ('fence_state_version',
                                             'bigint',
                                             True),
                                            ('recorded_at',
                                             'timestamptz',
                                             True)],
 'account_access_tickets': [('account_id', 'uuid', True),
                            ('policy_ttl_secs', 'bigint', True),
                            ('policy_max_range_bytes', 'bigint', True),
                            ('policy_max_outstanding_per_device_space',
                             'bigint',
                             True),
                            ('policy_max_outstanding_per_account',
                             'bigint',
                             True),
                            ('policy_max_issued_per_minute',
                             'bigint',
                             True),
                            ('policy_post_revocation_max_bytes_per_device_space',
                             'bigint',
                             True),
                            ('policy_post_revocation_max_bytes_per_account',
                             'bigint',
                             True),
                            ('generation', 'bigint', True),
                            ('created_at', 'timestamptz', True),
                            ('last_event_at', 'timestamptz', True),
                            ('next_sequence', 'bigint', True),
                            ('last_mutation_kind', 'text', False),
                            ('last_mutation_operation_id',
                             'uuid',
                             False),
                            ('last_mutation_ticket_id', 'uuid', False),
                            ('last_mutation_sequence',
                             'bigint',
                             False)]}

EXPECTED_CONSTRAINTS_0018 = {'account_access_ticket_entries': ['pk_account_access_ticket_entries',
                                   'fk_account_access_ticket_entries_head',
                                   'fk_account_access_ticket_entries_device',
                                   'fk_account_access_ticket_entries_space',
                                   'ck_account_access_ticket_entries_ids_not_nil',
                                   'ck_account_access_ticket_entries_bounds',
                                   'ck_account_access_ticket_entries_numeric_u64',
                                   'ck_account_access_ticket_entries_digest_shape',
                                   'ck_account_access_ticket_entries_closed_sets',
                                   'ck_account_access_ticket_entries_whole_seconds',
                                   'ck_account_access_ticket_entries_binding_matrix',
                                   'ck_account_access_ticket_entries_consume_matrix',
                                   'ck_account_access_ticket_entries_state_matrix'],
 'account_access_ticket_mark_charges': ['pk_account_access_ticket_mark_charges',
                                        'fk_account_access_ticket_mark_charges_mark',
                                        'fk_account_access_ticket_mark_charges_device',
                                        'fk_account_access_ticket_mark_charges_space',
                                        'ck_account_access_ticket_mark_charges_ids_not_nil',
                                        'ck_account_access_ticket_mark_charges_bounds'],
 'account_access_ticket_mark_served': ['pk_account_access_ticket_mark_served',
                                       'fk_account_access_ticket_mark_served_mark',
                                       'ck_account_access_ticket_mark_served_ids_not_nil',
                                       'ck_account_access_ticket_mark_served_bounds'],
 'account_access_ticket_refs': ['fk_account_access_ticket_refs_head',
                                'ck_account_access_ticket_refs_ids_not_nil',
                                'ck_account_access_ticket_refs_axis_matrix'],
 'account_access_ticket_revocation_marks': ['pk_account_access_ticket_revocation_marks',
                                            'fk_account_access_ticket_revocation_marks_head',
                                            'fk_account_access_ticket_revocation_marks_space',
                                            'fk_account_access_ticket_revocation_marks_device',
                                            'ck_account_access_ticket_revocation_marks_ids_not_nil',
                                            'ck_account_access_ticket_revocation_marks_bounds',
                                            'ck_account_access_ticket_revocation_marks_closed_sets',
                                            'ck_account_access_ticket_revocation_marks_whole_seconds',
                                            'ck_account_access_ticket_revocation_marks_scope_matrix'],
 'account_access_tickets': ['pk_account_access_tickets',
                            'fk_account_access_tickets_account',
                            'ck_account_access_tickets_ids_not_nil',
                            'ck_account_access_tickets_bounds',
                            'ck_account_access_tickets_policy_bounds',
                            'ck_account_access_tickets_closed_sets',
                            'ck_account_access_tickets_whole_seconds',
                            'ck_account_access_tickets_mutation_matrix']}

EXPECTED_HASHES_0018 = {'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_binding_matrix': '719e3a5db4d521be',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_bounds': 'aeef18b040c2ddc8',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_closed_sets': 'dcdca886eb6d9e4d',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_consume_matrix': 'd17d5e83c296200b',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_digest_shape': '957291623cf43a75',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_ids_not_nil': '0a5050004944ae9a',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_numeric_u64': '88dc0cd33a778e6d',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_state_matrix': '7f0f170a69235aa1',
 'constraint:account_access_ticket_entries.ck_account_access_ticket_entries_whole_seconds': '6e05e48e2c7fa882',
 'constraint:account_access_ticket_entries.fk_account_access_ticket_entries_device': '8671b8f7a96c1023',
 'constraint:account_access_ticket_entries.fk_account_access_ticket_entries_head': 'f931b868b8e351fb',
 'constraint:account_access_ticket_entries.fk_account_access_ticket_entries_space': '9439fad4caa8a7e5',
 'constraint:account_access_ticket_entries.pk_account_access_ticket_entries': '61da5516f1c529b9',
 'constraint:account_access_ticket_mark_charges.ck_account_access_ticket_mark_charges_bounds': '78bd90b08ef96c4a',
 'constraint:account_access_ticket_mark_charges.ck_account_access_ticket_mark_charges_ids_not_nil': '291306cdc26a4c7e',
 'constraint:account_access_ticket_mark_charges.fk_account_access_ticket_mark_charges_device': '997634c181ffbaf4',
 'constraint:account_access_ticket_mark_charges.fk_account_access_ticket_mark_charges_mark': 'ac364b0687911c74',
 'constraint:account_access_ticket_mark_charges.fk_account_access_ticket_mark_charges_space': 'fc7c53fe18045c5a',
 'constraint:account_access_ticket_mark_charges.pk_account_access_ticket_mark_charges': 'ea8dda9f58a90d75',
 'constraint:account_access_ticket_mark_served.ck_account_access_ticket_mark_served_bounds': '3f09bfe0bdecbf1d',
 'constraint:account_access_ticket_mark_served.ck_account_access_ticket_mark_served_ids_not_nil': '9c3a8c3d2e75e015',
 'constraint:account_access_ticket_mark_served.fk_account_access_ticket_mark_served_mark': '6f26542d5c6a5f1d',
 'constraint:account_access_ticket_mark_served.pk_account_access_ticket_mark_served': 'e2d7aed62bc36ff6',
 'constraint:account_access_ticket_refs.ck_account_access_ticket_refs_axis_matrix': '95ff4bae5640da86',
 'constraint:account_access_ticket_refs.ck_account_access_ticket_refs_ids_not_nil': '2ce552ce9adfb31c',
 'constraint:account_access_ticket_refs.fk_account_access_ticket_refs_head': '74644d0095afb84e',
 'constraint:account_access_ticket_revocation_marks.ck_account_access_ticket_revocation_marks_bounds': '919351061f73d6fa',
 'constraint:account_access_ticket_revocation_marks.ck_account_access_ticket_revocation_marks_closed_sets': 'ae499dd0a0dbc4f2',
 'constraint:account_access_ticket_revocation_marks.ck_account_access_ticket_revocation_marks_ids_not_nil': '4fa23892826bcf6b',
 'constraint:account_access_ticket_revocation_marks.ck_account_access_ticket_revocation_marks_scope_matrix': 'b671e228627dddc0',
 'constraint:account_access_ticket_revocation_marks.ck_account_access_ticket_revocation_marks_whole_seconds': 'e98fb81e86885b05',
 'constraint:account_access_ticket_revocation_marks.fk_account_access_ticket_revocation_marks_device': '192e1964507e4624',
 'constraint:account_access_ticket_revocation_marks.fk_account_access_ticket_revocation_marks_head': '46eb625be24c31dc',
 'constraint:account_access_ticket_revocation_marks.fk_account_access_ticket_revocation_marks_space': '440f65809a2b0168',
 'constraint:account_access_ticket_revocation_marks.pk_account_access_ticket_revocation_marks': 'c418bc6dbc50d8a4',
 'constraint:account_access_tickets.ck_account_access_tickets_bounds': '593526aee981ca30',
 'constraint:account_access_tickets.ck_account_access_tickets_closed_sets': '28854af3edb7003c',
 'constraint:account_access_tickets.ck_account_access_tickets_ids_not_nil': '05b1d5ff6bc9838b',
 'constraint:account_access_tickets.ck_account_access_tickets_mutation_matrix': '6a6359fab397040d',
 'constraint:account_access_tickets.ck_account_access_tickets_policy_bounds': '194274f5412c9c8b',
 'constraint:account_access_tickets.ck_account_access_tickets_whole_seconds': 'b37a51d590e2d274',
 'constraint:account_access_tickets.fk_account_access_tickets_account': '6247b305af28411e',
 'constraint:account_access_tickets.pk_account_access_tickets': '832355684606e5ca',
 'function-body:guard_account_access_ticket_entries': '82bb00e1a0bf3b3e',
 'function-body:guard_account_access_ticket_mark_charges': 'c473fd1834ea52a5',
 'function-body:guard_account_access_ticket_mark_served': '751cf840ce3c7ebf',
 'function-body:guard_account_access_ticket_refs': '90792635eb534ef4',
 'function-body:guard_account_access_ticket_revocation_marks': 'ac209d20e70bed18',
 'function-body:guard_account_access_tickets': '9644f9db3e6446ba',
 'function-body:validate_account_access_tickets': '64ceca441dbd09ae',
 'function:guard_account_access_ticket_entries': 'ed77a6f86a5ac652',
 'function:guard_account_access_ticket_mark_charges': '91d43792e34adc41',
 'function:guard_account_access_ticket_mark_served': 'bca683f39682deb9',
 'function:guard_account_access_ticket_refs': 'a893d8226d196ad4',
 'function:guard_account_access_ticket_revocation_marks': '357f682e61224622',
 'function:guard_account_access_tickets': '7b316c17c8df9099',
 'function:validate_account_access_tickets': '0eb0f0117117cf32',
 'index:ix_account_access_ticket_entries_issued_at': '1dfdc04e3f532030',
 'index:ix_account_access_ticket_entries_outstanding': 'ae7b1ce86d40e92d',
 'index:uq_account_access_ticket_entries_consume_operation': 'aebee4b7b604265b',
 'index:uq_account_access_ticket_entries_device_challenge': '8fe71a595d6e17a0',
 'index:uq_account_access_ticket_entries_finish_operation': 'ea1a472ad14b5cd2',
 'index:uq_account_access_ticket_entries_issue_operation': '33bb34a1f3cb5540',
 'index:uq_account_access_ticket_entries_ticket': '93926e2739c0905b',
 'index:uq_account_access_ticket_refs_operation': '98edca248d4d306f',
 'index:uq_account_access_ticket_refs_ticket': 'ce8d2162ce9ac491',
 'index:uq_account_access_ticket_revocation_marks_operation': 'a2f9e85bc7ece6f0',
 'migration:normalized': 'f28e44b09ca1116e',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'table:account_access_ticket_entries': '63eced18b8b8aa52',
 'table:account_access_ticket_mark_charges': 'b102b12b825d91b3',
 'table:account_access_ticket_mark_served': 'eaa1c4949c478693',
 'table:account_access_ticket_refs': '61aa36aa90feae61',
 'table:account_access_ticket_revocation_marks': '1b33a9a951485db3',
 'table:account_access_tickets': 'c2c1cb6d792b23f6',
 'trigger:trg_account_access_ticket_entries_guard': 'fe765e6fb5cd809f',
 'trigger:trg_account_access_ticket_entries_valid': '30373acd11c541c8',
 'trigger:trg_account_access_ticket_mark_charges_guard': '7d5d1163f165030d',
 'trigger:trg_account_access_ticket_mark_charges_valid': 'b12298ce7c557e33',
 'trigger:trg_account_access_ticket_mark_served_guard': 'b75e87f8f241ccb7',
 'trigger:trg_account_access_ticket_mark_served_valid': '51a359ce6389052d',
 'trigger:trg_account_access_ticket_refs_guard': '0cca756f80cc6716',
 'trigger:trg_account_access_ticket_refs_valid': 'e2f31a268eab1fe7',
 'trigger:trg_account_access_ticket_revocation_marks_guard': 'de2a26eb0a74e71a',
 'trigger:trg_account_access_ticket_revocation_marks_valid': 'd37b276dee7c6b40',
 'trigger:trg_account_access_tickets_guard': '4291abea931fd270',
 'trigger:trg_account_access_tickets_valid': 'f00a718889b5b256'}
EXPECTED_TABLES_0018 = set(EXPECTED_COLUMNS_0018)

EXPECTED_INDEXES_0018 = {'ix_account_access_ticket_entries_issued_at',
 'ix_account_access_ticket_entries_outstanding',
 'uq_account_access_ticket_entries_consume_operation',
 'uq_account_access_ticket_entries_device_challenge',
 'uq_account_access_ticket_entries_finish_operation',
 'uq_account_access_ticket_entries_issue_operation',
 'uq_account_access_ticket_entries_ticket',
 'uq_account_access_ticket_refs_operation',
 'uq_account_access_ticket_refs_ticket',
 'uq_account_access_ticket_revocation_marks_operation'}

EXPECTED_FUNCTIONS_0018 = ['guard_account_access_tickets',
 'guard_account_access_ticket_entries',
 'guard_account_access_ticket_revocation_marks',
 'guard_account_access_ticket_mark_served',
 'guard_account_access_ticket_mark_charges',
 'guard_account_access_ticket_refs',
 'validate_account_access_tickets']

EXPECTED_TRIGGERS_0018 = {'trg_account_access_ticket_entries_guard': (False,
                                             'BEFORE INSERT OR UPDATE '
                                             'OR DELETE',
                                             'account_access_ticket_entries',
                                             False,
                                             'guard_account_access_ticket_entries'),
 'trg_account_access_ticket_entries_valid': (True,
                                             'AFTER INSERT OR UPDATE '
                                             'OR DELETE',
                                             'account_access_ticket_entries',
                                             True,
                                             'validate_account_access_tickets'),
 'trg_account_access_ticket_mark_charges_guard': (False,
                                                  'BEFORE INSERT OR '
                                                  'UPDATE OR DELETE',
                                                  'account_access_ticket_mark_charges',
                                                  False,
                                                  'guard_account_access_ticket_mark_charges'),
 'trg_account_access_ticket_mark_charges_valid': (True,
                                                  'AFTER INSERT',
                                                  'account_access_ticket_mark_charges',
                                                  True,
                                                  'validate_account_access_tickets'),
 'trg_account_access_ticket_mark_served_guard': (False,
                                                 'BEFORE INSERT OR '
                                                 'UPDATE OR DELETE',
                                                 'account_access_ticket_mark_served',
                                                 False,
                                                 'guard_account_access_ticket_mark_served'),
 'trg_account_access_ticket_mark_served_valid': (True,
                                                 'AFTER INSERT',
                                                 'account_access_ticket_mark_served',
                                                 True,
                                                 'validate_account_access_tickets'),
 'trg_account_access_ticket_refs_guard': (False,
                                          'BEFORE INSERT OR UPDATE OR '
                                          'DELETE',
                                          'account_access_ticket_refs',
                                          False,
                                          'guard_account_access_ticket_refs'),
 'trg_account_access_ticket_refs_valid': (True,
                                          'AFTER INSERT',
                                          'account_access_ticket_refs',
                                          True,
                                          'validate_account_access_tickets'),
 'trg_account_access_ticket_revocation_marks_guard': (False,
                                                      'BEFORE INSERT '
                                                      'OR UPDATE OR '
                                                      'DELETE',
                                                      'account_access_ticket_revocation_marks',
                                                      False,
                                                      'guard_account_access_ticket_revocation_marks'),
 'trg_account_access_ticket_revocation_marks_valid': (True,
                                                      'AFTER INSERT',
                                                      'account_access_ticket_revocation_marks',
                                                      True,
                                                      'validate_account_access_tickets'),
 'trg_account_access_tickets_guard': (False,
                                      'BEFORE INSERT OR UPDATE OR '
                                      'DELETE',
                                      'account_access_tickets',
                                      False,
                                      'guard_account_access_tickets'),
 'trg_account_access_tickets_valid': (True,
                                      'AFTER INSERT OR UPDATE',
                                      'account_access_tickets',
                                      True,
                                      'validate_account_access_tickets')}

EXPECTED_KINDS_0018 = ['begin',
 'table',
 'table',
 'index',
 'index',
 'index',
 'index',
 'index',
 'index',
 'index',
 'table',
 'index',
 'table',
 'table',
 'table',
 'index',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'trigger',
 'trigger',
 'trigger',
 'trigger',
 'commit']

EXPECTED_RETURN_COUNTS_0018 = {'guard_account_access_ticket_entries': 2,
 'guard_account_access_ticket_mark_charges': 1,
 'guard_account_access_ticket_mark_served': 1,
 'guard_account_access_ticket_refs': 1,
 'guard_account_access_ticket_revocation_marks': 1,
 'guard_account_access_tickets': 1,
 'validate_account_access_tickets': 1}


# Slice 0018 forbids the 0001 list (including "alter": this
# slice alters nothing, and "grant": no grant axis is stored)
# plus the content, identity and evidence axes the ticket rows
# must never carry. The base list already covers secret,
# plaintext, token, email, filename and password as standalone
# words; validate_0018 additionally rejects every identifier
# carrying those fragments and the wider fragment set. The
# digest, manifest, policy, challenge, audience, ciphertext
# and body fragments are the recorded domain axes (opaque 32
# byte digests with derived version, the fence manifest and
# policy versions, the immutable ticket policy and the
# destructive manifest kind), asserted as exact token sets in
# validate_0018 instead of banned. No assertion, signature or
# proof axis is stored: only the fingerprint axes the domain
# record itself retains.
FORBIDDEN_WORDS_0018 = FORBIDDEN_WORDS + [
    "name", "push", "public", "attestation", "assertion",
    "pii", "path", "wipe", "evidence", "verification",
    "otp", "signature",
]

MARKERS_0018 = [('AT-B1 genesis generation 1', 'NEW.generation <> 1', 1),
 ('AT-B1 genesis next sequence 1', 'NEW.next_sequence <> 1', 1),
 ('AT-B1 genesis created equals last event',
  'NEW.created_at <> NEW.last_event_at',
  1),
 ('AT-B1 accounts share lock',
  'FROM app.accounts WHERE account_id = NEW.account_id FOR SHARE',
  1),
 ('AT-B2 CAS exactly +1', 'NEW.generation <> OLD.generation + 1', 1),
 ('AT-B2 sequence kind records old next',
  'NEW.last_mutation_sequence IS DISTINCT FROM OLD.next_sequence',
  1),
 ('AT-B2 policy ttl immutable',
  'NEW.policy_ttl_secs IS DISTINCT FROM OLD.policy_ttl_secs',
  1),
 ('AT-B2 observe purge next exact',
  'NEW.next_sequence <> OLD.next_sequence',
  2),
 ('AT-B2 head DELETE banned', "TG_OP = 'DELETE'", 3),
 ('AT-B3 entry spaces fence share lock',
  'FROM app.spaces WHERE space_id = NEW.space_id FOR SHARE',
  1),
 ('AT-B3 mark spaces fence share lock',
  'WHERE space_id = NEW.scope_space_id FOR SHARE',
  1),
 ('AT-B3 lease share lock',
  'FROM app.leases WHERE lease_id = NEW.lease_id FOR SHARE',
  1),
 ('AT-B3 device active', "device_status IS DISTINCT FROM 'active'", 1),
 ('AT-B3 lease active', "lease_state IS DISTINCT FROM 'active'", 1),
 ('AT-B3 outstanding device space ceiling',
  'outstanding_device_space >= head_outstanding_device_space',
  1),
 ('AT-B3 outstanding account ceiling',
  'outstanding_account >= head_outstanding_account',
  1),
 ('AT-B3 issue rate ceiling',
  'issued_in_window >= head_issued_per_minute',
  1),
 ('AT-B3 account unlock reopening',
  "unlock_row.scope_kind = 'account_unlock'",
  2),
 ('AT-B3 expiry exact ttl',
  "NEW.expires_at <> NEW.issued_at + head_ttl_secs * interval '1 "
  "second'",
  1),
 ('AT-B3 consume grace read only', "NEW.operation_kind <> 'read'", 1),
 ('AT-B3 purge sixty second floor',
  "OLD.issued_at + interval '60 seconds' > head_event_at",
  1),
 ('AT-B3 charge whole range at consume',
  'NEW.charge_bytes = COALESCE(entry_range_len, 0)',
  2),
 ('AT-B3 refs ticket at issue', "head_kind = 'issue'", 1),
 ('AT-B5 generation floor', 'h.generation < floor_total', 1),
 ('AT-B2 closed mutation kinds',
  "'issue', 'consume', 'finish', 'mark_revocation', 'observe_time', "
  "'purge_terminal'",
  1),
 ('AT-B3 closed operations',
  "'read', 'write', 'overwrite', 'delete'",
  1),
 ('AT-B3 closed scopes',
  "'member', 'device', 'account', 'account_unlock', 'space_locked'",
  1),
 ('AT-B3 closed destructive kinds',
  "'online_check', 'manifest_cas'",
  1),
 ('AT-B3 closed abort causes',
  "'client', 'proxy', 'deadline', 'revoked_immediate'",
  1),
 ('AT-B3 entry primary key', 'PRIMARY KEY (account_id, sequence)', 2),
 ('AT-B3 composite device foreign key',
  'FOREIGN KEY (account_id, device_id) REFERENCES app.account_devices '
  '(account_id, device_id) ON DELETE RESTRICT ON UPDATE NO ACTION',
  2),
 ('AT-B5 validator reads entries',
  'FROM app.account_access_ticket_entries',
  45),
 ('AT-B5 validator reads marks',
  'FROM app.account_access_ticket_revocation_marks',
  17),
 ('AT-B4 child share lock order entries',
  'ORDER BY sequence FOR SHARE',
  2)]

BOUND_MARKERS_0018 = [('generation ceiling', 'generation BETWEEN 1 AND 1000000000', 1),
 ('next sequence ceiling', 'next_sequence BETWEEN 1 AND 1000000001', 1),
 ('ttl ceiling 90', 'policy_ttl_secs BETWEEN 1 AND 90', 1),
 ('range ceiling', '67108864', 4),
 ('outstanding device space ceiling 4', 'BETWEEN 1 AND 4\\b', 1),
 ('outstanding account ceiling 20', 'BETWEEN 1 AND 20', 1),
 ('issued per minute ceiling 60', 'BETWEEN 1 AND 60', 1),
 ('post-revocation key ceiling', '268435456', 1),
 ('post-revocation account ceiling', '1342177280', 1),
 ('epoch ceiling', '4294967295', 3),
 ('version ceiling', 'BETWEEN 1 AND 1000000000', 18),
 ('u64 ceiling', '18446744073709551615', 3),
 ('numeric infinity bound', "'Infinity'::numeric", 5),
 ('trunc integer check', 'trunc\\(', 5),
 ('clock future bound 60s',
  "clock_timestamp\\(\\) \\+ interval '60 seconds'",
  8),
 ('clock backdating bound 300s',
  "clock_timestamp\\(\\) - interval '300 seconds'",
  8),
 ('nil uuid literal', '00000000-0000-0000-0000-000000000000', 25),
 ('whole second floor', 'FLOOR\\(EXTRACT', 11),
 ('finite instant upper bound', "'infinity'::timestamptz", 11),
 ('finite instant lower bound', "'-infinity'::timestamptz", 11),
 ('digest length 32', 'octet_length\\([a-z_]+\\) = 32', 4),
 ('null-safe check wrapper', 'IS TRUE', 26),
 ('null-safe guard shape wrapper', 'IS NOT TRUE', 5),
 ('all-or-none groups', 'num_nonnulls\\(', 22),
 ('sixty second interval', "interval '60 seconds'", 14),
 ('ninety second interval', "interval '90 seconds'", 3),
 ('share locks', 'FOR SHARE', 22)]


def validate_0018(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0018."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified

    def tokens_containing(fragment: str) -> list[str]:
        return sorted({
            token
            for token in re.findall(r"[a-z][a-z0-9_]*", scan)
            if fragment in token})

    def check_tokens(fragment: str, expected: list[str],
                     label: str) -> None:
        tokens = tokens_containing(fragment)
        check(tokens == expected,
              f"{label} (found {tokens})")

    check(not alters,
          f"0018 no ALTER in slice 0018 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0018 ")
    check("after slice 0001" in lower
          and "slice 0002" in lower,
          "0018 header states the slice dependencies")
    _check_guard_markers(
        check, sql, "0018",
        ("AT-B1", "AT-B2", "AT-B3", "AT-B4", "AT-B5",
         "AT-B6"))

    check(kinds == EXPECTED_KINDS_0018,
          f"0018 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0018, "0018 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0018, EXPECTED_COLUMNS_0018,
        EXPECTED_CONSTRAINTS_0018, "0018 ",
        f"0018 table set exact (found {sorted(tables)})")
    column_counts = {
        table: len(columns)
        for table, columns in EXPECTED_COLUMNS_0018.items()}
    check(column_counts == {
        "account_access_tickets": 16,
        "account_access_ticket_entries": 42,
        "account_access_ticket_revocation_marks": 13,
        "account_access_ticket_mark_served": 4,
        "account_access_ticket_mark_charges": 8,
        "account_access_ticket_refs": 3},
        "0018 exactly 16/42/13/4/8/3 columns "
        f"(found {column_counts})")
    column_names = [name for columns
                    in EXPECTED_COLUMNS_0018.values()
                    for name, _type, _nn in columns]
    for absent in ("updated_at", "method", "committed_at",
                   "digest_version", "resulting_generation",
                   "base_generation"):
        check(absent not in column_names,
              f"0018 has no {absent} column")
    for absent in ("updated_at", "committed_at",
                   "presentation", "proof",
                   "resulting_generation", "base_generation",
                   "operation_ledger"):
        check(absent not in scan,
              f"0018 has no {absent} axis in code")

    check(set(indexes) == EXPECTED_INDEXES_0018,
          "0018 unique and secondary indexes exact "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0018,
        "0018 ", "0018 no SET other than search_path pins")
    _check_guard_errors(check, flat, code, "0018", 37)
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0018,
                    "0018 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 6,
          "0018 deferred: the six bundle-validator constraint "
          "triggers only")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0018,
        EXPECTED_RETURN_COUNTS_0018, len(EXPECTED_TRIGGERS_0018),
        "0018 ", "0018 EXECUTE only as trigger EXECUTE FUNCTION",
        early_return_function=
            "guard_account_access_ticket_entries",
        early_return_marker="return old;",
        early_label_suffix=" beyond the frozen delete return")

    _check_markers(check, flat, MARKERS_0018, BOUND_MARKERS_0018,
                   "0018 ")
    head_body = strip_sql(function_bodies.get(
        "guard_account_access_tickets", ""), strip_strings=False)
    entry_body = strip_sql(function_bodies.get(
        "guard_account_access_ticket_entries", ""),
        strip_strings=False)
    mark_body = strip_sql(function_bodies.get(
        "guard_account_access_ticket_revocation_marks", ""),
        strip_strings=False)
    validator_body = strip_sql(function_bodies.get(
        "validate_account_access_tickets", ""),
        strip_strings=False)
    check(head_body.count("FROM app.accounts") == 1
          and head_body.count(
              "FROM app.account_access_ticket_entries") == 12
          and head_body.count(
              "FROM app.account_access_ticket_revocation_marks")
              == 3
          and head_body.count(
              "FROM app.account_access_ticket_refs") == 11
          and entry_body.count("FROM app.spaces") == 1
          and entry_body.count("FROM app.leases") == 1
          and entry_body.count("FROM app.account_devices") == 1
          and entry_body.count(
              "FROM app.account_access_tickets") == 2
          and mark_body.count("FROM app.spaces") == 1
          and "app.account_access_tickets" in validator_body
          and "app.account_access_ticket_entries"
              in validator_body
          and "app.account_access_ticket_revocation_marks"
              in validator_body
          and "app.account_access_ticket_mark_served"
              in validator_body
          and "app.account_access_ticket_mark_charges"
              in validator_body
          and "app.account_access_ticket_refs"
              in validator_body
          and "app.accounts" not in validator_body
          and "app.spaces" not in validator_body
          and "app.leases" not in validator_body
          and "app.account_devices" not in validator_body
          and "operation_ledger" not in validator_body
          and "FOR SHARE" not in validator_body,
          "0018 AT-B1/B2/B3 head guard reads accounts at "
          "genesis and the previous mutation trace and target "
          "pre-state under share lock, entry guard the spaces "
          "fence, lease and device under share lock, mark "
          "guard the spaces fence, validator only the six "
          "tables of this slice")

    _check_references_and_instants(check, scan, "0018 ",
                                   expected_references=12)

    _check_forbidden(check, scan, FORBIDDEN_WORDS_0018, "0018 ")
    for fragment in ("secret", "plaintext", "token", "email",
                     "filename", "push", "public",
                     "attestation", "assertion", "password",
                     "pii", "wipe", "evidence", "grant",
                     "otp", "address", "content", "payload",
                     "credential", "session", "cookie",
                     "seed", "mnemonic", "auth", "bearer",
                     "jwt", "salt", "nonce", "endpoint",
                     "url", "phone", "location", "private",
                     "label", "material", "blob",
                     "key_material", "master_key",
                     "wrapped_key", "private_key", "api_key",
                     "verification", "signature", "kid"):
        check(re.search(rf"\b\w*{fragment}\w*\b", scan) is None,
              f"0018 absent in code: identifier carrying "
              f"{fragment!r}")
    check_tokens("digest", [
        "audience_digest", "ciphertext_digest",
        "ck_account_access_ticket_entries_digest_shape",
        "consume_body_digest",
        "consume_challenge_digest"],
        "0018 digest only the opaque domain axes")
    check_tokens("manifest", [
        "fence_manifest_version", "manifest_version",
        "space_manifest_version"],
        "0018 manifest only the fence axes")
    check_tokens("policy", [
        "ck_account_access_tickets_policy_bounds",
        "fence_policy_version", "lease_policy_version",
        "policy_max_issued_per_minute",
        "policy_max_outstanding_per_account",
        "policy_max_outstanding_per_device_space",
        "policy_max_range_bytes",
        "policy_post_revocation_max_bytes_per_account",
        "policy_post_revocation_max_bytes_per_device_space",
        "policy_ttl_secs", "policy_version",
        "space_policy_version"],
        "0018 policy only the recorded domain axes")
    check_tokens("challenge", [
        "consume_challenge_digest",
        "uq_account_access_ticket_entries_device_challenge"],
        "0018 challenge only the consumed digest axis")
    check_tokens("audience", ["audience_digest"],
                 "0018 audience only the digest axis")
    check_tokens("ciphertext", [
        "ciphertext_digest", "object_ciphertext_size"],
        "0018 ciphertext only the digest and size axes")
    check_tokens("body", ["consume_body_digest"],
                 "0018 body only the digest axis")
    check_tokens("name", [],
                 "0018 name absent in code")
    path_tokens = tokens_containing("path")
    check(all(token == "search_path" for token in path_tokens),
          "0018 path only inside search_path pins "
          f"(found {path_tokens})")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0018, EXPECTED_INDEXES_0018,
        EXPECTED_TRIGGERS_0018, EXPECTED_TABLES_0018,
        EXPECTED_FUNCTIONS_0018,
        "0018 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0018 identifiers fit the 63-byte PostgreSQL limit",
        "0018 ")
    _check_balance(check, bare, EXPECTED_FUNCTIONS_0018, "0018 ",
                   "0018 dollar-quote markers pair with "
                   "function bodies")
    return checker.checks, checker.failures


def mutation_fixtures_0018(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0018."""
    once = _fixture_once(sql, "0018 ")
    nth = _fixture_nth(sql, "0018 ")

    def add_column(column: str) -> str:
        return once(
            "    account_id uuid NOT NULL,\n"
            "    policy_ttl_secs bigint NOT NULL,",
            "    account_id uuid NOT NULL,\n"
            f"    {column} text,\n"
            "    policy_ttl_secs bigint NOT NULL,")

    def nested_comment_wrap(start_anchor: str,
                            end_anchor: str) -> str:
        """Wrap one object in ``/* /* */ <object> -- */``:
        PostgreSQL nests block comments, so the first */ only
        closes the inner comment, the object stays inside the
        outer comment (the -- ends nothing there) and the
        trailing */ closes it -- the object never exists."""
        assert start_anchor in sql, (
            f"0018 fixture anchor missing: {start_anchor[:60]}")
        start = sql.index(start_anchor)
        end = sql.index(end_anchor, start) + len(end_anchor)
        return (sql[:start] + "/* /* */\n" + sql[start:end]
                + "\n-- */" + sql[end:])

    fixtures = [
        # Genesis, CAS and the mutation matrix.
        ("0018 genesis generation 2 allowed rejected",
         once("OR NEW.generation <> 1",
              "OR NEW.generation <> 2"), True),
        ("0018 genesis next sequence 2 allowed rejected",
         once("OR NEW.next_sequence <> 1",
              "OR NEW.next_sequence <> 2"), True),
        ("0018 genesis created apart from last event "
         "allowed rejected",
         once("OR NEW.created_at <> NEW.last_event_at",
              "OR NEW.created_at > NEW.last_event_at"), True),
        ("0018 genesis accounts read without share lock "
         "rejected",
         nth("        FOR SHARE;", ";", 1), True),
        ("0018 genesis future window widened rejected",
         nth("interval '60 seconds'", "interval '61 seconds'",
             1), True),
        ("0018 genesis backdating window widened rejected",
         nth("interval '300 seconds'",
             "interval '301 seconds'", 1), True),
        ("0018 CAS generation +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0018 policy ttl mutable rejected",
         once("OR NEW.policy_ttl_secs\n"
              "                IS DISTINCT FROM OLD.policy_ttl_secs",
              "OR NEW.policy_ttl_secs\n"
              "                IS NOT DISTINCT FROM "
              "OLD.policy_ttl_secs"), True),
        ("0018 last event backwards allowed rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at <= OLD.last_event_at"),
         True),
        ("0018 sequence kind sequence axis loosened rejected",
         once("AND (NEW.last_mutation_sequence\n"
              "                        IS DISTINCT FROM "
              "OLD.next_sequence",
              "AND (NEW.last_mutation_sequence\n"
              "                        IS NOT DISTINCT FROM "
              "OLD.next_sequence"), True),
        ("0018 observe next sequence advance allowed rejected",
         once("AND NEW.next_sequence <> OLD.next_sequence)",
              "AND NEW.next_sequence = OLD.next_sequence)"),
         True),
        ("0018 unknown mutation kind allowed rejected",
         once("'observe_time', 'purge_terminal'\n        )",
              "'observe_time', 'purge_terminal', 'unknown'\n"
              "        )"), True),
        ("0018 mark ticket axis allowed rejected",
         once("AND last_mutation_ticket_id IS NULL\n"
              "                AND last_mutation_sequence",
              "AND last_mutation_ticket_id IS NOT NULL\n"
              "                AND last_mutation_sequence"),
         True),
        ("0018 generation below next sequence allowed "
         "rejected",
         once("AND generation >= next_sequence",
              "AND generation >= next_sequence - 1"), True),
        # Policy ceilings and relations.
        ("0018 ttl ceiling widened rejected",
         once("policy_ttl_secs BETWEEN 1 AND 90",
              "policy_ttl_secs BETWEEN 1 AND 91"), True),
        ("0018 range ceiling widened rejected",
         once("policy_max_range_bytes\n"
              "            BETWEEN 1 AND 67108864",
              "policy_max_range_bytes\n"
              "            BETWEEN 1 AND 67108865"), True),
        ("0018 outstanding device space ceiling widened "
         "rejected",
         once("policy_max_outstanding_per_device_space\n"
              "            BETWEEN 1 AND 4",
              "policy_max_outstanding_per_device_space\n"
              "            BETWEEN 1 AND 5"), True),
        ("0018 outstanding account ceiling widened rejected",
         once("policy_max_outstanding_per_account\n"
              "            BETWEEN 1 AND 20",
              "policy_max_outstanding_per_account\n"
              "            BETWEEN 1 AND 21"), True),
        ("0018 outstanding relation inverted rejected",
         once("AND policy_max_outstanding_per_device_space\n"
              "            <= policy_max_outstanding_per_account",
              "AND policy_max_outstanding_per_device_space\n"
              "            >= policy_max_outstanding_per_account"),
         True),
        ("0018 issued per minute ceiling widened rejected",
         once("policy_max_issued_per_minute\n"
              "            BETWEEN 1 AND 60",
              "policy_max_issued_per_minute\n"
              "            BETWEEN 1 AND 61"), True),
        ("0018 post-revocation key ceiling widened rejected",
         once("BETWEEN 1 AND 268435456",
              "BETWEEN 1 AND 268435457"), True),
        ("0018 post-revocation account ceiling widened "
         "rejected",
         once("BETWEEN 1 AND 1342177280",
              "BETWEEN 1 AND 1342177281"), True),
        ("0018 post-revocation relation loosened rejected",
         once("AND policy_post_revocation_max_bytes_per_account\n"
              "            <= policy_max_outstanding_per_account",
              "AND policy_post_revocation_max_bytes_per_account\n"
              "            <= policy_max_outstanding_per_account"
              " + 1"), True),
        ("0018 generation ceiling widened rejected",
         once("generation BETWEEN 1 AND 1000000000",
              "generation BETWEEN 1 AND 1000000001"), True),
        ("0018 epoch ceiling widened rejected",
         nth("BETWEEN 1 AND 4294967295",
             "BETWEEN 1 AND 4294967296", 1), True),
        ("0018 u64 ceiling widened rejected",
         nth("18446744073709551615", "18446744073709551616",
             1), True),
        ("0018 numeric infinity bound dropped rejected",
         nth("< 'Infinity'::numeric", "< 'NaN'::numeric", 1),
         True),
        ("0018 whole second floor dropped rejected",
         nth("= FLOOR(EXTRACT(", "= EXTRACT(", 1), True),
        ("0018 digest length widened rejected",
         nth("octet_length(ciphertext_digest) = 32",
             "octet_length(ciphertext_digest) = 64", 1), True),
        # Binding, state, consume and scope matrices.
        ("0018 unknown operation allowed rejected",
         once("'read', 'write', 'overwrite', 'delete'",
              "'read', 'write', 'overwrite', 'delete', "
              "'unknown'"), True),
        ("0018 unknown purpose allowed rejected",
         once("purpose_kind IN ('interactive', 'prefetch')",
              "purpose_kind IN ('interactive', 'prefetch', "
              "'unknown')"), True),
        ("0018 unknown object kind allowed rejected",
         once("object_kind IN ('original', 'optimized', "
              "'preview')",
              "object_kind IN ('original', 'optimized', "
              "'preview', 'unknown')"), True),
        ("0018 unknown state allowed rejected",
         once("'expired', 'revoked'\n        )",
              "'expired', 'revoked', 'unknown'\n        )"),
         True),
        ("0018 unknown abort cause allowed rejected",
         once("'revoked_immediate'\n            ))",
              "'revoked_immediate', 'unknown'\n            ))"),
         True),
        ("0018 unknown destructive kind allowed rejected",
         once("'online_check', 'manifest_cas'",
              "'online_check', 'manifest_cas', 'unknown'"),
         True),
        ("0018 unknown scope allowed rejected",
         once("'space_locked'\n        )",
              "'space_locked', 'unknown'\n        )"), True),
        ("0018 unknown lock cause allowed rejected",
         once("'security_lock'\n            ))",
              "'security_lock', 'unknown'\n            ))"),
         True),
        ("0018 prefetch write allowed rejected",
         once("AND (purpose_kind = 'interactive'\n"
              "            OR operation_kind = 'read')",
              "AND (purpose_kind = 'interactive'\n"
              "            OR operation_kind <> 'read')"),
         True),
        ("0018 delete range allowed rejected",
         once("AND ((operation_kind = 'delete'\n"
              "                AND num_nonnulls(range_start, "
              "range_len) = 0)",
              "AND ((operation_kind = 'delete'\n"
              "                AND num_nonnulls(range_start, "
              "range_len) = 2)"), True),
        ("0018 range above object allowed rejected",
         once("AND range_start + range_len\n"
              "                    <= object_ciphertext_size",
              "AND range_start + range_len\n"
              "                    <= object_ciphertext_size + 1"),
         True),
        ("0018 expiry window widened rejected",
         once("AND expires_at\n"
              "            <= issued_at + interval '90 seconds'",
              "AND expires_at\n"
              "            <= issued_at + interval '91 seconds'"),
         True),
        ("0018 issued consume axes allowed rejected",
         once("        (state_kind = 'issued'\n"
              "            AND abort_cause IS NULL\n"
              "            AND state_at IS NULL\n"
              "            AND consume_sequence IS NULL",
              "        (state_kind = 'issued'\n"
              "            AND abort_cause IS NULL\n"
              "            AND state_at IS NULL\n"
              "            AND consume_sequence IS NOT NULL"),
         True),
        ("0018 completed before expiry loosened rejected",
         once("            AND state_at < expires_at\n"
              "            AND num_nonnulls(\n"
              "                finish_sequence, "
              "finish_operation_id,\n"
              "                finish_end_kind\n"
              "            ) = 3\n"
              "            AND finish_sequence > consume_sequence\n"
              "            AND finish_end_kind = 'completed')",
              "            AND state_at <= expires_at\n"
              "            AND num_nonnulls(\n"
              "                finish_sequence, "
              "finish_operation_id,\n"
              "                finish_end_kind\n"
              "            ) = 3\n"
              "            AND finish_sequence > consume_sequence\n"
              "            AND finish_end_kind = 'completed')"),
         True),
        ("0018 destructive on read allowed rejected",
         once("                OR (operation_kind IN "
              "('read', 'write')",
              "                OR (operation_kind IN "
              "('read', 'write', 'overwrite')"), True),
        ("0018 consume window widened rejected",
         once("            AND consume_valid_until\n"
              "                <= consume_observed_at\n"
              "                    + interval '90 seconds'",
              "            AND consume_valid_until\n"
              "                <= consume_observed_at\n"
              "                    + interval '91 seconds'"),
         True),
        ("0018 member scope device allowed rejected",
         once("        (scope_kind = 'member'\n"
              "            AND scope_space_id IS NOT NULL\n"
              "            AND scope_device_id IS NULL",
              "        (scope_kind = 'member'\n"
              "            AND scope_space_id IS NOT NULL\n"
              "            AND scope_device_id IS NOT NULL"),
         True),
        ("0018 refs both axes allowed rejected",
         once("num_nonnulls(ticket_id, operation_id) = 1",
              "num_nonnulls(ticket_id, operation_id) >= 1"),
         True),
        ("0018 served ceiling widened rejected",
         once("AND served_bytes BETWEEN 0 AND 67108864",
              "AND served_bytes BETWEEN 0 AND 67108865"), True),
        ("0018 charge ceiling widened rejected",
         once("AND charge_bytes BETWEEN 0 AND 67108864",
              "AND charge_bytes BETWEEN 0 AND 67108865"), True),
        # Entry guard transitions and ceilings.
        ("0018 issue spaces fence loosened rejected",
         once("OR space_epoch IS DISTINCT FROM NEW.fence_epoch",
              "OR space_epoch IS NOT DISTINCT FROM "
              "NEW.fence_epoch"), True),
        ("0018 issue lease state loosened rejected",
         once("OR lease_state IS DISTINCT FROM 'active'",
              "OR lease_state IS NOT DISTINCT FROM 'active'"),
         True),
        ("0018 issue lease expiry loosened rejected",
         once("OR lease_expires_at <= NEW.issued_at",
              "OR lease_expires_at < NEW.issued_at"), True),
        ("0018 issue device status loosened rejected",
         once("OR device_status IS DISTINCT FROM 'active'",
              "OR device_status IS NOT DISTINCT FROM "
              "'active'"), True),
        ("0018 outstanding device space guard loosened "
         "rejected",
         once("OR outstanding_device_space\n"
              "                >= head_outstanding_device_space",
              "OR outstanding_device_space\n"
              "                > head_outstanding_device_space"),
         True),
        ("0018 outstanding account guard loosened rejected",
         once("OR outstanding_account\n"
              "                >= head_outstanding_account",
              "OR outstanding_account\n"
              "                > head_outstanding_account"),
         True),
        ("0018 issue rate guard loosened rejected",
         once("OR issued_in_window >= head_issued_per_minute",
              "OR issued_in_window > head_issued_per_minute"),
         True),
        ("0018 rate window edge loosened rejected",
         once("            AND issued_at\n"
              "                > NEW.issued_at - "
              "interval '60 seconds'",
              "            AND issued_at\n"
              "                >= NEW.issued_at - "
              "interval '60 seconds'"), True),
        ("0018 consume from in-flight allowed rejected",
         once("            AND OLD.state_kind = 'issued'\n"
              "            AND head_event_at < OLD.expires_at",
              "            AND OLD.state_kind = 'in_flight'\n"
              "            AND head_event_at < OLD.expires_at"),
         True),
        ("0018 consume at expiry allowed rejected",
         once("            AND head_event_at < OLD.expires_at\n"
              "            AND NEW.state_kind = 'in_flight'",
              "            AND head_event_at <= OLD.expires_at\n"
              "            AND NEW.state_kind = 'in_flight'"),
         True),
        ("0018 grace write consume allowed rejected",
         once("                    AND (NEW.operation_kind "
              "<> 'read'",
              "                    AND (NEW.operation_kind "
              "= 'read'"), True),
        ("0018 finish before deadline loosened rejected",
         once("            AND ((head_event_at < OLD.expires_at",
              "            AND ((head_event_at <= OLD.expires_at"),
         True),
        ("0018 mark immediate issued loosened rejected",
         once("                    AND ((OLD.state_kind "
              "= 'issued'\n"
              "                            AND NEW.state_kind "
              "= 'revoked'",
              "                    AND ((OLD.state_kind "
              "= 'issued'\n"
              "                            AND NEW.state_kind "
              "= 'expired'"), True),
        ("0018 observe early allowed rejected",
         once("        transition_ok :=\n"
              "            OLD.expires_at <= head_event_at",
              "        transition_ok :=\n"
              "            OLD.expires_at < head_event_at"),
         True),
        ("0018 purge before expiry allowed rejected",
         once("            OR OLD.expires_at > head_event_at",
              "            OR OLD.expires_at >= head_event_at"),
         True),
        ("0018 purge rate floor loosened rejected",
         once("            OR OLD.issued_at + interval "
              "'60 seconds'\n"
              "                > head_event_at",
              "            OR OLD.issued_at + interval "
              "'59 seconds'\n"
              "                > head_event_at"), True),
        ("0018 entry delete kind loosened rejected",
         once("        IF head_kind IS DISTINCT FROM "
              "'purge_terminal'",
              "        IF head_kind IS DISTINCT FROM "
              "'observe_time'"), True),
        # Mark, served, charge and refs guards.
        ("0018 mark fence loosened rejected",
         once("            AND (space_epoch IS DISTINCT FROM "
              "NEW.fence_epoch",
              "            AND (space_epoch IS NOT DISTINCT "
              "FROM NEW.fence_epoch"), True),
        ("0018 mark update allowed rejected",
         nth("    IF TG_OP <> 'INSERT' THEN",
             "    IF TG_OP = 'DELETE' THEN", 1), True),
        ("0018 served above range allowed rejected",
         once("OR NEW.served_bytes > COALESCE(entry_range_len, "
              "0)",
              "OR NEW.served_bytes >= COALESCE(entry_range_len, "
              "0)"), True),
        ("0018 served not in-flight allowed rejected",
         once("OR entry_state_kind IS DISTINCT FROM "
              "'in_flight'",
              "OR entry_state_kind IS NOT DISTINCT FROM "
              "'in_flight'"), True),
        ("0018 charge mark path bytes loosened rejected",
         once("                AND NEW.charge_bytes\n"
              "                    = COALESCE(entry_range_len, 0)\n"
              "                        - COALESCE("
              "served_bytes_value, 0))",
              "                AND NEW.charge_bytes\n"
              "                    = COALESCE(entry_range_len, 0))"),
         True),
        ("0018 charge ceiling loosened rejected",
         once("        AND mark_total + NEW.charge_bytes\n"
              "            <= head_charge_account",
              "        AND mark_total + NEW.charge_bytes\n"
              "            <= head_charge_account + 1"), True),
        ("0018 charge consume path loosened rejected",
         once("                AND entry_operation_kind = 'read'",
              "                AND entry_operation_kind <> 'read'"),
         True),
        ("0018 refs ticket kind loosened rejected",
         once("                AND head_kind = 'issue'",
              "                AND head_kind <> 'issue'"), True),
        # Validator.
        ("0018 validator generation floor lowered rejected",
         once("    IF h.generation < floor_total THEN",
              "    IF h.generation < floor_total - 1 THEN"),
         True),
        ("0018 validator outstanding ceiling loosened "
         "rejected",
         once("                    > h.policy_max_outstanding_"
              "per_account",
              "                    > h.policy_max_outstanding_"
              "per_account + 1"), True),
        ("0018 validator rate ceiling loosened rejected",
         once("                    > h.policy_max_issued_"
              "per_minute)",
              "                    > h.policy_max_issued_"
              "per_minute + 1)"), True),
        ("0018 validator charge total loosened rejected",
         once("        HAVING sum(charge_bytes)\n"
              "            > h.policy_post_revocation_max_bytes_"
              "per_account",
              "        HAVING sum(charge_bytes)\n"
              "            > h.policy_post_revocation_max_bytes_"
              "per_account + 1"), True),
        ("0018 validator observe bundle loosened rejected",
         once("                AND expires_at <= h.last_event_at\n"
              "        ) THEN",
              "                AND expires_at < h.last_event_at\n"
              "        ) THEN"), True),
        ("0018 validator immediate rejected",
         nth("    DEFERRABLE INITIALLY DEFERRED",
             "    DEFERRABLE INITIALLY IMMEDIATE", 1), True),
        # Forbidden columns and constructs.
        ("0018 secret column rejected",
         add_column("secret_value"), True),
        ("0018 plaintext column rejected",
         add_column("plaintext_value"), True),
        ("0018 token column rejected",
         add_column("token_value"), True),
        ("0018 email column rejected",
         add_column("email_value"), True),
        ("0018 assertion column rejected",
         add_column("assertion_value"), True),
        ("0018 signature column rejected",
         add_column("signature_value"), True),
        ("0018 credential column rejected",
         add_column("credential_value"), True),
        ("0018 session column rejected",
         add_column("session_value"), True),
        ("0018 salt column rejected",
         add_column("salt_value"), True),
        ("0018 nonce column rejected",
         add_column("nonce_value"), True),
        ("0018 audience text column rejected",
         add_column("audience_text"), True),
        ("0018 digest version column rejected",
         add_column("digest_version"), True),
        ("0018 updated at column rejected",
         add_column("updated_at"), True),
        ("0018 method column rejected",
         add_column("method"), True),
        ("0018 default value rejected",
         once("    generation bigint NOT NULL,",
              "    generation bigint NOT NULL DEFAULT 1,"),
         True),
        ("0018 ALTER adding a spaces foreign key rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.spaces ADD CONSTRAINT "
              "fk_spaces_tickets FOREIGN KEY (space_id) "
              "REFERENCES app.account_access_tickets "
              "(account_id);\n\nCOMMIT;"), True),
        ("0018 security definer rejected",
         nth("    SET search_path = ''",
             "    SECURITY DEFINER\n"
             "    SET search_path = ''", 1), True),
        ("0018 dynamic execute rejected",
         nth("        PERFORM app.guard_fail();",
             "        EXECUTE 'SELECT 1';\n"
             "        PERFORM app.guard_fail();", 1), True),
        ("0018 cascade delete rejected",
         nth("ON DELETE RESTRICT ON UPDATE NO ACTION",
             "ON DELETE CASCADE ON UPDATE NO ACTION", 1),
         True),
        ("0018 quoted mixed-case identifier rejected",
         once("    account_id uuid NOT NULL,\n"
              "    policy_ttl_secs bigint NOT NULL,",
              '    "Account_Id" uuid NOT NULL,\n'
              "    policy_ttl_secs bigint NOT NULL,"), True),
        ("0018 non-breaking space separator rejected",
         once("NEW.generation <> 1",
              "NEW.generation\u00a0<>\u00a01"), True),
        ("0018 Kelvin sign identifier lookalike rejected",
         add_column("\u212aey_value"), True),
        ("0018 guard trigger hidden in nested block comment "
         "rejected",
         nested_comment_wrap(
             "CREATE TRIGGER trg_account_access_tickets_guard",
             "EXECUTE FUNCTION "
             "app.guard_account_access_tickets();"), True),
        ("0018 state matrix constraint hidden in nested "
         "block comment rejected",
         nested_comment_wrap(
             "    CONSTRAINT "
             "ck_account_access_ticket_entries_state_matrix",
             "    ) IS TRUE)\n);"), True),
        ("0018 table hidden in nested block comment rejected",
         nested_comment_wrap(
             "CREATE TABLE app.account_access_ticket_refs (",
             "    ) IS TRUE)\n);"), True),
        ("0018 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter grant token email assertion evidence "
              "manifest 'ticket_password'\n\nCOMMIT;"), False),
        ("0018 reformat-only accepted",
         once("CREATE TABLE app.account_access_tickets (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app".'
              '"account_access_tickets" (\n'
              '        "account_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0018 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(
        sql, "0018 ")
    _assert_fixtures_mutated(sql, fixtures, "0018 ")
    return fixtures


# ---------------------------------------------------------------------
# Slice 0020 (account lock), the first append-after-grants
# slice: own inventories, hashes, markers and fixtures like
# slices 0002..0018, plus its preflight DO block and ACL
# statements hash-frozen by position and its grant/revoke
# matrices parsed exact. Nothing here loosens any 0001..0019
# inventory, hash or grant matrix.
# ---------------------------------------------------------------------

EXPECTED_COLUMNS_0020 = {'account_lock_operations': [('account_id', 'uuid', True),
                             ('operation_id', 'uuid', True),
                             ('operation_kind', 'text', True),
                             ('lock_id', 'uuid', True),
                             ('reason', 'text', False),
                             ('authority', 'text', False),
                             ('actor_device_id', 'uuid', False),
                             ('occurred_at', 'timestamptz', True),
                             ('resulting_state_kind', 'text', True),
                             ('resulting_lock_epoch', 'bigint', True),
                             ('resulting_generation', 'bigint', True)],
 'account_locks': [('account_id', 'uuid', True),
                   ('state_kind', 'text', True),
                   ('lock_id', 'uuid', False),
                   ('locked_at', 'timestamptz', False),
                   ('lock_reason', 'text', False),
                   ('lock_authority', 'text', False),
                   ('lock_actor_device_id', 'uuid', False),
                   ('unlock_initiated_at', 'timestamptz', False),
                   ('unlock_deadline', 'timestamptz', False),
                   ('unlock_initiator_kind', 'text', False),
                   ('unlock_initiator_device_id', 'uuid', False),
                   ('lock_epoch', 'bigint', True),
                   ('generation', 'bigint', True),
                   ('created_at', 'timestamptz', True),
                   ('last_event_at', 'timestamptz', True),
                   ('last_operation_id', 'uuid', False),
                   ('last_operation_kind', 'text', False),
                   ('last_operation_lock_id', 'uuid', False),
                   ('last_operation_reason', 'text', False),
                   ('last_operation_authority', 'text', False),
                   ('last_operation_actor_device_id', 'uuid', False)],
 'account_unlock_initiate_history': [('account_id', 'uuid', True),
                                     ('operation_id', 'uuid', True),
                                     ('initiated_at',
                                      'timestamptz',
                                      True)]}
EXPECTED_CONSTRAINTS_0020 = {'account_lock_operations': ['pk_account_lock_operations',
                             'fk_account_lock_operations_head',
                             'fk_account_lock_operations_actor',
                             'ck_account_lock_operations_ids_not_nil',
                             'ck_account_lock_operations_kind',
                             'ck_account_lock_operations_reason',
                             'ck_account_lock_operations_authority',
                             'ck_account_lock_operations_resulting_state',
                             'ck_account_lock_operations_resulting_epoch',
                             'ck_account_lock_operations_resulting_generation',
                             'ck_account_lock_operations_whole_seconds',
                             'ck_account_lock_operations_matrix'],
 'account_locks': ['pk_account_locks',
                   'fk_account_locks_account',
                   'fk_account_locks_lock_actor',
                   'fk_account_locks_unlock_initiator',
                   'fk_account_locks_last_operation_actor',
                   'ck_account_locks_ids_not_nil',
                   'ck_account_locks_generation',
                   'ck_account_locks_lock_epoch',
                   'ck_account_locks_state_kind',
                   'ck_account_locks_lock_reason',
                   'ck_account_locks_lock_authority',
                   'ck_account_locks_unlock_initiator_kind',
                   'ck_account_locks_operation_kind',
                   'ck_account_locks_operation_reason',
                   'ck_account_locks_operation_authority',
                   'ck_account_locks_whole_seconds',
                   'ck_account_locks_instant_order',
                   'ck_account_locks_state_matrix',
                   'ck_account_locks_operation_matrix'],
 'account_unlock_initiate_history': ['pk_account_unlock_initiate_history',
                                     'fk_account_unlock_initiate_history_operation',
                                     'ck_account_unlock_initiate_history_ids_not_nil',
                                     'ck_account_unlock_initiate_history_whole_seconds']}
EXPECTED_TABLES_0020 = set(EXPECTED_COLUMNS_0020)
EXPECTED_INDEXES_0020 = {'ix_account_locks_unlock_deadline',
 'ix_account_unlock_initiate_history_initiated'}
EXPECTED_FUNCTIONS_0020 = ['guard_account_locks',
 'guard_account_lock_operations',
 'guard_account_unlock_initiate_history',
 'validate_account_lock']
EXPECTED_TRIGGERS_0020 = {'trg_account_lock_operations_guard': (False,
                                       'BEFORE INSERT OR UPDATE OR '
                                       'DELETE',
                                       'account_lock_operations',
                                       False,
                                       'guard_account_lock_operations'),
 'trg_account_lock_operations_valid': (True,
                                       'AFTER INSERT',
                                       'account_lock_operations',
                                       True,
                                       'validate_account_lock'),
 'trg_account_locks_guard': (False,
                             'BEFORE INSERT OR UPDATE OR DELETE',
                             'account_locks',
                             False,
                             'guard_account_locks'),
 'trg_account_locks_valid': (True,
                             'AFTER INSERT OR UPDATE',
                             'account_locks',
                             True,
                             'validate_account_lock'),
 'trg_account_unlock_initiate_history_guard': (False,
                                               'BEFORE INSERT OR '
                                               'UPDATE OR DELETE',
                                               'account_unlock_initiate_history',
                                               False,
                                               'guard_account_unlock_initiate_history'),
 'trg_account_unlock_initiate_history_valid': (True,
                                               'AFTER INSERT OR DELETE',
                                               'account_unlock_initiate_history',
                                               True,
                                               'validate_account_lock')}
EXPECTED_HASHES_0020 = {'constraint:account_lock_operations.ck_account_lock_operations_authority': 'cb0353e6ec1d6729',
 'constraint:account_lock_operations.ck_account_lock_operations_ids_not_nil': 'f0b0abd76e0169b7',
 'constraint:account_lock_operations.ck_account_lock_operations_kind': '8bdc61d3114e3a08',
 'constraint:account_lock_operations.ck_account_lock_operations_matrix': 'a0daddacb8245774',
 'constraint:account_lock_operations.ck_account_lock_operations_reason': '4def13bf477e5fc5',
 'constraint:account_lock_operations.ck_account_lock_operations_resulting_epoch': 'e4b83cff0005ef2d',
 'constraint:account_lock_operations.ck_account_lock_operations_resulting_generation': '62037f86a7d9b508',
 'constraint:account_lock_operations.ck_account_lock_operations_resulting_state': 'd3b99744a2b66420',
 'constraint:account_lock_operations.ck_account_lock_operations_whole_seconds': '3d9f73eb9a146eff',
 'constraint:account_lock_operations.fk_account_lock_operations_actor': 'cdad6814dfb9bc16',
 'constraint:account_lock_operations.fk_account_lock_operations_head': '7074c452d8c6ce4b',
 'constraint:account_lock_operations.pk_account_lock_operations': '34b7954b95336266',
 'constraint:account_locks.ck_account_locks_generation': 'c5b567c0d80a7862',
 'constraint:account_locks.ck_account_locks_ids_not_nil': '8f26dffc7d8258f4',
 'constraint:account_locks.ck_account_locks_instant_order': '541742dda6bde380',
 'constraint:account_locks.ck_account_locks_lock_authority': '03f77261601ec9bc',
 'constraint:account_locks.ck_account_locks_lock_epoch': 'b9fea4f65f084ceb',
 'constraint:account_locks.ck_account_locks_lock_reason': '92dbf29a2656b0d2',
 'constraint:account_locks.ck_account_locks_operation_authority': '5c8b779ed344225e',
 'constraint:account_locks.ck_account_locks_operation_kind': '08409448689b9300',
 'constraint:account_locks.ck_account_locks_operation_matrix': '1d6e88b533831900',
 'constraint:account_locks.ck_account_locks_operation_reason': 'da388d51aa9005ca',
 'constraint:account_locks.ck_account_locks_state_kind': '1cfaf8f57523793d',
 'constraint:account_locks.ck_account_locks_state_matrix': 'b42fbbd223b8f3aa',
 'constraint:account_locks.ck_account_locks_unlock_initiator_kind': '0e224638dab217ef',
 'constraint:account_locks.ck_account_locks_whole_seconds': 'e172a02d269f13da',
 'constraint:account_locks.fk_account_locks_account': 'ab9864a27729f34d',
 'constraint:account_locks.fk_account_locks_last_operation_actor': '20625a86736a2f75',
 'constraint:account_locks.fk_account_locks_lock_actor': '827597a69bebf049',
 'constraint:account_locks.fk_account_locks_unlock_initiator': 'fab9b9dc044de3f3',
 'constraint:account_locks.pk_account_locks': '15922ebfe8cbece9',
 'constraint:account_unlock_initiate_history.ck_account_unlock_initiate_history_ids_not_nil': '0385fededea85a24',
 'constraint:account_unlock_initiate_history.ck_account_unlock_initiate_history_whole_seconds': '6f6c892325b08ead',
 'constraint:account_unlock_initiate_history.fk_account_unlock_initiate_history_operation': '17f44f787a8ddd01',
 'constraint:account_unlock_initiate_history.pk_account_unlock_initiate_history': '4142a7ff55dafbbb',
 'function-body:guard_account_lock_operations': '7153bb82e7aadc1b',
 'function-body:guard_account_locks': '516ac524d3bc3fe1',
 'function-body:guard_account_unlock_initiate_history': 'bc353e0b36135ea5',
 'function-body:validate_account_lock': '491aa2634f0d9467',
 'function:guard_account_lock_operations': 'c2e91a879d90c98e',
 'function:guard_account_locks': '6d0a21ce89d60937',
 'function:guard_account_unlock_initiate_history': '6df6b93d6a3f0b65',
 'function:validate_account_lock': '5a4fef043d33584a',
 'index:ix_account_locks_unlock_deadline': '862fde30756f867d',
 'index:ix_account_unlock_initiate_history_initiated': '3b6319d2854bf0da',
 'migration:normalized': 'c0fd36c0950c3e61',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'statement:do:0': '5c1f89da4b9c9313',
 'statement:grant:0': 'a84ac7a22eddd9db',
 'statement:grant:1': '89851b98a3fa360e',
 'statement:grant:2': '00f5c19cbe776b05',
 'statement:revoke:0': '0a0f923848e56140',
 'statement:revoke:1': '8937f75195eeec57',
 'statement:revoke:2': 'c7d26571479c7479',
 'statement:revoke:3': 'a54f2c52d06c2957',
 'statement:revoke:4': '331c93fe1a36eccf',
 'statement:revoke:5': '3d034cc8027221a1',
 'statement:revoke:6': '2cdc031bf3285918',
 'table:account_lock_operations': '3ee3141c55d76cd8',
 'table:account_locks': 'ac048228cc41f938',
 'table:account_unlock_initiate_history': 'b3df37409bbca262',
 'trigger:trg_account_lock_operations_guard': '209dd442138cf0bb',
 'trigger:trg_account_lock_operations_valid': '4f588e46e5ea6e8f',
 'trigger:trg_account_locks_guard': 'd0fb0cf79805b391',
 'trigger:trg_account_locks_valid': '6d159bdea20357f7',
 'trigger:trg_account_unlock_initiate_history_guard': '9ffab14017191128',
 'trigger:trg_account_unlock_initiate_history_valid': 'c4699763d21a448d'}
EXPECTED_KINDS_0020 = ['begin',
 'do',
 'table',
 'index',
 'table',
 'table',
 'index',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'trigger',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'grant',
 'grant',
 'grant',
 'commit']

EXPECTED_RETURN_COUNTS_0020 = {
    'guard_account_locks': 1,
    'guard_account_lock_operations': 1,
    'guard_account_unlock_initiate_history': 1,
    'validate_account_lock': 1,
}

# Slice 0020 is append-after-grants: grant, revoke and public
# are its own ACL vocabulary, pinned exact by the parsed
# matrices in validate_0020 instead of the forbidden list, and
# the state column name is read once in the preflight. Every
# other base word stays forbidden (including "alter": this
# slice alters nothing, and "default": no column default may
# ever create a head row), plus the content, identity and
# evidence axes the lock rows must never carry.
FORBIDDEN_WORDS_0020 = [
    word for word in FORBIDDEN_WORDS
    if word not in ("grant", "revoke")
] + [
    "push", "attestation", "assertion", "digest", "pii",
    "wipe", "evidence", "verification", "otp", "address",
    "session", "cookie", "credential", "payload", "content",
    "signature", "bearer", "jwt", "salt", "nonce", "endpoint",
    "url", "phone", "location", "private", "label", "manifest",
    "ciphertext",
]
MARKERS_0020 = [
    ("AL-B1 genesis generation 1", "NEW.generation <> 1", 1),
    ("AL-B1 genesis unlocked only",
     "NEW.state_kind <> 'unlocked'", 1),
    ("AL-B1 genesis epoch 0", "NEW.lock_epoch <> 0", 1),
    ("AL-B1 genesis created equals event instant",
     "NEW.created_at <> NEW.last_event_at", 1),
    ("AL-B1 genesis created equals account created instant",
     "NEW.created_at <> account_created_at", 1),
    ("AL-B2 generation step one",
     "NEW.generation <> OLD.generation + 1", 1),
    ("AL-B2 operation identifier fresh",
     "IS NOT DISTINCT FROM OLD.last_operation_id", 1),
    ("AL-B2 event instant monotonic",
     "NEW.last_event_at < OLD.last_event_at", 1),
    ("AL-B2 lock only from unlocked",
     "OLD.state_kind = 'unlocked'", 1),
    ("AL-B2 initiate only from locked",
     "OLD.state_kind = 'locked'", 1),
    ("AL-B2 epoch steps on lock and effectuate",
     "NEW.lock_epoch = OLD.lock_epoch + 1", 2),
    ("AL-B2 cancel strictly before deadline",
     "NEW.last_event_at < OLD.unlock_deadline", 1),
    ("AL-B2 effectuate at or after deadline",
     "NEW.last_event_at >= OLD.unlock_deadline", 1),
    ("AL-B3 history cap three", "history_count > 3", 1),
    ("AL-B3 validator per-snapshot initiate gate",
     "TG_TABLE_NAME = 'account_locks' "
     "AND NEW.last_operation_kind = 'unlock_initiated'", 1),
    ("AL-B3 validator per-snapshot initiate history exact",
     "FROM app.account_unlock_initiate_history "
     "WHERE account_id = subject_account_id "
     "AND operation_id = NEW.last_operation_id "
     "AND initiated_at = NEW.last_event_at", 1),
    ("AL-B3 validator prune exception later initiate",
     "FROM app.account_lock_operations "
     "WHERE account_id = subject_account_id "
     "AND operation_kind = 'unlock_initiated' "
     "AND EXTRACT(EPOCH FROM occurred_at) "
     "- EXTRACT(EPOCH FROM NEW.last_event_at) >= 86400", 1),
    ("AL-B6 validator subject OLD on delete NEW otherwise",
     "IF TG_OP = 'DELETE' THEN "
     "subject_account_id := OLD.account_id; ELSE "
     "subject_account_id := NEW.account_id; END IF;", 1),
    ("AL-B6 validator subject used for every lookup",
     "account_id = subject_account_id", 5),
    ("AL-B6 validator judges current head",
     "WHERE account_id = subject_account_id; SELECT count(*)",
     1),
    ("preflight exact 20 applied rows", "<> 20", 1),
    ("preflight own state row",
     "'20:0020_account_lock.sql'", 1),
    ("preflight migrator session",
     "session_user <> 'duetvault_migrator'", 1),
    ("preflight owner role",
     "current_user <> 'duetvault_owner'", 1),
]
BOUND_MARKERS_0020 = [
    ("unlock wait and window 86400", r"\b86400\b", 8),
    ("generation and epoch ceiling", r"\b1000000000\b", 4),
    ("clock window ahead", r"interval '60 seconds'", 2),
    ("clock window behind", r"interval '300 seconds'", 2),
    ("even epoch shapes", r"lock_epoch % 2 = 0", 2),
    ("odd epoch shapes", r"lock_epoch % 2 = 1", 4),
]

# The exact append-after-grants ACL of slice 0020: PUBLIC
# revoked on the three tables and four functions, the app role
# granted exactly the guard-gated privileges, the worker role
# granted nothing. Parsed with the same matrix parser as
# bootstrap 0000 and slice 0019.
EXPECTED_GRANTS_0020 = {
    ("select", "app.account_locks", "duetvault_app"),
    ("insert", "app.account_locks", "duetvault_app"),
    ("update", "app.account_locks", "duetvault_app"),
    ("select", "app.account_lock_operations",
     "duetvault_app"),
    ("insert", "app.account_lock_operations",
     "duetvault_app"),
    ("select", "app.account_unlock_initiate_history",
     "duetvault_app"),
    ("insert", "app.account_unlock_initiate_history",
     "duetvault_app"),
    ("delete", "app.account_unlock_initiate_history",
     "duetvault_app"),
}
EXPECTED_REVOKES_0020 = {
    ("all", "table app.account_locks", "public"),
    ("all", "table app.account_lock_operations", "public"),
    ("all", "table app.account_unlock_initiate_history",
     "public"),
    ("all", "function app.guard_account_locks()", "public"),
    ("all", "function app.guard_account_lock_operations()",
     "public"),
    ("all",
     "function app.guard_account_unlock_initiate_history()",
     "public"),
    ("all", "function app.validate_account_lock()", "public"),
}


def validate_0020(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0020."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0020 no ALTER in slice 0020 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0020 ")
    check("append-after-grants" in lower
          and "0019 is immutable" in lower
          and "20:0020_account_lock.sql" in lower,
          "0020 header states the append-after-grants shape")
    check("never unlocked" in lower
          and "backfills nothing" in lower,
          "0020 header states genesis fail-closed, no backfill")
    _check_guard_markers(
        check, sql, "0020",
        ("AL-B1", "AL-B2", "AL-B3", "AL-B4", "AL-B5", "AL-B6",
         "AL-B7"))

    check(kinds == EXPECTED_KINDS_0020,
          f"0020 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0020, "0020 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0020, EXPECTED_COLUMNS_0020,
        EXPECTED_CONSTRAINTS_0020, "0020 ",
        f"0020 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "base_generation",
                   "resulting_current", "fence", "sequence"):
        check(absent not in scan,
              f"0020 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0020,
          "0020 deadline plus history indexes only "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0020,
        "0020 ", "0020 no SET other than search_path pins")
    # Guard rejections reuse the one generic guard_fail; the
    # only RAISE EXCEPTION statements are the seven preflight
    # raises with their one generic message.
    check(flat.count("PERFORM app.guard_fail()") == 13
          and flat.count("RAISE EXCEPTION") == 7
          and flat.count(
              "RAISE EXCEPTION "
              "'duetvault account lock preflight failed'") == 7,
          "0020 guard errors reuse guard_fail, preflight raises "
          "are the seven generic ones")
    check("DETAIL" not in code,
          "0020 no DETAIL in guard errors")
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0020,
                    "0020 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 3,
          "0020 deferred: three bundle-validator constraint "
          "triggers only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0020,
        EXPECTED_RETURN_COUNTS_0020, len(EXPECTED_TRIGGERS_0020),
        "0020 ", "0020 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0020, BOUND_MARKERS_0020,
                   "0020 ")
    head_guard_body = strip_sql(function_bodies.get(
        "guard_account_locks", ""), strip_strings=False)
    check(flat.count("FOR SHARE") == 4
          and flat.count("FROM app.accounts") == 1
          and "FROM app.accounts" in head_guard_body
          and "account_lock_operations" not in head_guard_body
          and "FROM app.spaces" not in flat
          and "FROM app.account_devices" not in flat,
          "0020 guards read only the accounts created instant "
          "at genesis and their own head row (authority is the "
          "caller's side)")

    _check_references_and_instants(check, scan, "0020 ",
                                   expected_references=7)

    # Forbidden words and phrases, with two preflight-only
    # exceptions pinned by exact count instead: quote_ident
    # appears only in the two empty-search_path pins of the
    # preflight (as in slice 0019, never dynamic SQL), and
    # IF NOT EXISTS only as its schema-owner assert (never a
    # create-if-missing).
    for word in FORBIDDEN_WORDS_0020:
        check(re.search(rf"\b{word}\b", scan) is None,
              f"0020 absent in code: {word!r}")
    for phrase in FORBIDDEN_PHRASES:
        if phrase in ("if not exists", "quote_ident"):
            continue
        check(phrase not in scan,
              f"0020 absent in code: {phrase!r}")
    for pattern, label in FORBIDDEN_PATTERNS:
        check(re.search(pattern, scan) is None,
              f"0020 absent in code: {label}")
    check(scan.count("quote_ident") == 2
          and scan.count("if not exists") == 1,
          "0020 quote_ident and IF NOT EXISTS only in the "
          "preflight pins")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0020 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0020 absent in code: '*_token' identifier")
    # PUBLIC appears only as the revoke target of the seven
    # append-after-grants revokes, and the parsed grant/revoke
    # matrices are exact: no worker grant, no delete on the head
    # or operations, no update on operations or history, no
    # grant option, no ALL PRIVILEGES, no TRUNCATE, REFERENCES,
    # TRIGGER or MAINTAIN privilege.
    check(len(re.findall(r"\bpublic\b", scan)) == 7
          and scan.count("from public") == 7,
          "0020 PUBLIC only as the seven revoke targets")
    statements = _grant_statements(sql)
    grant_matrix, grant_unparsed = _parse_grant_matrix(
        statements, "grant")
    revoke_matrix, revoke_unparsed = _parse_grant_matrix(
        statements, "revoke")
    check(grant_matrix == EXPECTED_GRANTS_0020
          and not grant_unparsed,
          "0020 grant matrix exact, app only "
          f"(found {sorted(grant_matrix)}, "
          f"unparsed {grant_unparsed})")
    check(revoke_matrix == EXPECTED_REVOKES_0020
          and not revoke_unparsed,
          "0020 revoke matrix exact, PUBLIC only "
          f"(found {sorted(revoke_matrix)}, "
          f"unparsed {revoke_unparsed})")
    check("duetvault_worker" not in scan
          and "with grant option" not in scan
          and "all privileges" not in scan
          and re.search(r"\btruncate\b|\bmaintain\b",
                        scan) is None,
          "0020 no worker grant, grant option, ALL PRIVILEGES "
          "or TRUNCATE/MAINTAIN privilege")
    check(sorted(set(re.findall(r"\bduetvault_[a-z_]+\b",
                                 scan))) == ["duetvault_app"],
          "0020 only the app role is named in code")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0020, EXPECTED_INDEXES_0020,
        EXPECTED_TRIGGERS_0020, EXPECTED_TABLES_0020,
        EXPECTED_FUNCTIONS_0020,
        "0020 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0020 identifiers fit the 63-byte PostgreSQL limit",
        "0020 ")

    # Parentheses balance plus dollar-quote pairing: the four
    # functions and the one preflight DO block.
    depth, balanced = 0, True
    for char in bare:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            balanced = False
            break
    check(balanced and depth == 0,
          "0020 parentheses are balanced")
    check(bare.count("$$") == 2 * (len(EXPECTED_FUNCTIONS_0020)
                                   + 1),
          "0020 dollar-quote markers pair with function and "
          "preflight inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0020(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0020."""
    once = _fixture_once(sql, "0020 ")
    nth = _fixture_nth(sql, "0020 ")

    def add_column(column: str) -> str:
        return once(
            "    account_id uuid NOT NULL,\n"
            "    state_kind text NOT NULL,",
            "    account_id uuid NOT NULL,\n"
            f"    {column} text,\n"
            "    state_kind text NOT NULL,")

    fixtures = [
        ("0020 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"),
         True),
        ("0020 genesis locked allowed rejected",
         once("OR NEW.state_kind <> 'unlocked'",
              "OR NEW.state_kind = 'unlocked'"), True),
        ("0020 genesis epoch 1 allowed rejected",
         once("OR NEW.lock_epoch <> 0",
              "OR NEW.lock_epoch <> 1"), True),
        ("0020 genesis with an episode axis allowed rejected",
         once("NEW.unlock_initiator_device_id\n"
              "            ) <> 0",
              "NEW.unlock_initiator_device_id\n"
              "            ) = 0"), True),
        ("0020 genesis with a last operation allowed rejected",
         once("NEW.last_operation_actor_device_id\n"
              "            ) <> 0",
              "NEW.last_operation_actor_device_id\n"
              "            ) = 0"), True),
        ("0020 genesis created apart from event rejected",
         once("OR NEW.created_at <> NEW.last_event_at",
              "OR NEW.created_at < NEW.last_event_at"), True),
        ("0020 genesis created apart from account rejected",
         once("OR NEW.created_at <> account_created_at",
              "OR NEW.created_at < account_created_at"), True),
        ("0020 genesis account read without share lock "
         "rejected",
         nth("        FOR SHARE;", ";", 1), True),
        ("0020 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0020 operation identifier reuse allowed rejected",
         once("IS NOT DISTINCT FROM OLD.last_operation_id",
              "IS DISTINCT FROM OLD.last_operation_id"), True),
        ("0020 event instant moving backwards allowed "
         "rejected",
         once("OR NEW.last_event_at < OLD.last_event_at",
              "OR NEW.last_event_at < OLD.last_event_at "
              "- interval '1 second'"), True),
        ("0020 lock from locked allowed rejected",
         once("OLD.state_kind = 'unlocked'\n"
              "                AND NEW.state_kind = 'locked'",
              "OLD.state_kind = 'locked'\n"
              "                AND NEW.state_kind = 'locked'"),
         True),
        ("0020 initiate from pending allowed rejected",
         once("OLD.state_kind = 'locked'\n"
              "                AND NEW.state_kind = "
              "'unlock_pending'",
              "OLD.state_kind = 'unlock_pending'\n"
              "                AND NEW.state_kind = "
              "'unlock_pending'"), True),
        ("0020 cancel at deadline allowed rejected",
         once("AND NEW.last_event_at < OLD.unlock_deadline",
              "AND NEW.last_event_at <= OLD.unlock_deadline"),
         True),
        ("0020 effectuate before deadline allowed rejected",
         once("AND NEW.last_event_at >= OLD.unlock_deadline",
              "AND NEW.last_event_at > OLD.unlock_deadline"),
         True),
        ("0020 epoch step dropped on lock rejected",
         nth("AND NEW.lock_epoch = OLD.lock_epoch + 1",
             "AND NEW.lock_epoch = OLD.lock_epoch", 1), True),
        ("0020 epoch step dropped on effectuate rejected",
         nth("AND NEW.lock_epoch = OLD.lock_epoch + 1",
             "AND NEW.lock_epoch = OLD.lock_epoch", 2), True),
        ("0020 deadline wait shortened rejected",
         once("- EXTRACT(EPOCH FROM unlock_initiated_at)\n"
              "                = 86400",
              "- EXTRACT(EPOCH FROM unlock_initiated_at)\n"
              "                = 86399"), True),
        ("0020 history cap widened to four rejected",
         once("OR history_count > 3", "OR history_count > 4"),
         True),
        ("0020 history span widened rejected",
         once("- EXTRACT(EPOCH FROM history_min) >= 86400",
              "- EXTRACT(EPOCH FROM history_min) > 86400"),
         True),
        ("0020 retention floor lowered rejected",
         once("- EXTRACT(EPOCH FROM OLD.initiated_at)\n"
              "                < 86400",
              "- EXTRACT(EPOCH FROM OLD.initiated_at)\n"
              "                < 0"), True),
        ("0020 history insert unpinned from head rejected",
         nth("OR head_row.last_operation_id\n"
             "                IS DISTINCT FROM NEW.operation_id",
             "OR head_row.last_operation_id\n"
             "                IS NOT DISTINCT FROM "
             "NEW.operation_id", 2), True),
        ("0020 operation insert unpinned from head rejected",
         once("OR head_row.generation <> NEW.resulting_generation",
              "OR head_row.generation < NEW.resulting_generation"),
         True),
        ("0020 validator operation demand dropped rejected",
         once("AND resulting_generation = NEW.generation",
              "AND resulting_generation >= NEW.generation"),
         True),
        ("0020 generation floor history term dropped rejected",
         once("< 1 + head_row.lock_epoch + history_count",
              "< 1 + head_row.lock_epoch"), True),
        ("0020 validator initiate history gate flipped to "
         "cancel rejected",
         once("AND NEW.last_operation_kind = "
              "'unlock_initiated'",
              "AND NEW.last_operation_kind = "
              "'unlock_cancelled'"), True),
        ("0020 validator initiate history operation unpinned "
         "rejected",
         nth("AND operation_id = NEW.last_operation_id",
             "AND operation_id <> NEW.last_operation_id", 2),
         True),
        ("0020 validator initiate history instant widened "
         "rejected",
         once("AND initiated_at = NEW.last_event_at",
              "AND initiated_at <= NEW.last_event_at"), True),
        ("0020 validator initiate history account unpinned "
         "rejected",
         once("FROM app.account_unlock_initiate_history\n"
              "            WHERE account_id = "
              "subject_account_id\n"
              "                AND operation_id = "
              "NEW.last_operation_id",
              "FROM app.account_unlock_initiate_history\n"
              "            WHERE account_id <> "
              "subject_account_id\n"
              "                AND operation_id = "
              "NEW.last_operation_id"), True),
        ("0020 validator prune exception kind flipped to "
         "cancel rejected",
         once("AND operation_kind = 'unlock_initiated'\n"
              "                AND EXTRACT(EPOCH FROM "
              "occurred_at)",
              "AND operation_kind = 'unlock_cancelled'\n"
              "                AND EXTRACT(EPOCH FROM "
              "occurred_at)"), True),
        ("0020 validator prune exception threshold lowered "
         "rejected",
         once("- EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                    >= 86400",
              "- EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                    >= 0"), True),
        ("0020 validator prune exception boundary raised "
         "rejected",
         once("- EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                    >= 86400",
              "- EXTRACT(EPOCH FROM NEW.last_event_at)\n"
              "                    > 86400"), True),
        ("0020 validator subject from NEW on delete rejected",
         once("subject_account_id := OLD.account_id;",
              "subject_account_id := NEW.account_id;"), True),
        ("0020 validator delete branch flipped to insert "
         "rejected",
         once("IF TG_OP = 'DELETE' THEN\n"
              "        subject_account_id := OLD.account_id;",
              "IF TG_OP = 'INSERT' THEN\n"
              "        subject_account_id := OLD.account_id;"),
         True),
        ("0020 validator head lookup back to NEW rejected",
         once("    SELECT * INTO head_row\n"
              "    FROM app.account_locks\n"
              "    WHERE account_id = subject_account_id;",
              "    SELECT * INTO head_row\n"
              "    FROM app.account_locks\n"
              "    WHERE account_id = NEW.account_id;"), True),
        ("0020 preflight row count lowered to 19 rejected",
         once("FROM migration.applied_migrations) <> 20",
              "FROM migration.applied_migrations) <> 19"), True),
        ("0020 preflight own state row renamed rejected",
         once("'20:0020_account_lock.sql'",
              "'20:0020_account_locks.sql'"), True),
        ("0020 preflight session check dropped rejected",
         once("IF session_user <> 'duetvault_migrator'",
              "IF session_user <> 'duetvault_app'"), True),
        ("0020 worker grant added rejected",
         once("GRANT SELECT, INSERT, UPDATE ON app.account_locks",
              "GRANT SELECT ON app.account_locks "
              "TO duetvault_worker;\n"
              "GRANT SELECT, INSERT, UPDATE "
              "ON app.account_locks"),
         True),
        ("0020 head delete grant added rejected",
         once("GRANT SELECT, INSERT, UPDATE ON app.account_locks",
              "GRANT SELECT, INSERT, UPDATE, DELETE "
              "ON app.account_locks"), True),
        ("0020 operations update grant added rejected",
         once("GRANT SELECT, INSERT ON "
              "app.account_lock_operations",
              "GRANT SELECT, INSERT, UPDATE ON "
              "app.account_lock_operations"), True),
        ("0020 public revoke dropped rejected",
         once("REVOKE ALL ON TABLE app.account_locks "
              "FROM PUBLIC;\n", ""), True),
        ("0020 grant option added rejected",
         once("ON app.account_unlock_initiate_history "
              "TO duetvault_app;",
              "ON app.account_unlock_initiate_history "
              "TO duetvault_app WITH GRANT OPTION;"), True),
        ("0020 secret column added rejected",
         add_column("secret_note"), True),
        ("0020 updated_at column added rejected",
         add_column("updated_at"), True),
        ("0020 alter added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_locks "
              "ADD CONSTRAINT ck_extra CHECK (true);\n"
              "\nCOMMIT;"), True),
        ("0020 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- alter token email assertion evidence "
              "secret\n\nCOMMIT;"), False),
        ("0020 reformat-only accepted",
         once("CREATE TABLE app.account_locks (\n"
              "    account_id uuid NOT NULL,",
              'create\n    table "app"."account_locks" (\n'
              '        "account_id"   uuid   NOT NULL,'),
         False),
    ]
    fixtures += _dollar_quote_comment_fixtures(sql, "0020 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(
        sql, "0020 ")
    _assert_fixtures_mutated(sql, fixtures, "0020 ")
    return fixtures



# ---------------------------------------------------------------------
# Bootstrap 0000 (roles) and slice 0019 (grants). Neither file
# creates a schema object or inserts a state row (only the
# future executor inserts into migration.applied_migrations,
# parameterised, in the migration's own transaction); both are
# checked by a closed statement whitelist instead of the
# classify() inventories above: every
# top-level statement must match one exact normalized form or one
# grant/revoke pattern whose parsed (privilege, object, grantee)
# matrix is compared exactly, statement and whole-file hashes are
# frozen, and the 0019 preflight inventory is cross-checked
# against the frozen 0001..0018 inventories (46 tables, 69
# functions, 136 indexes -- 76 explicit CREATE INDEX plus 60
# constraint-backed (43 PRIMARY KEY + 17 UNIQUE) -- and 92
# triggers) plus the exact migration state inventory (one
# table, PK index, four columns/constraints, owner-only ACL,
# 19 applied rows parsed explicitly below because the name
# array regex does not capture digits). The app definition
# hashes never include the state table. Comments are stripped with
# the same lexing as every other slice (dollar-quoted bodies are
# extracted verbatim to their true closing tag first, then the
# extracted interior is stripped in a separate pass), so comment
# and reformat noise is accepted while a ``$$`` hidden in a body
# comment still ends the body exactly where PostgreSQL ends it
# and exposes whatever follows as outer code. That equivalence
# is deliberately narrow, not full PostgreSQL equivalence:
# normalize() does not fold a renamed dollar-quote tag
# (``$$`` -> ``$body$``), E'' escape strings, U&'' unicode
# escape strings, string-literal concatenation across lines,
# or a leading BOM, so each of those rejects fail-closed here
# (marker/hash mismatch) even where PostgreSQL would treat it
# as the same statement -- the runner sends both files
# byte-identical (UTF8, LF, no BOM) anyway, and mutation
# fixtures pin every one of those rejections. Nothing here
# loosens any 0001..0018 inventory or hash.
# ---------------------------------------------------------------------

BOOTSTRAP_0000 = (Path(__file__).resolve().parent / "bootstrap"
                  / "0000_roles.sql")
MIGRATION_0019 = MIGRATIONS_DIR / "0019_grants.sql"

GRANT_ROLES = ["duetvault_owner", "duetvault_migrator",
               "duetvault_app", "duetvault_worker"]
# The 16 tables the app role may never UPDATE: append-only
# ledgers/marks/refs plus the two worker-owned delivery tables.
GRANT_NO_UPDATE_TABLES = {
    "lease_lineage", "owner_approval_consumptions",
    "account_operation_ledger_entries",
    "space_operation_ledger_entries", "tombstones",
    "account_audit_log_entries", "space_audit_log_entries",
    "account_quota_ledger_markers",
    "notification_delivery_undeleted_refs",
    "account_vault_backup_pruned_marks",
    "account_access_ticket_revocation_marks",
    "account_access_ticket_mark_served",
    "account_access_ticket_mark_charges",
    "account_access_ticket_refs", "outbox_events",
    "notification_deliveries",
}
# The only 7 tables the app role may DELETE from, each already
# gated by a guard purge path.
GRANT_DELETE_TABLES = {
    "account_device_directive_entries",
    "account_audit_log_entries", "space_audit_log_entries",
    "account_quota_ledger_entries",
    "account_quota_ledger_markers",
    "account_vault_backup_snapshots",
    "account_access_ticket_entries",
}
_ALL_TABLES_0001_0018 = sorted(
    EXPECTED_TABLES | EXPECTED_TABLES_0002 | EXPECTED_TABLES_0003
    | EXPECTED_TABLES_0004 | EXPECTED_TABLES_0005
    | EXPECTED_TABLES_0006 | EXPECTED_TABLES_0007
    | EXPECTED_TABLES_0008 | EXPECTED_TABLES_0009
    | EXPECTED_TABLES_0010 | EXPECTED_TABLES_0011
    | EXPECTED_TABLES_0012 | EXPECTED_TABLES_0013
    | EXPECTED_TABLES_0014 | EXPECTED_TABLES_0015
    | EXPECTED_TABLES_0016 | EXPECTED_TABLES_0017
    | EXPECTED_TABLES_0018)
_ALL_FUNCTIONS_0001_0018 = sorted(
    EXPECTED_FUNCTIONS + EXPECTED_FUNCTIONS_0002
    + EXPECTED_FUNCTIONS_0003 + EXPECTED_FUNCTIONS_0004
    + EXPECTED_FUNCTIONS_0005 + EXPECTED_FUNCTIONS_0006
    + EXPECTED_FUNCTIONS_0007 + EXPECTED_FUNCTIONS_0008
    + EXPECTED_FUNCTIONS_0009 + EXPECTED_FUNCTIONS_0010
    + EXPECTED_FUNCTIONS_0011 + EXPECTED_FUNCTIONS_0012
    + EXPECTED_FUNCTIONS_0013 + EXPECTED_FUNCTIONS_0014
    + EXPECTED_FUNCTIONS_0015 + EXPECTED_FUNCTIONS_0016
    + EXPECTED_FUNCTIONS_0017 + EXPECTED_FUNCTIONS_0018)
_ALL_EXPLICIT_INDEXES_0001_0018 = sorted(
    EXPECTED_INDEXES | EXPECTED_INDEXES_0002
    | EXPECTED_INDEXES_0003 | EXPECTED_INDEXES_0004
    | EXPECTED_INDEXES_0005 | EXPECTED_INDEXES_0006
    | EXPECTED_INDEXES_0007 | EXPECTED_INDEXES_0008
    | EXPECTED_INDEXES_0009 | EXPECTED_INDEXES_0010
    | EXPECTED_INDEXES_0011 | EXPECTED_INDEXES_0012
    | EXPECTED_INDEXES_0013 | EXPECTED_INDEXES_0014
    | EXPECTED_INDEXES_0015 | EXPECTED_INDEXES_0016
    | EXPECTED_INDEXES_0017 | EXPECTED_INDEXES_0018)

# ---------------------------------------------------------------------
# Slice 0021 (account recovery key attempts), the second
# append-after-grants slice: own inventories, hashes, markers
# and fixtures like slice 0020, plus its preflight DO block and
# ACL statements hash-frozen by position and its grant/revoke
# matrices parsed exact. Nothing here loosens any 0001..0020
# inventory, hash or grant matrix.
# ---------------------------------------------------------------------

EXPECTED_COLUMNS_0021 = {'account_recovery_key_attempt_refs': [('account_id', 'uuid', True),
                                       ('identifier', 'uuid', True),
                                       ('identifier_kind',
                                        'text',
                                        True),
                                       ('purpose', 'text', False),
                                       ('recovery_key_version',
                                        'bigint',
                                        True),
                                       ('resulting_generation',
                                        'bigint',
                                        True),
                                       ('recorded_at',
                                        'timestamptz',
                                        True)],
 'account_recovery_key_attempts': [('account_id', 'uuid', True),
                                   ('recovery_key_version',
                                    'bigint',
                                    True),
                                   ('consecutive_failures',
                                    'bigint',
                                    True),
                                   ('last_failure_at',
                                    'timestamptz',
                                    False),
                                   ('cooldown_until',
                                    'timestamptz',
                                    False),
                                   ('in_flight_attempt_id',
                                    'uuid',
                                    False),
                                   ('in_flight_purpose', 'text', False),
                                   ('in_flight_begun_at',
                                    'timestamptz',
                                    False),
                                   ('last_attempt_id', 'uuid', False),
                                   ('last_attempt_outcome',
                                    'text',
                                    False),
                                   ('last_event_at',
                                    'timestamptz',
                                    True),
                                   ('generation', 'bigint', True),
                                   ('last_mutation_kind',
                                    'text',
                                    False),
                                   ('last_mutation_id', 'uuid', False)]}
EXPECTED_CONSTRAINTS_0021 = {'account_recovery_key_attempt_refs': ['pk_account_recovery_key_attempt_refs',
                                       'fk_account_recovery_key_attempt_refs_head',
                                       'ck_account_recovery_key_attempt_refs_ids_not_nil',
                                       'ck_account_recovery_key_attempt_refs_kind',
                                       'ck_account_recovery_key_attempt_refs_purpose',
                                       'ck_account_recovery_key_attempt_refs_version',
                                       'ck_account_recovery_key_attempt_refs_generation',
                                       'ck_account_recovery_key_attempt_refs_whole_seconds',
                                       'ck_account_recovery_key_attempt_refs_matrix'],
 'account_recovery_key_attempts': ['pk_account_recovery_key_attempts',
                                   'fk_account_recovery_key_attempts_account',
                                   'ck_account_recovery_key_attempts_ids_not_nil',
                                   'ck_account_recovery_key_attempts_version',
                                   'ck_account_recovery_key_attempts_failures',
                                   'ck_account_recovery_key_attempts_generation',
                                   'ck_account_recovery_key_attempts_purpose',
                                   'ck_account_recovery_key_attempts_outcome',
                                   'ck_account_recovery_key_attempts_mutation_kind',
                                   'ck_account_recovery_key_attempts_whole_seconds',
                                   'ck_account_recovery_key_attempts_chain',
                                   'ck_account_recovery_key_attempts_in_flight',
                                   'ck_account_recovery_key_attempts_last',
                                   'ck_account_recovery_key_attempts_mutation',
                                   'ck_account_recovery_key_attempts_floor']}
EXPECTED_TABLES_0021 = set(EXPECTED_COLUMNS_0021)
EXPECTED_INDEXES_0021 = set()
EXPECTED_FUNCTIONS_0021 = ['guard_account_recovery_key_attempts',
 'guard_account_recovery_key_attempt_refs',
 'validate_account_recovery_key_attempts']
EXPECTED_TRIGGERS_0021 = {'trg_account_recovery_key_attempt_refs_guard': (False,
                                                 'BEFORE INSERT OR '
                                                 'UPDATE OR DELETE',
                                                 'account_recovery_key_attempt_refs',
                                                 False,
                                                 'guard_account_recovery_key_attempt_refs'),
 'trg_account_recovery_key_attempt_refs_valid': (True,
                                                 'AFTER INSERT',
                                                 'account_recovery_key_attempt_refs',
                                                 True,
                                                 'validate_account_recovery_key_attempts'),
 'trg_account_recovery_key_attempts_guard': (False,
                                             'BEFORE INSERT OR UPDATE '
                                             'OR DELETE',
                                             'account_recovery_key_attempts',
                                             False,
                                             'guard_account_recovery_key_attempts'),
 'trg_account_recovery_key_attempts_valid': (True,
                                             'AFTER INSERT OR UPDATE',
                                             'account_recovery_key_attempts',
                                             True,
                                             'validate_account_recovery_key_attempts')}
EXPECTED_HASHES_0021 = {'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_generation': '21fb14fd340b407f',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_ids_not_nil': 'c40a81e4339120ce',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_kind': '5e9d703a12dc60f4',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_matrix': '5f3aa978a1eb1cce',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_purpose': '3f3ce61b3cd5251f',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_version': '59270559139ac028',
 'constraint:account_recovery_key_attempt_refs.ck_account_recovery_key_attempt_refs_whole_seconds': 'efa450aff0ad85dc',
 'constraint:account_recovery_key_attempt_refs.fk_account_recovery_key_attempt_refs_head': '338f460aadc02cc4',
 'constraint:account_recovery_key_attempt_refs.pk_account_recovery_key_attempt_refs': '3b10d77261a230d2',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_chain': '0adc7af0abdefaa8',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_failures': '3046f55d8ea2bec5',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_floor': '430df7e9989f96fa',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_generation': '89ff77b84cf19abf',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_ids_not_nil': '6d658e7adcfc17d6',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_in_flight': '6b8c43f98a31782b',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_last': '99bc1559291298b4',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_mutation': 'd9b9c1043b0bf868',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_mutation_kind': '111ee7b5f82a3cfc',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_outcome': 'b75b84cb7bb04b2b',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_purpose': '5bf59ed844de2298',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_version': 'a62ab86bddade764',
 'constraint:account_recovery_key_attempts.ck_account_recovery_key_attempts_whole_seconds': '0368f2ad8b487d23',
 'constraint:account_recovery_key_attempts.fk_account_recovery_key_attempts_account': 'd2d16af6a140dc1a',
 'constraint:account_recovery_key_attempts.pk_account_recovery_key_attempts': 'f7f260051b13882c',
 'function-body:guard_account_recovery_key_attempt_refs': '52fbe0c27074e532',
 'function-body:guard_account_recovery_key_attempts': '0aa4940e406ce9c2',
 'function-body:validate_account_recovery_key_attempts': '798e6160612890c6',
 'function:guard_account_recovery_key_attempt_refs': '0d38a14a46a677bb',
 'function:guard_account_recovery_key_attempts': '773aea9b4353bbf2',
 'function:validate_account_recovery_key_attempts': 'fae6dcec4177b27d',
 'migration:normalized': 'dfa5c5489291966b',
 'statement:begin': 'e6f07d43b5c21db0',
 'statement:commit': '9505cacb7c710ed1',
 'statement:do:0': '1bbabebcf3558825',
 'statement:grant:0': '32fecb7474bfe713',
 'statement:grant:1': '46b2520c7f047dfd',
 'statement:revoke:0': '3fd3081d166b6852',
 'statement:revoke:1': 'dbf0534fec0462b4',
 'statement:revoke:2': '5e6aa3c09fd6ecd9',
 'statement:revoke:3': '94b80d5911b8ec29',
 'statement:revoke:4': 'bcf941c8ff7d7a81',
 'table:account_recovery_key_attempt_refs': '56c16d15faa6d4e1',
 'table:account_recovery_key_attempts': '228c5a69d173909f',
 'trigger:trg_account_recovery_key_attempt_refs_guard': '2dac00ee23e5af78',
 'trigger:trg_account_recovery_key_attempt_refs_valid': '9a9275f751883088',
 'trigger:trg_account_recovery_key_attempts_guard': '73ca6aebd74267b7',
 'trigger:trg_account_recovery_key_attempts_valid': 'f543c4bce8f26a8d'}
EXPECTED_KINDS_0021 = ['begin',
 'do',
 'table',
 'table',
 'function',
 'trigger',
 'function',
 'trigger',
 'function',
 'trigger',
 'trigger',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'revoke',
 'grant',
 'grant',
 'commit']

EXPECTED_RETURN_COUNTS_0021 = {
    'guard_account_recovery_key_attempts': 1,
    'guard_account_recovery_key_attempt_refs': 1,
    'validate_account_recovery_key_attempts': 1,
}

# Slice 0021 is append-after-grants: grant, revoke and public
# are its own ACL vocabulary, pinned exact by the parsed
# matrices in validate_0021 instead of the forbidden list.
# Every other base word stays forbidden (including "alter":
# this slice alters nothing, and "default": no column default
# may ever create a head row), plus the content, identity and
# evidence axes the attempt rows must never carry. The
# recovery_key_* identifier family is the one allowlisted
# naming family of the slice, checked by fragment scan in
# validate_0021 with that prefix stripped.
FORBIDDEN_WORDS_0021 = [
    word for word in FORBIDDEN_WORDS
    if word not in ("grant", "revoke")
] + [
    "push", "attestation", "assertion", "digest", "pii",
    "wipe", "evidence", "verification", "otp", "address",
    "session", "cookie", "credential", "payload", "content",
    "signature", "bearer", "jwt", "salt", "nonce", "endpoint",
    "url", "phone", "location", "private", "label", "manifest",
    "ciphertext",
]
MARKERS_0021 = [('RK-B1 genesis generation 1', 'NEW.generation <> 1', 1),
 ('RK-B1 genesis chain zero', 'NEW.consecutive_failures <> 0', 1),
 ('RK-B2 generation step one',
  'NEW.generation <> OLD.generation + 1',
  1),
 ('RK-B2 event instant monotonic',
  'NEW.last_event_at < OLD.last_event_at',
  1),
 ('RK-B2 fresh begin cooldown gate',
  'fresh_failures = 0 OR now_epoch >= EXTRACT(EPOCH FROM '
  'OLD.cooldown_until)',
  1),
 ('RK-B2 begin after expire cooldown gate',
  'expire_failures = 0 OR now_epoch >= expire_epoch + expire_schedule',
  1),
 ('RK-B2 outcome inside TTL', 'now_epoch < expire_epoch', 2),
 ('RK-B2 expiry observed at or after TTL',
  'now_epoch >= expire_epoch',
  4),
 ('RK-B2 rotation version step one',
  'NEW.recovery_key_version = OLD.recovery_key_version + 1',
  2),
 ('RK-B2 counting overflow ceiling', '< max_failures', 3),
 ('RK-B3 reference guard begun head',
  "head_row.last_mutation_kind = 'attempt_begun'",
  1),
 ('RK-B3 reference guard rotated head',
  "head_row.last_mutation_kind = 'key_rotated'",
  1),
 ('RK-B6 validator genesis skipped',
  'NEW.last_mutation_kind IS NOT NULL',
  1),
 ('RK-B6 validator in-flight reference exact',
  'identifier = NEW.in_flight_attempt_id AND identifier_kind = '
  "'attempt' AND purpose = NEW.in_flight_purpose",
  1),
 ('RK-B6 validator rotation reference exact',
  "identifier = NEW.last_mutation_id AND identifier_kind = 'rotation'",
  1),
 ('RK-B6 validator last attempt reference',
  "identifier = NEW.last_attempt_id AND identifier_kind = 'attempt' )",
  1),
 # Semantic markers for the groups whose fixtures must fail
 # on meaning, not only on the frozen hash: validator
 # reference demands, reference-guard pins, the composite
 # refs primary key, identifier distinctness and the
 # generation floor. mutation_fixtures_0021 asserts a
 # non-hash failure for the listed fixtures of these groups.
 ('RK-B6 validator in-flight demand gate',
  'NEW.in_flight_attempt_id IS NOT NULL AND NOT EXISTS', 1),
 ('RK-B6 validator rotation demand gate',
  "NEW.last_mutation_kind = 'key_rotated' AND NOT EXISTS", 1),
 ('RK-B6 validator expire/outcome demand gate',
  "NEW.last_mutation_kind IN ( 'attempt_expired', "
  "'outcome_succeeded', 'outcome_failed' ) AND NOT EXISTS", 1),
 ('RK-B6 validator last attempt demand gate',
  'NEW.last_attempt_id IS NOT NULL AND NOT EXISTS', 1),
 ('RK-B6 validator in-flight reference pin exact',
  'account_id = NEW.account_id AND identifier = '
  'NEW.in_flight_attempt_id AND identifier_kind = '
  "'attempt' AND purpose = NEW.in_flight_purpose AND "
  'recovery_key_version = NEW.recovery_key_version AND '
  'resulting_generation = NEW.generation AND recorded_at = '
  'NEW.in_flight_begun_at', 1),
 ('RK-B6 validator rotation reference pin exact',
  'account_id = NEW.account_id AND identifier = '
  'NEW.last_mutation_id AND identifier_kind = '
  "'rotation' AND purpose IS NULL AND "
  'recovery_key_version = NEW.recovery_key_version AND '
  'resulting_generation = NEW.generation AND recorded_at = '
  'NEW.last_event_at', 1),
 ('RK-B6 validator expire/outcome reference pin exact',
  'account_id = NEW.account_id AND identifier = '
  'NEW.last_attempt_id AND identifier_kind = '
  "'attempt' AND recovery_key_version = "
  'NEW.recovery_key_version AND resulting_generation = '
  'NEW.generation - 1', 1),
 ('RK-B6 validator queued reference not ahead of head',
  'NEW.resulting_generation > head_row.generation OR '
  'NEW.recovery_key_version > head_row.recovery_key_version '
  'OR NEW.recorded_at > head_row.last_event_at', 1),
 ('RK-B3 reference guard head read share-locked by account',
  'WHERE account_id = NEW.account_id FOR SHARE', 2),
 ('RK-B3 reference guard attempt pin exact',
  "head_row.last_mutation_kind = 'attempt_begun' AND "
  'head_row.last_mutation_id = NEW.identifier AND '
  'head_row.in_flight_attempt_id = NEW.identifier AND '
  'head_row.in_flight_purpose = NEW.purpose AND '
  'head_row.recovery_key_version = NEW.recovery_key_version '
  'AND head_row.generation = NEW.resulting_generation AND '
  'head_row.in_flight_begun_at = NEW.recorded_at', 1),
 ('RK-B3 reference guard rotation pin exact',
  "head_row.last_mutation_kind = 'key_rotated' AND "
  'head_row.last_mutation_id = NEW.identifier AND '
  'NEW.purpose IS NULL AND head_row.recovery_key_version = '
  'NEW.recovery_key_version AND head_row.generation = '
  'NEW.resulting_generation AND head_row.last_event_at = '
  'NEW.recorded_at AND head_row.consecutive_failures = 0 AND '
  'head_row.in_flight_attempt_id IS NULL', 1),
 ('RK-B3 refs primary key composite account identifier',
  'pk_account_recovery_key_attempt_refs PRIMARY KEY '
  '(account_id, identifier)', 1),
 ('RK-B4 check in-flight distinct from last attempt',
  'in_flight_attempt_id <> last_attempt_id', 1),
 ('RK-B4 check mutation distinct from last attempt',
  'last_mutation_id <> last_attempt_id', 2),
 ('RK-B2 branch new attempt distinct from last attempt',
  'NEW.in_flight_attempt_id IS DISTINCT FROM '
  'OLD.last_attempt_id', 2),
 ('RK-B2 branch fresh begin distinct from recorded mutation',
  'NEW.in_flight_attempt_id IS DISTINCT FROM '
  'OLD.last_mutation_id', 1),
 ('RK-B2 branch begin-after-expire distinct from expired',
  'NEW.in_flight_attempt_id IS DISTINCT FROM '
  'OLD.in_flight_attempt_id', 1),
 ('RK-B2 branch rotation distinct from expired attempt',
  'NEW.last_mutation_id IS DISTINCT FROM '
  'OLD.in_flight_attempt_id', 1),
 ('RK-B2 branch rotation distinct from last attempt',
  'NEW.last_mutation_id IS DISTINCT FROM OLD.last_attempt_id',
  2),
 ('RK-B2 branch rotation distinct from recorded mutation',
  'NEW.last_mutation_id IS DISTINCT FROM OLD.last_mutation_id',
  1),
 ('RK-B4 generation floor exact failed three succeeded four',
  'generation >= CASE WHEN consecutive_failures > 0 THEN '
  'consecutive_failures + 2 WHEN in_flight_attempt_id IS NOT '
  "NULL AND last_attempt_outcome = 'failed' THEN 3 WHEN "
  'in_flight_attempt_id IS NOT NULL AND last_attempt_id IS '
  'NOT NULL THEN 4 WHEN in_flight_attempt_id IS NOT NULL '
  'THEN 2 WHEN last_attempt_id IS NOT NULL THEN 3 ELSE 1 '
  'END', 1),
 ('preflight exact 21 applied rows', '<> 21', 1),
 ('preflight own state row',
  "'21:0021_account_recovery_key_attempts.sql'",
  1),
 ('preflight migrator session',
  "session_user <> 'duetvault_migrator'",
  1),
 ('preflight owner role', "current_user <> 'duetvault_owner'", 1)]
BOUND_MARKERS_0021 = [('attempt TTL 120', '\\b120\\b', 1),
 ('failure decay 2592000', '\\b2592000\\b', 3),
 ('cooldown schedule 900', '\\b900\\b', 3),
 ('cooldown schedule 3600', '\\b3600\\b', 3),
 ('cooldown schedule 14400', '\\b14400\\b', 3),
 ('cooldown schedule 43200', '\\b43200\\b', 3),
 ('cooldown schedule cap 86400', '\\b86400\\b', 3),
 ('version and generation ceiling', '\\b1000000000\\b', 4),
 ('failure chain ceiling', '\\b4294967295\\b', 2),
 ('clock window ahead', "interval '60 seconds'", 2),
 ('clock window behind', "interval '300 seconds'", 2)]

# The exact append-after-grants ACL of slice 0021: PUBLIC
# revoked on the two tables and three functions, the app role
# granted exactly the guard-gated privileges, the worker role
# granted nothing. Parsed with the same matrix parser as
# bootstrap 0000 and slice 0019.
EXPECTED_GRANTS_0021 = {
    ("select", "app.account_recovery_key_attempts",
     "duetvault_app"),
    ("insert", "app.account_recovery_key_attempts",
     "duetvault_app"),
    ("update", "app.account_recovery_key_attempts",
     "duetvault_app"),
    ("select", "app.account_recovery_key_attempt_refs",
     "duetvault_app"),
    ("insert", "app.account_recovery_key_attempt_refs",
     "duetvault_app"),
}
EXPECTED_REVOKES_0021 = {
    ("all", "table app.account_recovery_key_attempts", "public"),
    ("all", "table app.account_recovery_key_attempt_refs",
     "public"),
    ("all",
     "function app.guard_account_recovery_key_attempts()",
     "public"),
    ("all",
     "function app.guard_account_recovery_key_attempt_refs()",
     "public"),
    ("all",
     "function app.validate_account_recovery_key_attempts()",
     "public"),
}


def validate_0021(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for slice 0021."""
    checker = _Checker()
    check = checker.check
    lower, code, bare, scan, flat, classified = _prepare(sql)
    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds, alters) = classified
    check(not alters,
          f"0021 no ALTER in slice 0021 (found {sorted(alters)})")
    for label in classify_failures:
        check(False, label)

    _check_header(check, lower, "0021 ")
    check("append-after-grants" in lower
          and "0019 is immutable" in lower
          and "21:0021_account_recovery_key_attempts.sql"
          in lower,
          "0021 header states the append-after-grants shape")
    check("unknown, never" in lower
          and "backfills nothing" in lower,
          "0021 header states lazy genesis fail-closed, "
          "no backfill")
    _check_guard_markers(
        check, sql, "0021",
        ("RK-B1", "RK-B2", "RK-B3", "RK-B4", "RK-B5", "RK-B6",
         "RK-B7"))

    check(kinds == EXPECTED_KINDS_0021,
          f"0021 statement-kind sequence exact ({kinds})")

    _check_hashes(check, objects, EXPECTED_HASHES_0021, "0021 ")

    _check_tables(
        check, tables, EXPECTED_TABLES_0021,
        EXPECTED_COLUMNS_0021, EXPECTED_CONSTRAINTS_0021,
        "0021 ",
        f"0021 table set exact (found {sorted(tables)})")
    for absent in ("updated_at", "created_at", "fence",
                   "sequence"):
        check(absent not in scan,
              f"0021 has no {absent} column or axis")

    check(set(indexes) == EXPECTED_INDEXES_0021,
          "0021 no index beyond the primary keys "
          f"(found {sorted(indexes)})")
    _check_functions(
        check, flat, code, functions, EXPECTED_FUNCTIONS_0021,
        "0021 ", "0021 no SET other than search_path pins")
    # Guard rejections reuse the one generic guard_fail; the
    # only RAISE EXCEPTION statements are the seven preflight
    # raises with their one generic message.
    check(flat.count("PERFORM app.guard_fail()") == 9
          and flat.count("RAISE EXCEPTION") == 7
          and flat.count(
              "RAISE EXCEPTION "
              "'duetvault recovery key attempts preflight "
              "failed'") == 7,
          "0021 guard errors reuse guard_fail, preflight "
          "raises are the seven generic ones")
    check("DETAIL" not in code,
          "0021 no DETAIL in guard errors")
    _check_triggers(check, triggers, EXPECTED_TRIGGERS_0021,
                    "0021 ")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 2,
          "0021 deferred: two bundle-validator constraint "
          "triggers only, no deferred foreign key")

    _check_execute_and_returns(
        check, scan, function_bodies, EXPECTED_FUNCTIONS_0021,
        EXPECTED_RETURN_COUNTS_0021, len(EXPECTED_TRIGGERS_0021),
        "0021 ", "0021 EXECUTE only as trigger EXECUTE FUNCTION")

    _check_markers(check, flat, MARKERS_0021,
                   BOUND_MARKERS_0021, "0021 ")
    head_guard_body = strip_sql(function_bodies.get(
        "guard_account_recovery_key_attempts", ""),
        strip_strings=False)
    check(flat.count("FOR SHARE") == 2
          and flat.count("FROM app.accounts") == 1
          and "FROM app.accounts" in head_guard_body
          and "account_recovery_key_attempt_refs"
          not in head_guard_body
          and "FROM app.account_locks" not in flat,
          "0021 guards read only the accounts presence at "
          "genesis and their own head row (key material and "
          "lock state are the caller's side)")

    _check_references_and_instants(check, scan, "0021 ",
                                   expected_references=2)

    # Forbidden words and phrases, with two preflight-only
    # exceptions pinned by exact count instead: quote_ident
    # appears only in the two empty-search_path pins of the
    # preflight (as in slice 0019, never dynamic SQL), and
    # IF NOT EXISTS only as its schema-owner assert (never a
    # create-if-missing). The fragment scan strips the one
    # allowlisted recovery_key_ identifier prefix before
    # judging secret-bearing fragments.
    for word in FORBIDDEN_WORDS_0021:
        check(re.search(rf"\b{word}\b", scan) is None,
              f"0021 absent in code: {word!r}")
    for phrase in FORBIDDEN_PHRASES:
        if phrase in ("if not exists", "quote_ident"):
            continue
        check(phrase not in scan,
              f"0021 absent in code: {phrase!r}")
    for pattern, label in FORBIDDEN_PATTERNS:
        check(re.search(pattern, scan) is None,
              f"0021 absent in code: {label}")
    check(scan.count("quote_ident") == 2
          and scan.count("if not exists") == 1,
          "0021 quote_ident and IF NOT EXISTS only in the "
          "preflight pins")
    check(re.search(r"\bpublic_\w+", scan) is None,
          "0021 absent in code: 'public_*' identifier")
    check(re.search(r"\b\w+_token\b", scan) is None,
          "0021 absent in code: '*_token' identifier")
    identifiers = re.findall(r"[a-z][a-z0-9_]*", scan)
    check(all(
        not any(fragment in identifier.replace(
                    "recovery_key_", "")
                for fragment in ("secret", "plaintext",
                                 "digest", "password",
                                 "token", "pii"))
        for identifier in identifiers),
        "0021 no secret-bearing identifier fragment outside "
        "the recovery_key_* allowlist")
    # PUBLIC appears only as the revoke target of the five
    # append-after-grants revokes, and the parsed grant/revoke
    # matrices are exact: no worker grant, no delete on either
    # table, no update on the references, no grant option, no
    # ALL PRIVILEGES, no TRUNCATE, REFERENCES, TRIGGER or
    # MAINTAIN privilege.
    check(len(re.findall(r"\bpublic\b", scan)) == 5
          and scan.count("from public") == 5,
          "0021 PUBLIC only as the five revoke targets")
    statements = _grant_statements(sql)
    grant_matrix, grant_unparsed = _parse_grant_matrix(
        statements, "grant")
    revoke_matrix, revoke_unparsed = _parse_grant_matrix(
        statements, "revoke")
    check(grant_matrix == EXPECTED_GRANTS_0021
          and not grant_unparsed,
          "0021 grant matrix exact, app only "
          f"(found {sorted(grant_matrix)}, "
          f"unparsed {grant_unparsed})")
    check(revoke_matrix == EXPECTED_REVOKES_0021
          and not revoke_unparsed,
          "0021 revoke matrix exact, PUBLIC only "
          f"(found {sorted(revoke_matrix)}, "
          f"unparsed {revoke_unparsed})")
    check("duetvault_worker" not in scan
          and "with grant option" not in scan
          and "all privileges" not in scan
          and re.search(r"\btruncate\b|\bmaintain\b",
                        scan) is None,
          "0021 no worker grant, grant option, ALL PRIVILEGES "
          "or TRUNCATE/MAINTAIN privilege")
    check(sorted(set(re.findall(r"\bduetvault_[a-z_]+\b",
                                 scan))) == ["duetvault_app"],
          "0021 only the app role is named in code")

    _check_naming(
        check, EXPECTED_CONSTRAINTS_0021, EXPECTED_INDEXES_0021,
        EXPECTED_TRIGGERS_0021, EXPECTED_TABLES_0021,
        EXPECTED_FUNCTIONS_0021,
        "0021 names use pk_/uq_/ck_/fk_/ix_/trg_",
        "0021 identifiers fit the 63-byte PostgreSQL limit",
        "0021 ")

    # Parentheses balance plus dollar-quote pairing: the three
    # functions and the one preflight DO block.
    depth, balanced = 0, True
    for char in bare:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            balanced = False
            break
    check(balanced and depth == 0,
          "0021 parentheses are balanced")
    check(bare.count("$$") == 2 * (len(EXPECTED_FUNCTIONS_0021)
                                   + 1),
          "0021 dollar-quote markers pair with function and "
          "preflight inventory")

    return checker.checks, checker.failures


def mutation_fixtures_0021(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected) for slice 0021."""
    once = _fixture_once(sql, "0021 ")
    nth = _fixture_nth(sql, "0021 ")
    fixtures = [
        ("0021 genesis generation 2 allowed rejected",
         once("NEW.generation <> 1", "NEW.generation <> 2"),
         True),
        ("0021 genesis chain allowed rejected",
         once("NEW.consecutive_failures <> 0",
              "NEW.consecutive_failures < 0"), True),
        ("0021 genesis backfill window widened rejected",
         nth("interval '300 seconds'", "interval '31536000 seconds'",
             1), True),
        ("0021 genesis account read without share lock rejected",
         once("        FOR SHARE;\n        IF account_found",
              "        ;\n        IF account_found"), True),
        ("0021 generation step widened to +2 rejected",
         once("NEW.generation <> OLD.generation + 1",
              "NEW.generation <> OLD.generation + 2"), True),
        ("0021 event instant moving backwards allowed rejected",
         once("NEW.last_event_at < OLD.last_event_at",
              "NEW.last_event_at + interval '1 second' "
              "< OLD.last_event_at"), True),
        ("0021 branch 1 decay threshold lowered rejected",
         nth(">= 2592000", ">= 2591999", 1), True),
        ("0021 branch 1 cooldown gate widened rejected",
         once(">= EXTRACT(EPOCH FROM OLD.cooldown_until)",
              ">= EXTRACT(EPOCH FROM OLD.cooldown_until) - 1"),
         True),
        ("0021 branch 1 chain exact dropped rejected",
         once("AND fresh_chain_ok", "AND fresh_failures >= 0"),
         True),
        ("0021 branch 2 attempt TTL shortened rejected",
         once("+ 120", "+ 119"), True),
        ("0021 branch 2 decay at expiry lowered rejected",
         nth(">= 2592000", ">= 2591999", 2), True),
        ("0021 branch 2 decay at observation lowered rejected",
         nth(">= 2592000", ">= 2591999", 3), True),
        ("0021 branch 2 admission cooldown widened rejected",
         once("now_epoch >= expire_epoch + expire_schedule",
              "now_epoch >= expire_epoch + expire_schedule - 1"),
         True),
        ("0021 branch 2 new attempt reusing expired rejected",
         nth("IS DISTINCT FROM OLD.in_flight_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 1), True),
        ("0021 branch 3 chain reset dropped rejected",
         nth("AND zero_chain_ok",
             "AND NEW.consecutive_failures >= 0", 1), True),
        ("0021 branch 3 outcome at TTL allowed rejected",
         nth("now_epoch < expire_epoch",
             "now_epoch <= expire_epoch", 1), True),
        ("0021 branch 4 decay before count dropped rejected",
         once("failed_failures := fresh_failures + 1",
              "failed_failures := OLD.consecutive_failures + 1"),
         True),
        ("0021 branch 4 cooldown schedule skewed rejected",
         nth("THEN 900", "THEN 901", 3), True),
        ("0021 branch 4 overflow count allowed rejected",
         once("fresh_failures < max_failures",
              "fresh_failures <= max_failures"), True),
        ("0021 branch 5 expire-only kind flipped rejected",
         once("NEW.last_mutation_kind = 'attempt_expired'",
              "NEW.last_mutation_kind = 'outcome_failed'"),
         True),
        ("0021 branch 5 overflow count allowed rejected",
         nth("expire_pre_failures < max_failures",
             "expire_pre_failures <= max_failures", 2), True),
        ("0021 branch 6 rotation version jump rejected",
         nth("= OLD.recovery_key_version + 1",
             "= OLD.recovery_key_version + 2", 1), True),
        ("0021 branch 6 rotation reusing last attempt rejected",
         nth("IS DISTINCT FROM OLD.last_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 3), True),
        ("0021 branch 7 rotation version jump rejected",
         nth("= OLD.recovery_key_version + 1",
             "= OLD.recovery_key_version + 2", 2), True),
        ("0021 branch 7 rotation reusing expired rejected",
         nth("IS DISTINCT FROM OLD.in_flight_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 2), True),
        ("0021 branch 7 rotation reusing last attempt rejected",
         nth("IS DISTINCT FROM OLD.last_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 4), True),
        ("0021 branch 7 expired outcome flipped rejected",
         once("AND NEW.last_attempt_outcome = 'failed'\n"
              "            AND NEW.recovery_key_version\n"
              "                = OLD.recovery_key_version + 1",
              "AND NEW.last_attempt_outcome = 'succeeded'\n"
              "            AND NEW.recovery_key_version\n"
              "                = OLD.recovery_key_version + 1"),
         True),
        ("0021 check cooldown schedule skewed rejected",
         nth("THEN 900", "THEN 901", 1), True),
        ("0021 check generation floor lowered rejected",
         once("THEN consecutive_failures + 2",
              "THEN consecutive_failures + 1"), True),
        ("0021 check generation floor failed last lowered "
         "rejected",
         once("AND last_attempt_outcome = 'failed' THEN 3",
              "AND last_attempt_outcome = 'failed' THEN 2"),
         True),
        ("0021 check generation floor failed last raised "
         "rejected",
         once("AND last_attempt_outcome = 'failed' THEN 3",
              "AND last_attempt_outcome = 'failed' THEN 4"),
         True),
        ("0021 check generation floor succeeded last lowered "
         "rejected",
         once("AND last_attempt_id IS NOT NULL THEN 4",
              "AND last_attempt_id IS NOT NULL THEN 3"), True),
        ("0021 check generation floor outcome flipped rejected",
         once("AND last_attempt_outcome = 'failed' THEN 3",
              "AND last_attempt_outcome = 'succeeded' THEN 3"),
         True),
        ("0021 check genesis shape widened rejected",
         once("AND generation = 1\n"
              "                AND consecutive_failures = 0",
              "AND generation >= 1\n"
              "                AND consecutive_failures = 0"),
         True),
        ("0021 validator in-flight reference demand dropped "
         "rejected",
         once("NEW.in_flight_attempt_id IS NOT NULL\n"
              "                    AND NOT EXISTS",
              "NEW.in_flight_attempt_id IS NULL\n"
              "                    AND NOT EXISTS"), True),
        ("0021 validator rotation reference demand dropped "
         "rejected",
         once("NEW.last_mutation_kind = 'key_rotated'\n"
              "                    AND NOT EXISTS",
              "NEW.last_mutation_kind = 'attempt_begun'\n"
              "                    AND NOT EXISTS"), True),
        ("0021 validator last attempt reference dropped rejected",
         once("NEW.last_attempt_id IS NOT NULL\n"
              "                    AND NOT EXISTS",
              "NEW.last_attempt_id IS NULL\n"
              "                    AND NOT EXISTS"), True),
        ("0021 validator outcome reference generation skewed "
         "rejected",
         once("= NEW.generation - 1", "= NEW.generation"),
         True),
        ("0021 reference guard purpose unpinned rejected",
         once("head_row.in_flight_purpose = NEW.purpose",
              "head_row.in_flight_purpose <> NEW.purpose"),
         True),
        ("0021 reference guard version unpinned rejected",
         nth("head_row.recovery_key_version\n"
             "                        = NEW.recovery_key_version",
             "head_row.recovery_key_version\n"
             "                        <> NEW.recovery_key_version",
             1), True),
        ("0021 reference guard recorded instant unpinned "
         "rejected",
         once("head_row.in_flight_begun_at\n"
              "                        = NEW.recorded_at",
              "head_row.in_flight_begun_at\n"
              "                        <> NEW.recorded_at"), True),
        ("0021 rotation reference recorded instant unpinned "
         "rejected",
         once("head_row.last_event_at = NEW.recorded_at",
              "head_row.last_event_at <> NEW.recorded_at"),
         True),
        ("0021 validator expire/outcome reference demand "
         "dropped rejected",
         once("NEW.last_mutation_kind IN (\n"
              "                        'attempt_expired', "
              "'outcome_succeeded',\n"
              "                        'outcome_failed'\n"
              "                    )",
              "NEW.last_mutation_kind NOT IN (\n"
              "                        'attempt_expired', "
              "'outcome_succeeded',\n"
              "                        'outcome_failed'\n"
              "                    )"), True),
        ("0021 validator in-flight reference version unpinned "
         "rejected",
         nth("= NEW.recovery_key_version",
             "<> NEW.recovery_key_version", 3), True),
        ("0021 validator in-flight reference generation "
         "unpinned rejected",
         nth("= NEW.generation\n"
             "                            AND recorded_at\n"
             "                                = "
             "NEW.in_flight_begun_at",
             "<> NEW.generation\n"
             "                            AND recorded_at\n"
             "                                = "
             "NEW.in_flight_begun_at", 1), True),
        ("0021 validator in-flight reference recorded instant "
         "unpinned rejected",
         once("= NEW.in_flight_begun_at",
              "<> NEW.in_flight_begun_at"), True),
        ("0021 validator rotation reference purpose unpinned "
         "rejected",
         once("AND purpose IS NULL\n"
              "                            AND "
              "recovery_key_version",
              "AND purpose IS NOT NULL\n"
              "                            AND "
              "recovery_key_version"), True),
        ("0021 validator rotation reference version unpinned "
         "rejected",
         nth("= NEW.recovery_key_version",
             "<> NEW.recovery_key_version", 4), True),
        ("0021 validator rotation reference generation "
         "unpinned rejected",
         once("= NEW.generation\n"
              "                            AND recorded_at = "
              "NEW.last_event_at",
              "<> NEW.generation\n"
              "                            AND recorded_at = "
              "NEW.last_event_at"), True),
        ("0021 validator rotation reference recorded instant "
         "unpinned rejected",
         once("AND recorded_at = NEW.last_event_at",
              "AND recorded_at <> NEW.last_event_at"), True),
        ("0021 validator last attempt reference kind flipped "
         "rejected",
         once("AND identifier = NEW.last_attempt_id\n"
              "                            AND identifier_kind "
              "= 'attempt'\n"
              "                    )",
              "AND identifier = NEW.last_attempt_id\n"
              "                            AND identifier_kind "
              "= 'rotation'\n"
              "                    )"), True),
        ("0021 validator queued reference generation ahead "
         "allowed rejected",
         once("NEW.resulting_generation > head_row.generation",
              "NEW.resulting_generation < head_row.generation"),
         True),
        ("0021 validator queued reference version ahead "
         "allowed rejected",
         once("OR NEW.recovery_key_version\n"
              "                > head_row.recovery_key_version",
              "OR NEW.recovery_key_version\n"
              "                < head_row.recovery_key_version"),
         True),
        ("0021 validator queued reference recorded instant "
         "ahead allowed rejected",
         once("NEW.recorded_at > head_row.last_event_at",
              "NEW.recorded_at < head_row.last_event_at"),
         True),
        ("0021 reference guard attempt generation unpinned "
         "rejected",
         nth("head_row.generation\n"
             "                        = NEW.resulting_generation",
             "head_row.generation\n"
             "                        <> NEW.resulting_generation",
             1), True),
        ("0021 reference guard attempt identifier unpinned "
         "rejected",
         once("head_row.in_flight_attempt_id\n"
              "                        = NEW.identifier",
              "head_row.in_flight_attempt_id\n"
              "                        <> NEW.identifier"), True),
        ("0021 reference guard attempt mutation unpinned "
         "rejected",
         nth("head_row.last_mutation_id = NEW.identifier",
             "head_row.last_mutation_id <> NEW.identifier", 1),
         True),
        ("0021 reference guard rotation generation unpinned "
         "rejected",
         nth("head_row.generation\n"
             "                        = NEW.resulting_generation",
             "head_row.generation\n"
             "                        <> NEW.resulting_generation",
             2), True),
        ("0021 reference guard rotation mutation unpinned "
         "rejected",
         nth("head_row.last_mutation_id = NEW.identifier",
             "head_row.last_mutation_id <> NEW.identifier", 2),
         True),
        ("0021 reference guard rotation purpose unpinned "
         "rejected",
         once("AND NEW.purpose IS NULL",
              "AND NEW.purpose IS NOT NULL"), True),
        ("0021 reference guard rotation version unpinned "
         "rejected",
         nth("head_row.recovery_key_version\n"
             "                        = NEW.recovery_key_version",
             "head_row.recovery_key_version\n"
             "                        <> NEW.recovery_key_version",
             2), True),
        ("0021 reference guard rotation chain unpinned "
         "rejected",
         once("head_row.consecutive_failures = 0",
              "head_row.consecutive_failures >= 0"), True),
        ("0021 reference guard rotation in-flight unpinned "
         "rejected",
         once("head_row.in_flight_attempt_id IS NULL",
              "head_row.in_flight_attempt_id IS NOT NULL"),
         True),
        ("0021 check in-flight distinctness dropped rejected",
         once("in_flight_attempt_id <> last_attempt_id",
              "in_flight_attempt_id = last_attempt_id"), True),
        ("0021 check begun mutation distinctness dropped "
         "rejected",
         nth("last_mutation_id <> last_attempt_id",
             "last_mutation_id = last_attempt_id", 1), True),
        ("0021 check rotation mutation distinctness dropped "
         "rejected",
         nth("last_mutation_id <> last_attempt_id",
             "last_mutation_id = last_attempt_id", 2), True),
        ("0021 branch 1 new attempt reusing last rejected",
         nth("IS DISTINCT FROM OLD.last_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 1), True),
        ("0021 branch 2 new attempt reusing last rejected",
         nth("IS DISTINCT FROM OLD.last_attempt_id",
             "IS DISTINCT FROM OLD.account_id", 2), True),
        ("0021 branch 1 new attempt reusing recorded mutation "
         "rejected",
         nth("IS DISTINCT FROM OLD.last_mutation_id",
             "IS DISTINCT FROM OLD.account_id", 1), True),
        ("0021 branch 6 rotation reusing recorded mutation "
         "rejected",
         nth("IS DISTINCT FROM OLD.last_mutation_id",
             "IS DISTINCT FROM OLD.account_id", 2), True),
        ("0021 cross-kind identifier reuse allowed rejected",
         once("PRIMARY KEY (account_id, identifier)",
              "PRIMARY KEY (account_id, identifier, "
              "identifier_kind)"), True),
        ("0021 refs primary key account dropped rejected",
         once("PRIMARY KEY (account_id, identifier)",
              "PRIMARY KEY (identifier)"), True),
        ("0021 refs primary key identifier dropped rejected",
         once("PRIMARY KEY (account_id, identifier)",
              "PRIMARY KEY (account_id)"), True),
        ("0021 reference update allowed rejected",
         once("ELSIF TG_OP = 'UPDATE' THEN\n"
              "        PERFORM app.guard_fail();\n"
              "    ELSE\n"
              "        SELECT * INTO head_row",
              "ELSIF TG_OP = 'UPDATE' THEN\n"
              "        result_row := NEW;\n"
              "    ELSE\n"
              "        SELECT * INTO head_row"), True),
        ("0021 preflight row count lowered to 20 rejected",
         once("<> 21", "<> 20"), True),
        ("0021 preflight row count raised to 22 rejected",
         once("<> 21", "<> 22"), True),
        ("0021 preflight own state row renamed rejected",
         once("'21:0021_account_recovery_key_attempts.sql'",
              "'21:0021_account_recovery_key_attempt.sql'"),
         True),
        ("0021 preflight session check dropped rejected",
         once("session_user <> 'duetvault_migrator'",
              "session_user = 'duetvault_migrator'"), True),
        ("0021 worker grant added rejected",
         once("GRANT SELECT, INSERT, UPDATE\n"
              "    ON app.account_recovery_key_attempts "
              "TO duetvault_app;",
              "GRANT SELECT ON app.account_recovery_key_attempts "
              "TO duetvault_worker;\n"
              "GRANT SELECT, INSERT, UPDATE\n"
              "    ON app.account_recovery_key_attempts "
              "TO duetvault_app;"), True),
        ("0021 head delete grant added rejected",
         once("GRANT SELECT, INSERT, UPDATE\n"
              "    ON app.account_recovery_key_attempts",
              "GRANT SELECT, INSERT, UPDATE, DELETE\n"
              "    ON app.account_recovery_key_attempts"),
         True),
        ("0021 references update grant added rejected",
         once("GRANT SELECT, INSERT\n"
              "    ON app.account_recovery_key_attempt_refs",
              "GRANT SELECT, INSERT, UPDATE\n"
              "    ON app.account_recovery_key_attempt_refs"),
         True),
        ("0021 public revoke dropped rejected",
         once("REVOKE ALL ON TABLE "
              "app.account_recovery_key_attempts",
              "REVOKE SELECT ON TABLE "
              "app.account_recovery_key_attempts"), True),
        ("0021 grant option added rejected",
         once("ON app.account_recovery_key_attempt_refs "
              "TO duetvault_app;",
              "ON app.account_recovery_key_attempt_refs "
              "TO duetvault_app WITH GRANT OPTION;"), True),
        ("0021 secret column added rejected",
         once("    last_mutation_id uuid,\n"
              "    CONSTRAINT pk_account_recovery_key_attempts",
              "    last_mutation_id uuid,\n"
              "    secret_value text,\n"
              "    CONSTRAINT pk_account_recovery_key_attempts"),
         True),
        ("0021 updated_at column added rejected",
         once("    last_mutation_id uuid,\n"
              "    CONSTRAINT pk_account_recovery_key_attempts",
              "    last_mutation_id uuid,\n"
              "    updated_at timestamptz,\n"
              "    CONSTRAINT pk_account_recovery_key_attempts"),
         True),
        ("0021 alter added rejected",
         once("\nCOMMIT;",
              "\nALTER TABLE app.account_recovery_key_attempts "
              "ADD CONSTRAINT ck_extra CHECK (generation > 0);"
              "\nCOMMIT;"), True),
        ("0021 forbidden words in comment accepted",
         once("\nCOMMIT;",
              "\n-- secret plaintext digest password token "
              "alter drop grant\nCOMMIT;"), False),
        ("0021 reformat-only accepted",
         once("CREATE TABLE app.account_recovery_key_attempts (\n",
              'create\n    table "app".'
              '"account_recovery_key_attempts" (\n'), False),
    ]
    # The validator-demand, reference-guard-pin, composite
    # refs-PK, distinctness and generation-floor fixtures
    # must be rejected on a semantic marker/check, not only
    # on the frozen hash: assert a non-hash failure for each
    # listed fixture so a future marker removal cannot
    # silently demote these groups back to hash-only cover.
    semantic_labels = {
        "0021 check generation floor lowered rejected",
        "0021 check generation floor failed last lowered "
        "rejected",
        "0021 check generation floor failed last raised "
        "rejected",
        "0021 check generation floor succeeded last lowered "
        "rejected",
        "0021 check generation floor outcome flipped rejected",
        "0021 validator in-flight reference demand dropped "
        "rejected",
        "0021 validator rotation reference demand dropped "
        "rejected",
        "0021 validator last attempt reference dropped rejected",
        "0021 validator expire/outcome reference demand "
        "dropped rejected",
        "0021 validator outcome reference generation skewed "
        "rejected",
        "0021 validator in-flight reference version unpinned "
        "rejected",
        "0021 validator in-flight reference generation "
        "unpinned rejected",
        "0021 validator in-flight reference recorded instant "
        "unpinned rejected",
        "0021 validator rotation reference purpose unpinned "
        "rejected",
        "0021 validator rotation reference version unpinned "
        "rejected",
        "0021 validator rotation reference generation "
        "unpinned rejected",
        "0021 validator rotation reference recorded instant "
        "unpinned rejected",
        "0021 validator last attempt reference kind flipped "
        "rejected",
        "0021 validator queued reference generation ahead "
        "allowed rejected",
        "0021 validator queued reference version ahead "
        "allowed rejected",
        "0021 validator queued reference recorded instant "
        "ahead allowed rejected",
        "0021 reference guard purpose unpinned rejected",
        "0021 reference guard version unpinned rejected",
        "0021 reference guard recorded instant unpinned "
        "rejected",
        "0021 rotation reference recorded instant unpinned "
        "rejected",
        "0021 reference guard attempt generation unpinned "
        "rejected",
        "0021 reference guard attempt identifier unpinned "
        "rejected",
        "0021 reference guard attempt mutation unpinned "
        "rejected",
        "0021 reference guard rotation generation unpinned "
        "rejected",
        "0021 reference guard rotation mutation unpinned "
        "rejected",
        "0021 reference guard rotation purpose unpinned "
        "rejected",
        "0021 reference guard rotation version unpinned "
        "rejected",
        "0021 reference guard rotation chain unpinned "
        "rejected",
        "0021 reference guard rotation in-flight unpinned "
        "rejected",
        "0021 check in-flight distinctness dropped rejected",
        "0021 check begun mutation distinctness dropped "
        "rejected",
        "0021 check rotation mutation distinctness dropped "
        "rejected",
        "0021 branch 1 new attempt reusing last rejected",
        "0021 branch 2 new attempt reusing last rejected",
        "0021 branch 1 new attempt reusing recorded mutation "
        "rejected",
        "0021 branch 6 rotation reusing recorded mutation "
        "rejected",
        "0021 branch 2 new attempt reusing expired rejected",
        "0021 branch 6 rotation reusing last attempt rejected",
        "0021 branch 7 rotation reusing expired rejected",
        "0021 branch 7 rotation reusing last attempt rejected",
        "0021 cross-kind identifier reuse allowed rejected",
        "0021 refs primary key account dropped rejected",
        "0021 refs primary key identifier dropped rejected",
    }
    by_label = {label: mutated for label, mutated, _ in fixtures}
    for label in sorted(semantic_labels):
        assert label in by_label, (
            f"0021 semantic fixture missing: {label}")
        _, failures = validate_0021(by_label[label])
        assert any("frozen object hashes" not in failure
                   for failure in failures), (
            f"0021 fixture rejected only by hash: {label} "
            f"(failures: {failures[:3]})")
    fixtures += _dollar_quote_comment_fixtures(sql, "0021 ")
    fixtures += _apostrophe_comment_case_flip_fixtures(
        sql, "0021 ")
    _assert_fixtures_mutated(sql, fixtures, "0021 ")
    return fixtures


# Single enumeration of the frozen 0001..0018 constraint and
# trigger inventories, shared by the constraint-index and
# trigger-binding derivations below and by the definition
# hashes further down, so the two cannot drift apart.
_CONSTRAINT_DICTS_0001_0018 = [
    EXPECTED_CONSTRAINTS, EXPECTED_CONSTRAINTS_0002,
    EXPECTED_CONSTRAINTS_0003, EXPECTED_CONSTRAINTS_0004,
    EXPECTED_CONSTRAINTS_0005, EXPECTED_CONSTRAINTS_0006,
    EXPECTED_CONSTRAINTS_0007, EXPECTED_CONSTRAINTS_0008,
    EXPECTED_CONSTRAINTS_0009, EXPECTED_CONSTRAINTS_0010,
    EXPECTED_CONSTRAINTS_0011, EXPECTED_CONSTRAINTS_0012,
    EXPECTED_CONSTRAINTS_0013, EXPECTED_CONSTRAINTS_0014,
    EXPECTED_CONSTRAINTS_0015, EXPECTED_CONSTRAINTS_0016,
    EXPECTED_CONSTRAINTS_0017, EXPECTED_CONSTRAINTS_0018]
_TRIGGER_DICTS_0001_0018 = [
    EXPECTED_TRIGGERS, EXPECTED_TRIGGERS_0002,
    EXPECTED_TRIGGERS_0003, EXPECTED_TRIGGERS_0004,
    EXPECTED_TRIGGERS_0005, EXPECTED_TRIGGERS_0006,
    EXPECTED_TRIGGERS_0007, EXPECTED_TRIGGERS_0008,
    EXPECTED_TRIGGERS_0009, EXPECTED_TRIGGERS_0010,
    EXPECTED_TRIGGERS_0011, EXPECTED_TRIGGERS_0012,
    EXPECTED_TRIGGERS_0013, EXPECTED_TRIGGERS_0014,
    EXPECTED_TRIGGERS_0015, EXPECTED_TRIGGERS_0016,
    EXPECTED_TRIGGERS_0017, EXPECTED_TRIGGERS_0018]


def _constraint_indexes(*constraint_dicts):
    """PRIMARY KEY / UNIQUE constraint names: each backs one
    index in pg_class, distinct from the explicit CREATE INDEX
    inventory above."""
    return sorted({
        name
        for constraints in constraint_dicts
        for names in constraints.values()
        for name in names
        if name.startswith(("pk_", "uq_"))})


_ALL_CONSTRAINT_INDEXES_0001_0018 = _constraint_indexes(
    *_CONSTRAINT_DICTS_0001_0018)
_ALL_PK_COUNT_0001_0018 = sum(
    name.startswith("pk_")
    for name in _ALL_CONSTRAINT_INDEXES_0001_0018)
_ALL_UNIQUE_COUNT_0001_0018 = sum(
    name.startswith("uq_")
    for name in _ALL_CONSTRAINT_INDEXES_0001_0018)


def _trigger_bindings(*trigger_dicts):
    """name:table:app.function triples, ordered by trigger
    name (the preflight array_agg orders by tgname
    COLLATE "C" and asserts the trigger function's
    pronamespace is schema app, so a same-named function
    outside app cannot pass on proname alone)."""
    bindings = [
        f"{name}:{spec[2]}:app.{spec[4]}"
        for triggers in trigger_dicts
        for name, spec in triggers.items()]
    return sorted(bindings, key=lambda b: b.split(":")[0])


_ALL_TRIGGER_BINDINGS_0001_0018 = _trigger_bindings(
    *_TRIGGER_DICTS_0001_0018)
GRANT_UPDATE_TABLES = sorted(
    set(_ALL_TABLES_0001_0018) - GRANT_NO_UPDATE_TABLES)

# Definition hashes asserted by the 0019 preflight, derived here
# from the frozen 0001..0018 inventories and the migration file
# text itself (never copied from 0019), so the SQL literal and
# this derivation must agree and drift in either direction
# fails. They cover function prosrc/schema-qualified return
# type, trigger schema-qualified function (app.<function>,
# pronamespace asserted in SQL) with tgtype/deferrable
# binding, column name/type/nullability/position/collation
# (schema.name:provider:deterministic), constraint
# name/type/table and index name/schema-qualified table
# (app.<table>, indrelid asserted in SQL)/unique/primary/
# partial binding -- not full
# definition equivalence (check/FK expressions and target
# columns, index key columns/predicate/opclass, column storage
# rest on the migration chain; see the design note).
_MIGRATION_FILES_0001_0018 = [
    MIGRATION, MIGRATION_0002, MIGRATION_0003, MIGRATION_0004,
    MIGRATION_0005, MIGRATION_0006, MIGRATION_0007,
    MIGRATION_0008, MIGRATION_0009, MIGRATION_0010,
    MIGRATION_0011, MIGRATION_0012, MIGRATION_0013,
    MIGRATION_0014, MIGRATION_0015, MIGRATION_0016,
    MIGRATION_0017, MIGRATION_0018]
_COLUMN_DICTS_0001_0018 = [
    EXPECTED_COLUMNS, EXPECTED_COLUMNS_0002,
    EXPECTED_COLUMNS_0003, EXPECTED_COLUMNS_0004,
    EXPECTED_COLUMNS_0005, EXPECTED_COLUMNS_0006,
    EXPECTED_COLUMNS_0007, EXPECTED_COLUMNS_0008,
    EXPECTED_COLUMNS_0009, EXPECTED_COLUMNS_0010,
    EXPECTED_COLUMNS_0011, EXPECTED_COLUMNS_0012,
    EXPECTED_COLUMNS_0013, EXPECTED_COLUMNS_0014,
    EXPECTED_COLUMNS_0015, EXPECTED_COLUMNS_0016,
    EXPECTED_COLUMNS_0017, EXPECTED_COLUMNS_0018]


def _definition_hash(rows: list[str]) -> str:
    return hashlib.sha256(
        ",".join(rows).encode()).hexdigest()


def _function_definition_hash() -> tuple[int, str]:
    """name:schema-qualified-return-type:sha256(prosrc), prosrc
    being the exact dollar-quoted body text PostgreSQL stores.
    Every return type in 0001..0018 is pg_catalog.trigger or
    pg_catalog.void (68 + 1); the SQL hash joins pg_namespace
    so a same-named type from another schema cannot pass."""
    rows = []
    for path in _MIGRATION_FILES_0001_0018:
        for match in re.finditer(
                r"CREATE FUNCTION\s+app\.(\w+)\(\)\s+"
                r"RETURNS\s+(\w+).*?AS \$\$(.*?)\$\$;",
                path.read_text(encoding="utf-8"), re.S):
            rows.append((match.group(1),
                         f"{match.group(1)}:pg_catalog."
                         f"{match.group(2)}:"
                         + hashlib.sha256(
                             match.group(3).encode()).hexdigest()))
    rows.sort()
    return len(rows), _definition_hash([row for _, row in rows])


def _trigger_definition_hash() -> tuple[int, str]:
    """name:table:app.function:tgtype:tgdeferrable:
    tginitdeferred (tgtype bits: row 1, before 2, insert 4,
    delete 8, update 16; every trigger is FOR EACH ROW; the
    SQL hash joins pg_namespace and asserts pronamespace is
    schema app, so a same-named SECURITY DEFINER function
    outside app cannot pass on proname alone)."""
    rows = []
    for triggers in _TRIGGER_DICTS_0001_0018:
        for name, spec in triggers.items():
            timing = spec[1]
            tgtype = (1
                      + (2 if timing.startswith("BEFORE") else 0)
                      + (4 if "INSERT" in timing else 0)
                      + (8 if "DELETE" in timing else 0)
                      + (16 if "UPDATE" in timing else 0))
            rows.append((name,
                         f"{name}:{spec[2]}:app.{spec[4]}:"
                         f"{tgtype}:"
                         f"{str(spec[0]).lower()}:"
                         f"{str(spec[3]).lower()}"))
    rows.sort()
    return len(rows), _definition_hash([row for _, row in rows])


def _column_definition_hash() -> tuple[int, str]:
    """table.column:format_type:attnotnull:attnum:collation,
    the collation as schema.name:provider:deterministic
    (text columns carry pg_catalog.default:d:true, every
    other type here is not collatable and hashes as '-'; the
    SQL hash joins pg_collation/pg_namespace so a same-named
    collation from another schema, provider or determinism
    cannot pass on collname alone)."""
    type_names = {"timestamptz": "timestamp with time zone"}
    rows = []
    for columns in _COLUMN_DICTS_0001_0018:
        for table, cols in columns.items():
            for position, (column, kind, not_null) in enumerate(
                    cols, 1):
                rows.append(((table, position),
                             f"{table}.{column}:"
                             f"{type_names.get(kind, kind)}:"
                             f"{str(not_null).lower()}:{position}:"
                             + ("pg_catalog.default:d:true"
                                if kind == "text" else "-")))
    rows.sort()
    return len(rows), _definition_hash([row for _, row in rows])


def _constraint_definition_hash() -> tuple[int, str]:
    """table:name:contype for check/foreign-key/primary-key/
    unique constraints plus the constraint-trigger rows
    PostgreSQL records in pg_constraint as contype 't'."""
    prefixes = {"ck": "c", "fk": "f", "pk": "p", "uq": "u"}
    rows = []
    for constraints in _CONSTRAINT_DICTS_0001_0018:
        for table, names in constraints.items():
            for name in names:
                rows.append(((table, name),
                             f"{table}:{name}:"
                             f"{prefixes[name.split('_')[0]]}"))
    for name, spec in EXPECTED_ALTERS_0002.items():
        rows.append(((spec[0], name), f"{spec[0]}:{name}:f"))
    for triggers in _TRIGGER_DICTS_0001_0018:
        for name, spec in triggers.items():
            if spec[0]:
                rows.append(((spec[2], name),
                             f"{spec[2]}:{name}:t"))
    rows.sort()
    return len(rows), _definition_hash([row for _, row in rows])


def _index_definition_hash() -> tuple[int, str]:
    """name:app.table:indisunique:indisprimary:partial,
    explicit indexes parsed from the migration text and
    constraint-backed indexes from the frozen constraint
    inventories; the SQL hash joins pg_namespace and asserts
    indrelid is in schema app, so an index in app planted on
    a same-named table outside app cannot pass on relname
    alone."""
    rows = []
    for path in _MIGRATION_FILES_0001_0018:
        for match in re.finditer(
                r"CREATE (UNIQUE )?INDEX\s+(\w+)\s+"
                r"ON app\.(\w+)(.*?);",
                path.read_text(encoding="utf-8"), re.S):
            rows.append((match.group(2),
                         f"{match.group(2)}:app."
                         f"{match.group(3)}:"
                         f"{str(bool(match.group(1))).lower()}"
                         f":false:"
                         + str("WHERE" in match.group(4).upper()
                               ).lower()))
    for constraints in _CONSTRAINT_DICTS_0001_0018:
        for table, names in constraints.items():
            for name in names:
                if name.startswith(("pk_", "uq_")):
                    rows.append((name,
                                 f"{name}:app.{table}:true:"
                                 f"{str(name.startswith('pk_')).lower()}"
                                 ":false"))
    rows.sort()
    return len(rows), _definition_hash([row for _, row in rows])

# Frozen normalized hashes (truncated SHA-256, drift detection
# only, same digest() as every other slice): the DO blocks, each
# statement by position, and each whole file.
EXPECTED_HASHES_BOOTSTRAP = {'file:normalized': 'dc4dcabc9cb307aa',
 'statement:0': 'e6f07d43b5c21db0',
 'statement:1': '0ca849ad1589b75d',
 'statement:10': 'b826db91883641dc',
 'statement:11': 'cfcdadb23e90cf38',
 'statement:12': '240e19df8b93ebff',
 'statement:13': '9505cacb7c710ed1',
 'statement:2': 'c1e2d5c699656846',
 'statement:3': '5795dacce9cc15b6',
 'statement:4': 'adfc83b8e3b44b4c',
 'statement:5': '969971f44742de0a',
 'statement:6': 'c04a966db4bef164',
 'statement:7': '560d214b394512d1',
 'statement:8': '7c512a703c4c4cc9',
 'statement:9': '89e93966821ebdba'}
EXPECTED_HASHES_0019 = {'file:normalized': 'd3af71c0ba9f5a9e',
 'statement:0': 'e6f07d43b5c21db0',
 'statement:1': 'e31aa5b3b5bfe592',
 'statement:10': '0c0107bc63729b96',
 'statement:11': 'add9dfe03b124ba8',
 'statement:12': '2fb9ece2e458638c',
 'statement:13': 'a96be6152dffe973',
 'statement:14': 'd04549004718dc47',
 'statement:15': '46a815e5cc82dfaf',
 'statement:16': 'd4b9ec19e0c82bcb',
 'statement:17': '117df6f8d1983b7d',
 'statement:18': '7d01688b6e2b6ee0',
 'statement:19': 'b57d6482702de2dd',
 'statement:20': '858fdede10574501',
 'statement:21': 'febf7a7bd6610144',
 'statement:22': 'a897d2491a29f571',
 'statement:23': '9505cacb7c710ed1',
 'statement:2': '8b5eb8140f6b158d',
 'statement:3': '6e152d08013e669e',
 'statement:4': '4735886992c11b8c',
 'statement:5': '82df006ba9ab3090',
 'statement:6': 'ca2d89224c06f96d',
 'statement:7': '836c47374791d526',
 'statement:8': 'fbeee0a6a4f0695d',
 'statement:9': '7ef68decb2b55a53'}


# Frozen normalized hash of STATE_INVENTORY_ASSERT_SQL (the
# executor-contract state inventory assert in migration_runner.py).
EXPECTED_HASH_STATE_INVENTORY_ASSERT = "cd8fd6d73aa0a4ba"


def _grant_statements(sql: str) -> list[str]:
    """Normalized top-level statements, comments stripped with
    the shared lexing (body interior stripped only after the
    body is extracted verbatim to its true closing tag)."""
    code = strip_sql(sql, strip_strings=False,
                     strip_dollar_interior=True)
    return [normalize(stmt) for stmt in split_statements(code)]


def _grant_scan(sql: str) -> str:
    """Forbidden-scan text: literals blanked lex-aware, quoted
    identifiers kept for normalize() to unquote."""
    return normalize(strip_sql(
        sql, strip_strings=True, strip_dollar_interior=True,
        blank_quoted_idents=False))


def _check_grant_common(check: Check, sql: str, prefix: str,
                        statements: list[str]) -> str:
    _check_header(check, sql.lower(), prefix)
    scan = _grant_scan(sql)
    check(statements[:1] == ["begin"]
          and statements[-1:] == ["commit"]
          and statements.count("begin") == 1
          and statements.count("commit") == 1,
          f"{prefix}exactly one BEGIN/COMMIT wrapper")
    # Only the four design roles may be named anywhere in code:
    # no broker/proxy/relay/readonly role can sneak in.
    check(sorted(set(re.findall(
              r"\bduetvault_[a-z_]+\b",
              "\n".join(statements)))) == sorted(GRANT_ROLES),
          f"{prefix}only the four design roles are named")
    for label, pattern in [
            ("no password or credential literal",
             r"\bpassword\b|\bpasswd\b|\bcredential"),
            ("no SECURITY DEFINER", r"\bsecurity definer\b"),
            ("no row-level security or policy",
             r"\brow level security\b|\bcreate policy\b"
             r"|\benable row\b|\bforce row\b|\busing\s*\(\s*true"),
            ("no DROP/CASCADE/OWNER TO/DISABLE",
             r"\bdrop\b|\bcascade\b|\bowner to\b|\bdisable\b"),
            ("no object creation",
             r"\bcreate (table|schema|index|function|trigger"
             r"|sequence|view|type|extension|domain|policy"
             r"|rule|statistics)\b"),
            ("no TRUNCATE/REFERENCES/TRIGGER/MAINTAIN privilege",
             r"\btruncate\b|\breferences\b|\bmaintain\b"
             r"|grant[^;]*\btrigger\b"),
            ("no GRANT/ADMIN OPTION",
             r"\bwith grant option\b|\bwith admin option\b"),
            ("no ALL PRIVILEGES", r"\ball privileges\b"),
            ("no SET ROLE / SET SESSION AUTHORIZATION",
             r"\bset role\b|\bset session authorization\b"),
            ("no ALTER TABLE", r"\balter table\b"),
            ("no INSERT INTO migration state",
             r"\binsert\s+into\s+(?:migration\."
             r"|applied_migrations\b)"),
    ]:
        check(not re.search(pattern, scan),
              f"{prefix}{label}")
    return scan


def _check_preflight_markers(check: Check, do_stmt: str,
                             markers: list, prefix: str) -> None:
    """Each (marker, count) occurs exactly count times in the
    normalized preflight DO block; one check per marker, in
    list order, for both bootstrap 0000 and slice 0019."""
    for marker, count in markers:
        check(do_stmt.count(marker) == count,
              f"{prefix}preflight marker {marker!r} x{count} "
              f"(found {do_stmt.count(marker)})")


def _check_statement_hashes(check: Check, statements: list[str],
                            expected: dict, prefix: str) -> None:
    """Frozen hash of each statement by position plus the whole
    normalized file, shared by bootstrap 0000 and slice 0019."""
    objects = {f"statement:{i}": stmt
               for i, stmt in enumerate(statements)}
    objects["file:normalized"] = "\n".join(statements)
    _check_hashes(check, objects, expected, prefix)


def _parse_grant_matrix(statements: list[str], verb: str):
    """Parse GRANT/REVOKE statements into exact
    (privilege, object, grantee) tuples. Returns (matrix,
    unparsed) where unparsed holds statements of this verb that
    do not fit the closed grammar (ALL TABLES for app/worker,
    column lists, grant options and the like land there or in a
    matrix that cannot equal the expected one)."""
    matrix = set()
    unparsed = []
    pattern = re.compile(
        rf"^{verb} ([a-z]+(?:,[a-z]+)*) on (.+?)\s*"
        rf"{'to' if verb == 'grant' else 'from'} "
        rf"([a-z_]+(?:,[a-z_]+)*)$")
    for stmt in statements:
        if not stmt.startswith(verb + " "):
            continue
        match = pattern.match(stmt)
        if not match:
            unparsed.append(stmt)
            continue
        privileges = match.group(1).split(",")
        objects = match.group(2).split(",")
        grantees = match.group(3).split(",")
        for privilege in privileges:
            for obj in objects:
                for grantee in grantees:
                    matrix.add((privilege, obj, grantee))
    return matrix, unparsed


def validate_bootstrap(sql: str) -> tuple[int, list[str]]:
    """Bootstrap 0000: closed whitelist of exactly 14 statements."""
    checker = _Checker()
    check = checker.check
    statements = _grant_statements(sql)
    scan = _check_grant_common(check, sql, "0000 ", statements)
    lowered = sql.lower()
    check("not a migration" in lowered,
          "0000 header says it is not a migration")
    check("no longer a valid" in lowered
          and "fails its preflight on purpose" in lowered,
          "0000 header says manual runs are invalid and 0019 "
          "fails without executor state on purpose")
    check("no unknown" in lowered
          and "not revoked on the unknown role's behalf"
          in lowered
          and "state_inventory_assert_sql" in lowered
          and "before reading or trusting any state" in lowered,
          "0000 header says unknown database/public grantees fail "
          "closed unrevoked and the executor asserts state "
          "inventory before trusting rows")
    kinds = []
    for stmt in statements:
        if stmt in ("begin", "commit"):
            kinds.append(stmt)
        elif stmt.startswith("create role "):
            kinds.append("create-role")
        elif stmt.startswith("grant duetvault_owner to "):
            kinds.append("membership")
        elif stmt.startswith("do $$"):
            kinds.append("database-do")
        elif stmt.startswith("revoke all on schema public from "):
            kinds.append("revoke-public-schema")
        elif stmt.startswith("alter role "):
            kinds.append("alter-role-search-path")
        else:
            kinds.append(f"unclassified:{stmt[:60]}")
    check(kinds == ["begin", "create-role", "create-role",
                    "create-role", "create-role", "membership",
                    "database-do", "revoke-public-schema",
                    "revoke-public-schema",
                    "alter-role-search-path",
                    "alter-role-search-path",
                    "alter-role-search-path",
                    "alter-role-search-path", "commit"],
          f"0000 statement whitelist exact ({kinds})")
    # Exact role attributes, in order: owner NOLOGIN, the other
    # three LOGIN, everything else denied for all four.
    expected_roles = [
        "create role duetvault_owner nosuperuser nocreatedb "
        "nocreaterole noreplication nobypassrls noinherit nologin",
        "create role duetvault_migrator nosuperuser nocreatedb "
        "nocreaterole noreplication nobypassrls noinherit login",
        "create role duetvault_app nosuperuser nocreatedb "
        "nocreaterole noreplication nobypassrls noinherit login",
        "create role duetvault_worker nosuperuser nocreatedb "
        "nocreaterole noreplication nobypassrls noinherit login",
    ]
    check(statements[1:5] == expected_roles,
          "0000 four roles exact attributes "
          f"({statements[1:5]})")
    check(len(statements) > 5 and statements[5] ==
          "grant duetvault_owner to duetvault_migrator "
          "with inherit false,set true,admin false",
          "0000 sole membership migrator-in-owner SET only")
    # The one DO block: fail-closed drift assert (wrong/template
    # database, encoding, unknown grantee on the current
    # database's datacl beyond PUBLIC/datdba, schema public not
    # owned by pg_database_owner or carrying an unknown nspacl
    # grantee beyond pg_database_owner/PUBLIC -- neither revoked
    # on the unknown role's behalf -- pre-existing schema app or
    # migration, event trigger,
    # subscription, and no PUBLIC/four-role grant outside the
    # system schemas -- implicit PUBLIC EXECUTE/USAGE included --
    # foreign wrapper/server, user mapping, large object,
    # publication, tablespace, language, other-database,
    # parameter-ACL and all-roles-GUC drift), then database
    # privileges on current_database() via format %I (revoke
    # PUBLIC, CONNECT for the three login roles, CREATE for
    # the owner alone). It is also the only dynamic SQL in
    # either file (exactly three EXECUTE format calls) and the
    # whole block is hash-frozen below.
    do_stmt = statements[6] if len(statements) > 6 else ""
    check(do_stmt.startswith("do $$ declare")
          and do_stmt.endswith("end $$"),
          "0000 database DO block opens with the drift assert")
    _check_preflight_markers(check, do_stmt, [
            ("current_database()in('template0','template1',"
             "'postgres')", 1),
            ("datistemplate", 1),
            ("current_setting('server_encoding')<> 'UTF8'", 1),
            ("a.grantee not in(0,d.datdba)", 1),
            ("nspname = 'public' and nspowner =", 1),
            ("a.grantee not in(0,(select oid", 1),
            ("pg_database_owner", 2),
            ("'pg_toast','public')", 1),
            ("from pg_namespace where nspname = 'app'", 1),
            ("from pg_namespace where nspname = 'migration'", 1),
            ("from pg_event_trigger", 1),
            ("from pg_subscription", 1),
            ("subdbid =(select oid from pg_database", 1),
            ("from pg_namespace as n", 2),
            ("from pg_class as c", 1),
            ("from pg_attribute as at", 1),
            ("from pg_proc as p", 1),
            ("p.proacl is null", 1),
            ("from pg_type as t", 1),
            ("t.typacl is null", 1),
            ("from pg_foreign_data_wrapper", 1),
            ("from pg_foreign_server", 1),
            ("from pg_user_mappings", 1),
            ("umuser in(0,owner_oid", 1),
            ("from pg_largeobject_metadata", 1),
            ("lomowner in(owner_oid", 1),
            ("from pg_publication", 1),
            ("pubowner in(owner_oid", 1),
            ("from pg_tablespace", 1),
            ("from pg_language", 1),
            ("d.datname <> current_database()", 1),
            ("from pg_parameter_acl", 1),
            ("from pg_db_role_setting", 1),
            ("setrole = 0", 1),
            ("raise exception 'duetvault bootstrap preflight "
             "failed'", 1),
            ("execute format('REVOKE ALL ON DATABASE "
             "%I FROM PUBLIC',current_database())", 1),
            ("execute format('GRANT CONNECT ON DATABASE %I TO "
             "duetvault_app, ' 'duetvault_worker, "
             "duetvault_migrator',current_database())", 1),
            ("execute format('GRANT CREATE ON DATABASE %I TO "
             "duetvault_owner',current_database())", 1),
    ], "0000 ")
    check(len(re.findall(r"\bexecute\b", scan)) == 3
          and scan.count("execute format(") == 3,
          "0000 dynamic SQL is exactly the three frozen EXECUTE "
          "format calls")
    check(len(statements) > 8 and statements[7:9] == [
        "revoke all on schema public from public",
        "revoke all on schema public from duetvault_owner,"
        "duetvault_migrator,duetvault_app,duetvault_worker"],
        "0000 schema public revoked from PUBLIC and all four "
        "roles, owner included")
    check(len(statements) > 12 and statements[9:13] == [
        "alter role duetvault_owner set search_path = ''",
        "alter role duetvault_migrator set search_path = ''",
        "alter role duetvault_app set search_path = ''",
        "alter role duetvault_worker set search_path = ''"],
        "0000 empty search_path for all four roles, owner "
        "included")
    check(not re.search(r"\btemp\b|\btemporary\b", scan)
          and "grant connect" not in scan
          and "grant create" not in scan,
          "0000 no TEMP and no CONNECT/CREATE grant outside "
          "the DO block")
    _check_statement_hashes(check, statements,
                            EXPECTED_HASHES_BOOTSTRAP, "0000 ")
    return checker.checks, checker.failures


def validate_0019(sql: str) -> tuple[int, list[str]]:
    """Slice 0019: preflight DO plus exact grant matrix."""
    checker = _Checker()
    check = checker.check
    statements = _grant_statements(sql)
    scan = _check_grant_common(check, sql, "0019 ", statements)
    lowered = sql.lower()
    check("no longer a valid path" in lowered
          and "fails its preflight on purpose" in lowered,
          "0019 header says manual runs are invalid and "
          "missing state fails on purpose")
    # Cross-check the frozen 0001..0018 inventory this slice is
    # written against; drift there must reopen this slice.
    check(len(_ALL_TABLES_0001_0018) == 46
          and len(_ALL_FUNCTIONS_0001_0018) == 69
          and len(_ALL_EXPLICIT_INDEXES_0001_0018) == 76
          and len(_ALL_CONSTRAINT_INDEXES_0001_0018) == 60
          and _ALL_PK_COUNT_0001_0018 == 43
          and _ALL_UNIQUE_COUNT_0001_0018 == 17
          and len(_ALL_TRIGGER_BINDINGS_0001_0018) == 92,
          "0019 inventory basis is 46 tables/69 functions/"
          "76 explicit + 60 constraint-backed (43 PK + 17 "
          "UNIQUE) indexes/92 triggers "
          f"({len(_ALL_TABLES_0001_0018)}/"
          f"{len(_ALL_FUNCTIONS_0001_0018)}/"
          f"{len(_ALL_EXPLICIT_INDEXES_0001_0018)}+"
          f"{len(_ALL_CONSTRAINT_INDEXES_0001_0018)} "
          f"({_ALL_PK_COUNT_0001_0018}+"
          f"{_ALL_UNIQUE_COUNT_0001_0018})/"
          f"{len(_ALL_TRIGGER_BINDINGS_0001_0018)})")
    check(len(GRANT_NO_UPDATE_TABLES) == 16
          and len(GRANT_DELETE_TABLES) == 7
          and len(GRANT_UPDATE_TABLES) == 30
          and GRANT_NO_UPDATE_TABLES <= set(_ALL_TABLES_0001_0018)
          and GRANT_DELETE_TABLES <= set(_ALL_TABLES_0001_0018),
          "0019 matrix basis is 30 update/16 no-update/7 delete")
    kinds = []
    for stmt in statements:
        if stmt in ("begin", "commit"):
            kinds.append(stmt)
        elif stmt.startswith("do $$"):
            kinds.append("preflight-do")
        elif stmt.startswith("revoke "):
            kinds.append("revoke")
        elif stmt.startswith("grant "):
            kinds.append("grant")
        elif stmt.startswith("alter default privileges "):
            kinds.append("default-privileges")
        else:
            kinds.append(f"unclassified:{stmt[:60]}")
    check(kinds == ["begin", "preflight-do",
                    "revoke", "revoke", "revoke", "revoke",
                    "grant", "grant", "grant", "grant",
                    "grant", "grant",
                    "revoke", "grant",
                    "default-privileges", "default-privileges",
                    "default-privileges", "default-privileges",
                    "default-privileges", "default-privileges",
                    "default-privileges", "default-privileges",
                    "default-privileges", "commit"],
          f"0019 statement whitelist exact ({kinds})")
    # Preflight DO: second statement, no dynamic SQL inside, and
    # every fail-closed assertion present with exact counts. The
    # whole block is additionally hash-frozen below, so removing
    # or weakening any assertion fails twice.
    do_stmt = statements[1] if len(statements) > 1 else ""
    check(do_stmt.startswith("do $$ declare")
          and do_stmt.endswith("end $$"),
          "0019 opens with the preflight DO block")
    check(not re.search(r"\bexecute\b", do_stmt),
          "0019 preflight has no dynamic SQL")
    _check_preflight_markers(check, do_stmt, [
            ("session_user <> 'duetvault_migrator'", 1),
            ("current_user <> 'duetvault_owner'", 1),
            ("current_database()in('template0','template1',"
             "'postgres')", 1),
            ("current_setting('server_encoding')<> 'UTF8'", 1),
            ("current_setting('session_replication_role')"
             "<> 'origin'", 1),
            ("from pg_roles", 7),
            ("rolsuper or rolcreatedb or rolcreaterole", 1),
            ("rolreplication or rolbypassrls or rolinherit", 1),
            ("from pg_auth_members", 2),
            ("admin_option is false", 1),
            ("inherit_option is false", 1),
            ("set_option is true", 1),
            ("from pg_db_role_setting", 2),
            ("setrole = 0", 1),
            ("current_setting('search_path')<> pg_catalog.quote_ident('')", 1),
            ("array['search_path=' || pg_catalog.quote_ident('')]", 2),
            ("setconfig = array['search_path=' || pg_catalog.quote_ident('')]", 1),
            ("from pg_parameter_acl", 1),
            ("a.grantee in(0,owner_oid,migrator_oid,"
             "app_oid,worker_oid)", 10),
            ("from pg_database", 7),
            ("datdba in(owner_oid", 2),
            ("a.grantee not in(migrator_oid", 1),
            ("worker_oid,owner_oid,d.datdba)", 1),
            ("count(distinct a.grantee)<> 4 "
             "or count(*)<> 4", 1),
            ("or a.is_grantable", 3),
            ("n.nspname = 'public'", 2),
            ("nspacl is null", 1),
            ("pg_database_owner", 2),
            ("count(distinct a.privilege_type)<> 2 "
             "or count(*)<> 2", 1),
            ("nspowner = owner_oid", 3),
            ("relkind = 'r'", 14),
            ("relrowsecurity", 2),
            ("relforcerowsecurity", 2),
            ("relpersistence <> 'p'", 2),
            ("relreplident <> 'd'", 2),
            ("from pg_policy", 2),
            ("from pg_proc", 7),
            ("prosecdef", 1),
            ("pronargs <> 0", 1),
            ("provolatile <> 'v'", 1),
            ("proisstrict", 1),
            ("proparallel <> 'u'", 1),
            ("prolang <>(select oid from pg_language", 1),
            ("lanname = 'plpgsql'", 1),
            ("proconfig is distinct from "
             "array['search_path=' || pg_catalog.quote_ident('')]", 1),
            ("prosupport <> '0'::oid", 1),
            ("proleakproof", 1),
            ("array_agg", 11),
            ('collate "C"', 15),
            ("relkind not in('r','i')", 2),
            ("con.conindid = c.oid", 2),
            ("con.contype = 'p')<> 43", 1),
            ("con.contype = 'u')<> 17", 1),
            ("not ix.indisvalid", 1),
            ("not ix.indisready", 1),
            ("not ix.indislive", 1),
            ("from pg_trigger", 10),
            ("not t.tgisinternal", 5),
            ("t.tgenabled <> 'O'", 2),
            ("from pg_type", 10),
            ("reltoastrelid", 8),
            ("reltoastrelid <> 0", 4),
            ("nspname = 'pg_toast'", 2),
            ("t.typrelid in(", 1),
            ("t.typelem in(", 2),
            ("from pg_collation", 4),
            ("cn.nspname", 2),
            ("co.collprovider", 2),
            ("co.collisdeterministic", 2),
            ("cn.oid = co.collnamespace", 2),
            ("tn.nspname", 2),
            ("tn.oid = t.typnamespace", 1),
            ("tn.oid = t.relnamespace", 1),
            ("p.pronamespace = app_schema_oid", 4),
            # Reverse direction: extra non-internal trigger
            # on an app table running a function outside app,
            # and extra index on an app table residing
            # outside app (both invisible to the name arrays,
            # which filter on the object's own namespace).
            ("p.pronamespace <> app_schema_oid", 1),
            ("fn.nspname", 2),
            ("fn.oid = p.pronamespace", 2),
            ("t.relnamespace <> app_schema_oid", 1),
            ("t.relnamespace = app_schema_oid", 2),
            ("ic.relnamespace = app_schema_oid", 1),
            ("ic.relnamespace <> app_schema_oid", 1),
            ("ic.oid = ix.indexrelid", 3),
            ("from pg_index as ix", 7),
            ("ix.indexrelid = con.conindid", 1),
            ("ix.indrelid = con.conrelid", 1),
            ("con.contype in('p','u')", 1),
            ("n.nspname = 'pg_catalog'", 1),
            ("from pg_operator", 2),
            ("from pg_opclass", 2),
            ("from pg_opfamily", 2),
            ("from pg_conversion", 2),
            ("from pg_ts_config", 2),
            ("from pg_ts_dict", 2),
            ("from pg_ts_parser", 2),
            ("from pg_ts_template", 2),
            ("from pg_extension", 2),
            ("from pg_rewrite as rw", 2),
            ("c.oid = rw.ev_class", 1),
            ("from pg_statistic_ext as se", 2),
            ("se.stxnamespace = app_schema_oid", 1),
            ("se.stxrelid in(", 1),
            ("from pg_inherits as inh", 2),
            ("inh.inhparent in(", 1),
            ("inh.inhrelid in(", 1),
            ("from pg_publication where puballtables", 1),
            ("from pg_publication_namespace", 1),
            ("pnnspid in(app_schema_oid,migration_schema_oid)", 1),
            ("from pg_publication_rel", 1),
            ("from pg_attribute", 6),
            ("attacl is not null", 2),
            ("from pg_default_acl", 1),
            ("aclexplode", 23),
            ("string_agg", 5),
            ("sha256(convert_to", 6),
            ("p.prosrc", 1),
            ("t.tgtype", 1),
            ("t.tgdeferrable", 1),
            ("t.tgqual is not null", 2),
            ("t.tgargs <> ''::bytea", 2),
            ("format_type(at.atttypid", 2),
            ("at.attisdropped", 4),
            ("from pg_attrdef", 3),
            ("con.contype = 'c')<> 401", 1),
            ("con.contype = 'f')<> 113", 1),
            ("con.contype = 't')<> 44", 1),
            ("con.confdeltype <> 'r'", 1),
            ("con.confupdtype <> 'a'", 1),
            ("ix.indisclustered", 1),
            ("con.confrelid in(", 2),
            ("con.conrelid not in(", 1),
            ("con.confrelid not in(", 1),
            ("t.tgconstraint = '0'::oid", 1),
            ("t.tgisinternal", 9),
            ("'RI_FKey_check_ins'", 1),
            ("'RI_FKey_check_upd'", 1),
            ("'RI_FKey_restrict_del'", 1),
            ("'RI_FKey_noaction_upd'", 1),
            ("count(distinct t.tgfoid)", 1),
            ("<> 452", 1),
            ("from pg_event_trigger", 1),
            ("from pg_subscription", 1),
            ("p.proacl is null", 1),
            ("t.typacl is null", 1),
            ("from pg_foreign_data_wrapper", 1),
            ("from pg_foreign_server", 1),
            ("from pg_user_mappings", 1),
            ("umuser in(0,owner_oid", 1),
            ("from pg_largeobject_metadata", 1),
            ("lomowner in(owner_oid", 1),
            ("pubowner in(owner_oid", 1),
            ("from pg_tablespace", 1),
            ("from pg_language", 2),
            ("d.datname <> current_database()", 1),
            ("raise exception 'duetvault grants preflight "
             "failed'", 17),
            # Migration state inventory and related asserts:
            # database CREATE for the owner alone, exact
            # app+migration schema ownership, one state
            # table/PK index/row+array types, four exact
            # columns/constraints/default, no trigger/rule/
            # policy/inheritance/FK/statistics/publication on
            # state, owner-only migration ACLs, the exact
            # app+migration drift carve-out, and 19 rows.
            ("migration_schema_oid is null", 1),
            ("state_table_oid", 28),
            ("a.grantee = owner_oid", 1),
            ("a.privilege_type <> 'CREATE'", 1),
            ("oid not in(app_schema_oid,"
             "migration_schema_oid)", 6),
            ("n.oid not in(app_schema_oid,"
             "migration_schema_oid)", 5),
            ("array['applied_migrations']", 1),
            ("array['pk_applied_migrations']", 1),
            ("ic.relname = 'pk_applied_migrations'", 1),
            ("ix.indpred is null", 1),
            ("con.conindid = ic.oid", 1),
            ("pronamespace = migration_schema_oid", 1),
            ("array['_applied_migrations',"
             "'applied_migrations']", 1),
            ("t.typrelid = state_table_oid", 2),
            ("arr.typelem = rt.oid", 1),
            ("collnamespace = migration_schema_oid", 1),
            ("oprnamespace = migration_schema_oid", 1),
            ("opcnamespace = migration_schema_oid", 1),
            ("opfnamespace = migration_schema_oid", 1),
            ("connamespace = migration_schema_oid", 1),
            ("cfgnamespace = migration_schema_oid", 1),
            ("dictnamespace = migration_schema_oid", 1),
            ("prsnamespace = migration_schema_oid", 1),
            ("tmplnamespace = migration_schema_oid", 1),
            ("extnamespace = migration_schema_oid", 1),
            ("at.attrelid = state_table_oid", 2),
            ("1:version:integer:true:-", 1),
            ("4:applied_at:", 1),
            ("pg_get_expr(d.adbin,d.adrelid)", 1),
            ("'clock_timestamp()'", 1),
            ("pg_get_constraintdef(con.oid)", 1),
            ("ck_applied_migrations_name:c:", 1),
            ("pk_applied_migrations:p:", 1),
            ("con.coninhcount <> 0", 2),
            ("t.tgrelid = state_table_oid", 1),
            ("rw.ev_class = state_table_oid", 1),
            ("p.polrelid = state_table_oid", 1),
            ("inh.inhparent = state_table_oid", 1),
            ("inh.inhrelid = state_table_oid", 1),
            ("con.confrelid = state_table_oid", 1),
            ("se.stxnamespace = migration_schema_oid", 1),
            ("se.stxrelid = state_table_oid", 1),
            ("pr.prrelid = state_table_oid", 1),
            ("msn.oid = migration_schema_oid", 1),
            ("msc.relnamespace = migration_schema_oid", 1),
            ("mst.typnamespace = migration_schema_oid", 1),
            ("from migration.applied_migrations", 2),
            ("19:0019_grants.sql", 1),
    ], "0019 ")
    # The name arrays inside the preflight are exactly the
    # frozen inventories, parsed back out of the SQL in order
    # (C-collation order, which the COLLATE "C" markers above
    # pin in the SQL itself): 46 tables, 69 functions, the 76
    # explicit and 60 constraint-backed indexes separately,
    # and the 92 trigger name:table:app.function bindings.
    arrays = [re.findall(r"'([a-z_:.]+)'", body)
              for body in re.findall(r"array\[([^\]]*)\]", do_stmt)]
    name_arrays = [a for a in arrays if len(a) > 3]
    check(name_arrays == [
              _ALL_TABLES_0001_0018,
              _ALL_FUNCTIONS_0001_0018,
              _ALL_EXPLICIT_INDEXES_0001_0018,
              _ALL_CONSTRAINT_INDEXES_0001_0018,
              _ALL_TRIGGER_BINDINGS_0001_0018],
          "0019 preflight name arrays are the exact 46 tables, "
          "69 functions, 76 explicit + 60 constraint-backed "
          "indexes and 92 trigger bindings, in order "
          f"({[len(a) for a in name_arrays]})")
    # Applied state rows: parsed explicitly (the name-array
    # regex above does not capture digits, so the 19
    # version:name rows would otherwise be invisible to it)
    # and compared with the real migration filenames in
    # order, exactly the first 19: append-after-grants slices
    # from 0020 on assert their own bumped row count in their
    # own preflight and never extend this immutable list.
    # Checksums are deliberately not in 0019.
    state_rows = re.findall(
        r"'(\d+:[0-9]{4}_[a-z0-9_]+\.sql)'", do_stmt)
    migration_names = sorted(
        path.name for path in MIGRATIONS_DIR.glob("*.sql"))[:19]
    check(state_rows == [
              f"{index}:{name}" for index, name in
              enumerate(migration_names, start=1)]
          and len(state_rows) == 19,
          "0019 state rows are the exact 19 version:name "
          f"pairs ({state_rows[:2]}...{state_rows[-1:]})")
    # Definition hashes: each SQL literal equals the hash this
    # checker derives from the frozen 0001..0018 inventories and
    # migration text (prosrc, trigger schema-qualified
    # function/tgtype/deferrable, column inventory, constraint
    # name/type, index schema-qualified table binding).
    for label, (count, digest), expected_count in [
            ("function prosrc/return type",
             _function_definition_hash(), 69),
            ("trigger app.function/tgtype/deferrable",
             _trigger_definition_hash(), 92),
            ("column inventory", _column_definition_hash(), 846),
            ("constraint name/type",
             _constraint_definition_hash(), 618),
            ("index app.table binding",
             _index_definition_hash(), 136),
    ]:
        check(count == expected_count
              and do_stmt.count(f"'{digest}'") == 1,
              f"0019 definition hash {label} exact "
              f"({count} rows)")
    # Exact grant matrix: (privilege, object, grantee).
    expected_grants = set()
    for grantee in ("duetvault_app", "duetvault_worker"):
        expected_grants.add(("usage", "schema app", grantee))
        expected_grants.add(
            ("execute", "function app.guard_fail()", grantee))
    for table in _ALL_TABLES_0001_0018:
        for privilege in ("select", "insert"):
            expected_grants.add(
                (privilege, f"app.{table}", "duetvault_app"))
    for table in GRANT_UPDATE_TABLES:
        expected_grants.add(
            ("update", f"app.{table}", "duetvault_app"))
    for table in sorted(GRANT_DELETE_TABLES):
        expected_grants.add(
            ("delete", f"app.{table}", "duetvault_app"))
    for table in ("outbox_events", "notification_deliveries"):
        for privilege in ("select", "update"):
            expected_grants.add(
                (privilege, f"app.{table}", "duetvault_worker"))
    expected_grants.add(
        ("select", "app.notification_delivery_undeleted_refs",
         "duetvault_worker"))
    grants, unparsed_grants = _parse_grant_matrix(statements,
                                                  "grant")
    check(not unparsed_grants,
          f"0019 every GRANT fits the closed grammar "
          f"({unparsed_grants[:2]})")
    check(grants == expected_grants,
          "0019 grant matrix exact "
          f"({len(grants)} tuples; extra "
          f"{sorted(grants - expected_grants)[:4]}, missing "
          f"{sorted(expected_grants - grants)[:4]})")
    check(not any("all tables" in obj or "all sequences" in obj
                  or "all functions" in obj
                  for _, obj, _ in grants),
          "0019 no GRANT ON ALL TABLES/SEQUENCES/FUNCTIONS")
    check(not any(grantee == "public"
                  for _, _, grantee in grants),
          "0019 no grant to PUBLIC")
    check(not any("migration" in obj
                  for _, obj, _ in grants),
          "0019 no grant on schema migration or state table")
    # Exact revoke matrix: PUBLIC stripped first, EXECUTE
    # restated before the single guard_fail grant.
    expected_revokes = {
        ("all", "schema app", "public"),
        ("all", "all tables in schema app", "public"),
        ("all", "all sequences in schema app", "public"),
        ("all", "all functions in schema app", "public"),
        ("execute", "all functions in schema app", "public"),
    }
    revokes, unparsed_revokes = _parse_grant_matrix(statements,
                                                    "revoke")
    check(not unparsed_revokes and revokes == expected_revokes,
          "0019 revoke matrix exact "
          f"(extra {sorted(revokes - expected_revokes)[:4]}, "
          f"missing {sorted(expected_revokes - revokes)[:4]}, "
          f"unparsed {unparsed_revokes[:2]})")
    # Default privileges: revoke PUBLIC on future objects only,
    # never an automatic grant to app or worker.
    defaults = [s for s in statements
                if s.startswith("alter default privileges ")]
    check(defaults == [
        "alter default privileges for role duetvault_owner "
        "in schema app revoke all on tables from public",
        "alter default privileges for role duetvault_owner "
        "in schema app revoke all on sequences from public",
        "alter default privileges for role duetvault_owner "
        "in schema app revoke all on functions from public",
        "alter default privileges for role duetvault_owner "
        "in schema app revoke all on types from public",
        "alter default privileges for role duetvault_owner "
        "in schema migration revoke all on tables from public",
        "alter default privileges for role duetvault_owner "
        "in schema migration revoke all on sequences "
        "from public",
        "alter default privileges for role duetvault_owner "
        "in schema migration revoke all on functions "
        "from public",
        "alter default privileges for role duetvault_owner "
        "in schema migration revoke all on types from public",
        "alter default privileges for role duetvault_owner "
        "revoke all on schemas from public"],
        f"0019 default privileges revoke-only exact, app and "
        f"migration types and schemas included ({defaults})")
    check(len(re.findall(r"\bexecute\b", scan)) == 2,
          "0019 EXECUTE appears only in the revoke/grant pair")
    _check_statement_hashes(check, statements,
                            EXPECTED_HASHES_0019, "0019 ")
    return checker.checks, checker.failures


def _grant_fixture_helpers(sql: str, prefix: str):
    def once(old: str, new: str) -> str:
        assert sql.count(old) == 1, (
            f"{prefix}fixture anchor x{sql.count(old)}: "
            f"{old[:60]}")
        return sql.replace(old, new)

    def add(stmt: str) -> str:
        return once("\nCOMMIT;", f"\n{stmt}\n\nCOMMIT;")

    return once, _fixture_nth(sql, prefix), add


def mutation_fixtures_bootstrap(sql: str):
    once, nth, add = _grant_fixture_helpers(sql, "0000 ")
    fixtures = [
        ("0000 owner LOGIN rejected",
         once("NOBYPASSRLS NOINHERIT NOLOGIN;",
              "NOBYPASSRLS NOINHERIT LOGIN;"), True),
        ("0000 app SUPERUSER rejected",
         nth("NOSUPERUSER", "SUPERUSER", 3), True),
        ("0000 worker BYPASSRLS rejected",
         nth("NOBYPASSRLS", "BYPASSRLS", 4), True),
        ("0000 migrator CREATEROLE rejected",
         nth("NOCREATEROLE", "CREATEROLE", 2), True),
        ("0000 app CREATEDB rejected",
         nth("NOCREATEDB", "CREATEDB", 3), True),
        ("0000 worker REPLICATION rejected",
         nth("NOREPLICATION", "REPLICATION", 4), True),
        ("0000 app INHERIT rejected",
         nth("NOINHERIT LOGIN;", "INHERIT LOGIN;", 2), True),
        ("0000 password literal rejected",
         once("NOBYPASSRLS NOINHERIT LOGIN;\nCREATE ROLE "
              "duetvault_worker",
              "NOBYPASSRLS NOINHERIT LOGIN PASSWORD 'x';\n"
              "CREATE ROLE duetvault_worker"), True),
        ("0000 broker role rejected",
         add("CREATE ROLE duetvault_broker LOGIN;"), True),
        ("0000 readonly role rejected",
         add("CREATE ROLE duetvault_readonly LOGIN;"), True),
        ("0000 relay role rejected",
         add("CREATE ROLE duetvault_relay LOGIN;"), True),
        ("0000 membership INHERIT TRUE rejected",
         once("WITH INHERIT FALSE, SET TRUE", "WITH INHERIT TRUE, SET TRUE"), True),
        ("0000 membership ADMIN TRUE rejected",
         once("SET TRUE, ADMIN FALSE;", "SET TRUE, ADMIN TRUE;"), True),
        ("0000 membership SET FALSE rejected",
         once("SET TRUE, ADMIN FALSE;", "SET FALSE, ADMIN FALSE;"), True),
        ("0000 app member of owner rejected",
         add("GRANT duetvault_owner TO duetvault_app;"), True),
        ("0000 worker member of app rejected",
         add("GRANT duetvault_app TO duetvault_worker;"), True),
        ("0000 CONNECT to PUBLIC rejected",
         once("'GRANT CONNECT ON DATABASE %I TO duetvault_app, '",
              "'GRANT CONNECT ON DATABASE %I TO PUBLIC, '"), True),
        ("0000 TEMP grant rejected",
         once("'GRANT CONNECT ON DATABASE %I TO duetvault_app, '",
              "'GRANT CONNECT, TEMP ON DATABASE %I TO "
              "duetvault_app, '"), True),
        ("0000 database REVOKE dropped rejected",
         once("'REVOKE ALL ON DATABASE %I FROM PUBLIC'",
              "'REVOKE TEMP ON DATABASE %I FROM PUBLIC'"), True),
        ("0000 hardcoded database name rejected",
         nth("current_database()", "'duetvault'", 1), True),
        ("0000 public schema grant rejected",
         add("GRANT USAGE ON SCHEMA public TO duetvault_app;"),
         True),
        ("0000 search_path public rejected",
         nth("SET search_path = ''",
             "SET search_path = 'public'", 2), True),
        ("0000 worker search_path dropped rejected",
         once("ALTER ROLE duetvault_worker SET search_path = '';",
              "ALTER ROLE duetvault_worker SET statement_timeout"
              " = '5s';"), True),
        ("0000 CREATE TABLE rejected",
         add("CREATE TABLE app.extra (id uuid);"), True),
        ("0000 DROP rejected",
         add("DROP ROLE duetvault_worker;"), True),
        ("0000 grant on table rejected",
         add("GRANT SELECT ON app.accounts TO duetvault_app;"),
         True),
        ("0000 dollar-quote comment hiding DROP rejected",
         once("DO $$\nDECLARE\n",
              "DO $$\nDECLARE\n    -- $$; DROP TABLE "
              "app.accounts; SELECT $$\n"), True),
        # Drift outside the future schema app, template
        # database, owner search_path/public revoke, and
        # Unicode-whitespace statement edges.
        ("0000 template database allowed rejected",
         once("'template0', 'template1',\n            'postgres'",
              "'template0'"), True),
        ("0000 pre-existing schema app allowed rejected",
         once("WHERE nspname = 'app'", "WHERE nspname = 'app2'"),
         True),
        ("0000 event trigger assert dropped rejected",
         once("OR EXISTS (SELECT 1 FROM pg_event_trigger)\n",
              ""), True),
        ("0000 subscription assert inverted rejected",
         once("WHERE subdbid = (SELECT oid FROM pg_database",
              "WHERE subdbid <> (SELECT oid FROM pg_database"),
         True),
        ("0000 implicit PUBLIC EXECUTE allowed rejected",
         once("AND (p.proacl IS NULL",
              "AND (p.proacl IS NOT NULL"), True),
        ("0000 implicit PUBLIC type USAGE allowed rejected",
         once("AND (t.typacl IS NULL",
              "AND (t.typacl IS NOT NULL"), True),
        ("0000 PUBLIC user mapping allowed rejected",
         once("WHERE umuser IN (0, owner_oid, migrator_oid,",
              "WHERE umuser IN (owner_oid, migrator_oid,"), True),
        ("0000 large object assert inverted rejected",
         once("WHERE lo.lomowner IN (owner_oid, migrator_oid,",
              "WHERE lo.lomowner NOT IN (owner_oid, "
              "migrator_oid,"), True),
        ("0000 foreign server assert inverted rejected",
         once("WHERE s.srvowner IN (owner_oid, migrator_oid,",
              "WHERE s.srvowner NOT IN (owner_oid, "
              "migrator_oid,"), True),
        ("0000 parameter ACL PUBLIC allowed rejected",
         once("nullif(pa.paracl, '{}'::aclitem[])) AS a\n"
              "            WHERE a.grantee IN (0, owner_oid, "
              "migrator_oid,",
              "nullif(pa.paracl, '{}'::aclitem[])) AS a\n"
              "            WHERE a.grantee IN (owner_oid, "
              "migrator_oid,"), True),
        ("0000 all-roles GUC assert weakened rejected",
         once("WHERE setrole = 0\n", "WHERE setrole = 1\n"),
         True),
        ("0000 owner search_path dropped rejected",
         once("ALTER ROLE duetvault_owner SET search_path = '';",
              "ALTER ROLE duetvault_owner SET statement_timeout"
              " = '5s';"), True),
        ("0000 owner public revoke dropped rejected",
         once("REVOKE ALL ON SCHEMA public FROM "
              "duetvault_owner,\n    duetvault_migrator,",
              "REVOKE ALL ON SCHEMA public FROM "
              "duetvault_migrator,"), True),
        ("0000 NBSP statement edge rejected",
         "\u00a0" + sql, True),
        ("0000 NEL statement edge rejected",
         once("\nCOMMIT;", "\n\u0085COMMIT;"), True),
        ("0000 LS statement edge rejected",
         once("\nCOMMIT;", "\n\u2028COMMIT;"), True),
        ("0000 EM space statement edge rejected",
         once("\nCOMMIT;", "\n\u2003COMMIT;"), True),
        # No CREATE RULE in either file: a DO INSTEAD rule
        # diverts writes around the guards, a DO ALSO rule
        # adds a write they never saw (0019 additionally
        # asserts pg_rewrite empty for app tables; bootstrap
        # needs no such assert because schema app is asserted
        # absent, so no app table can carry a rule yet).
        ("0000 CREATE RULE DO INSTEAD rejected",
         add("CREATE RULE r AS ON INSERT TO app.accounts "
             "DO INSTEAD NOTHING;"), True),
        ("0000 CREATE RULE DO ALSO rejected",
         add("CREATE RULE r AS ON INSERT TO app.accounts "
             "DO ALSO NOTHING;"), True),
        # Normalize limitation, fail-closed: a BOM or a
        # renamed dollar-quote tag is not folded to the frozen
        # form even where PostgreSQL would accept it.
        ("0000 BOM rejected",
         "\ufeff" + sql, True),
        ("0000 dollar-quote tag rename rejected",
         sql.replace("DO $$\n", "DO $body$\n").replace(
             "\n$$;\n", "\n$body$;\n"), True),
        # Owner CREATE on the database, exact: only the owner,
        # no grant option, no CONNECT/TEMP for the owner, no
        # hardcoded database, migration schema asserted absent,
        # and no state row or schema creation in bootstrap.
        ("0000 CREATE to app rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CREATE ON DATABASE %I TO duetvault_app'"),
         True),
        ("0000 CREATE to worker rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CREATE ON DATABASE %I TO duetvault_worker'"),
         True),
        ("0000 CREATE to migrator rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CREATE ON DATABASE %I TO "
              "duetvault_migrator'"), True),
        ("0000 CREATE to PUBLIC rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CREATE ON DATABASE %I TO PUBLIC'"), True),
        ("0000 CREATE grant option rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CREATE ON DATABASE %I TO duetvault_owner "
              "WITH GRANT OPTION'"), True),
        ("0000 CONNECT to owner rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT CONNECT ON DATABASE %I TO duetvault_owner'"),
         True),
        ("0000 TEMP to owner rejected",
         once("'GRANT CREATE ON DATABASE %I TO duetvault_owner'",
              "'GRANT TEMP ON DATABASE %I TO duetvault_owner'"),
         True),
        ("0000 owner in CONNECT list rejected",
         once("'duetvault_worker, duetvault_migrator'",
              "'duetvault_worker, duetvault_migrator, "
              "duetvault_owner'"), True),
        ("0000 CREATE hardcoded database rejected",
         once("    EXECUTE format(\n"
              "        'GRANT CREATE ON DATABASE %I TO "
              "duetvault_owner',\n"
              "        current_database());",
              "    EXECUTE format(\n"
              "        'GRANT CREATE ON DATABASE %I TO "
              "duetvault_owner',\n"
              "        'duetvault');"), True),
        ("0000 pre-existing schema migration allowed rejected",
         once("WHERE nspname = 'migration'",
              "WHERE nspname = 'migration2'"), True),
        ("0000 owner CREATE dropped rejected",
         once("    EXECUTE format(\n"
              "        'GRANT CREATE ON DATABASE %I TO "
              "duetvault_owner',\n"
              "        current_database());\n", ""), True),
        ("0000 insert into migration rejected",
         add("INSERT INTO migration.applied_migrations "
             "(version, name, sha256) VALUES (1, "
             "'0001_foundation.sql', 'x');"), True),
        ("0000 create schema migration rejected",
         add("CREATE SCHEMA migration;"), True),
        # Unknown-grantee ACL asserts: narrowing either assert to
        # one privilege (letting the others through for an unknown
        # role), widening the allowed grantee set, inverting or
        # dropping the assert must all reject. The assert is
        # grantee-based, so it covers CONNECT/CREATE/TEMP on the
        # database and USAGE/CREATE on schema public alike.
        ("0000 unknown CONNECT-only database assert rejected",
         once("AND a.grantee NOT IN (0, d.datdba))",
              "AND a.grantee NOT IN (0, d.datdba) "
              "AND a.privilege_type = 'CONNECT')"), True),
        ("0000 unknown CREATE-only database assert rejected",
         once("AND a.grantee NOT IN (0, d.datdba))",
              "AND a.grantee NOT IN (0, d.datdba) "
              "AND a.privilege_type = 'CREATE')"), True),
        ("0000 unknown TEMP-only database assert rejected",
         once("AND a.grantee NOT IN (0, d.datdba))",
              "AND a.grantee NOT IN (0, d.datdba) "
              "AND a.privilege_type = 'TEMPORARY')"), True),
        ("0000 unknown database grantee allowed rejected",
         once("AND a.grantee NOT IN (0, d.datdba))",
              "AND a.grantee NOT IN (0, d.datdba, owner_oid))"),
         True),
        ("0000 unknown database assert inverted rejected",
         once("AND a.grantee NOT IN (0, d.datdba))",
              "AND a.grantee IN (0, d.datdba))"), True),
        ("0000 unknown USAGE-only public assert rejected",
         once("WHERE rolname = 'pg_database_owner')))",
              "WHERE rolname = 'pg_database_owner')) "
              "AND a.privilege_type = 'USAGE')"), True),
        ("0000 unknown CREATE-only public assert rejected",
         once("WHERE rolname = 'pg_database_owner')))",
              "WHERE rolname = 'pg_database_owner')) "
              "AND a.privilege_type = 'CREATE')"), True),
        ("0000 unknown public grantee allowed rejected",
         once("AND a.grantee NOT IN (0, (SELECT oid",
              "AND a.grantee NOT IN (0, app_oid, (SELECT oid"),
         True),
        ("0000 public owner assert dropped rejected",
         once("WHERE nspname = 'public'\n"
              "                AND nspowner = (SELECT oid FROM pg_roles\n"
              "                    WHERE rolname = 'pg_database_owner'))",
              "WHERE nspname = 'public')"), True),
        ("0000 comment noise accepted",
         once("\nCOMMIT;",
              "\n-- password broker grant drop $$ noise\n"
              "/* security definer */\n\nCOMMIT;"),
         False),
        ("0000 comment inside DO accepted",
         once("DO $$\nDECLARE\n",
              "DO $$\nDECLARE\n    -- database privileges\n"),
         False),
        ("0000 reformat accepted",
         once("CREATE ROLE duetvault_app\n    NOSUPERUSER",
              'create\n    role "duetvault_app"   NOSUPERUSER'),
         False),
    ]
    _assert_fixtures_mutated(sql, fixtures, "0000 ")
    return fixtures


def mutation_fixtures_0019(sql: str):
    once, nth, add = _grant_fixture_helpers(sql, "0019 ")
    do_head, do_sep, do_tail = sql.partition("DO $$\n")
    assert do_sep, "0019 fixture anchor: preflight DO"
    do_body, end_sep, after_do = do_tail.partition("\n$$;\n")
    assert end_sep, "0019 fixture anchor: preflight DO end"
    fixtures = [
        ("0019 worker SELECT accounts rejected",
         add("GRANT SELECT ON app.accounts TO duetvault_worker;"),
         True),
        ("0019 app UPDATE outbox rejected",
         add("GRANT UPDATE ON app.outbox_events "
             "TO duetvault_app;"), True),
        ("0019 app UPDATE tombstones rejected",
         add("GRANT UPDATE ON app.tombstones TO duetvault_app;"),
         True),
        ("0019 app DELETE accounts rejected",
         add("GRANT DELETE ON app.accounts TO duetvault_app;"),
         True),
        ("0019 worker INSERT notification rejected",
         add("GRANT INSERT ON app.notification_deliveries "
             "TO duetvault_worker;"), True),
        ("0019 worker DELETE outbox rejected",
         add("GRANT DELETE ON app.outbox_events "
             "TO duetvault_worker;"), True),
        ("0019 EXECUTE guard other than guard_fail rejected",
         add("GRANT EXECUTE ON FUNCTION app.guard_accounts() "
             "TO duetvault_app;"), True),
        ("0019 EXECUTE validator rejected",
         add("GRANT EXECUTE ON FUNCTION "
             "app.validate_account_ledger() TO duetvault_worker;"),
         True),
        ("0019 ALL PRIVILEGES rejected",
         add("GRANT ALL PRIVILEGES ON app.accounts "
             "TO duetvault_app;"), True),
        ("0019 PUBLIC grant rejected",
         add("GRANT SELECT ON app.accounts TO PUBLIC;"), True),
        ("0019 GRANT OPTION rejected",
         add("GRANT SELECT ON app.accounts TO duetvault_app "
             "WITH GRANT OPTION;"), True),
        ("0019 ADMIN OPTION rejected",
         add("GRANT duetvault_owner TO duetvault_app "
             "WITH ADMIN OPTION;"), True),
        ("0019 broker grant rejected",
         add("GRANT SELECT ON app.accounts TO duetvault_broker;"),
         True),
        ("0019 proxy role grant rejected",
         add("GRANT USAGE ON SCHEMA app TO duetvault_proxy;"),
         True),
        ("0019 GRANT ON ALL TABLES to app rejected",
         add("GRANT SELECT ON ALL TABLES IN SCHEMA app "
             "TO duetvault_app;"), True),
        ("0019 sequence grant rejected",
         add("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app "
             "TO duetvault_app;"), True),
        ("0019 TRUNCATE grant rejected",
         add("GRANT TRUNCATE ON app.accounts TO duetvault_app;"),
         True),
        ("0019 REFERENCES grant rejected",
         add("GRANT REFERENCES ON app.accounts "
             "TO duetvault_app;"), True),
        ("0019 TRIGGER grant rejected",
         add("GRANT TRIGGER ON app.accounts TO duetvault_app;"),
         True),
        ("0019 MAINTAIN grant rejected",
         add("GRANT MAINTAIN ON app.accounts TO duetvault_app;"),
         True),
        ("0019 CREATE on schema rejected",
         add("GRANT CREATE ON SCHEMA app TO duetvault_app;"),
         True),
        ("0019 CONNECT grant rejected",
         add("GRANT CONNECT ON DATABASE duetvault "
             "TO duetvault_app;"), True),
        ("0019 TEMP grant rejected",
         add("GRANT TEMP ON DATABASE duetvault "
             "TO duetvault_worker;"), True),
        ("0019 password literal rejected",
         add("ALTER ROLE duetvault_app PASSWORD 'x';"), True),
        ("0019 owner LOGIN rejected",
         add("ALTER ROLE duetvault_owner LOGIN;"), True),
        ("0019 app SUPERUSER rejected",
         add("ALTER ROLE duetvault_app SUPERUSER;"), True),
        ("0019 worker BYPASSRLS rejected",
         add("ALTER ROLE duetvault_worker BYPASSRLS;"), True),
        ("0019 app CREATEROLE rejected",
         add("ALTER ROLE duetvault_app CREATEROLE;"), True),
        ("0019 search_path public rejected",
         add("ALTER ROLE duetvault_app "
             "SET search_path = 'public';"), True),
        ("0019 migrator INHERIT TRUE rejected",
         add("GRANT duetvault_owner TO duetvault_migrator "
             "WITH INHERIT TRUE, SET TRUE, ADMIN FALSE;"), True),
        ("0019 app member of owner rejected",
         add("GRANT duetvault_owner TO duetvault_app;"), True),
        ("0019 revoke EXECUTE dropped rejected",
         once("REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app "
              "FROM PUBLIC;\n", ""), True),
        ("0019 revoke tables PUBLIC dropped rejected",
         once("REVOKE ALL ON ALL TABLES IN SCHEMA app "
              "FROM PUBLIC;\n", ""), True),
        ("0019 default auto-grant to app rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n    IN SCHEMA app REVOKE ALL ON "
              "TABLES FROM PUBLIC;",
              "ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n    IN SCHEMA app GRANT SELECT ON "
              "TABLES TO duetvault_app;"), True),
        ("0019 default privileges dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n    IN SCHEMA app REVOKE ALL ON "
              "FUNCTIONS FROM PUBLIC;\n", ""), True),
        ("0019 ENABLE ROW LEVEL SECURITY rejected",
         add("ALTER TABLE app.accounts "
             "ENABLE ROW LEVEL SECURITY;"), True),
        ("0019 CREATE POLICY USING true rejected",
         add("CREATE POLICY p ON app.accounts USING (true);"),
         True),
        ("0019 preflight DO dropped rejected",
         do_head + "SELECT 1;\n" + after_do, True),
        ("0019 preflight session assert weakened rejected",
         once("session_user <> 'duetvault_migrator'",
              "session_user <> 'duetvault_app'"), True),
        ("0019 preflight RLS assert dropped rejected",
         nth("OR relforcerowsecurity", "", 2), True),
        ("0019 preflight SECURITY DEFINER assert dropped "
         "rejected",
         once("prosecdef\n", ""), True),
        ("0019 preflight table array shrunk rejected",
         once("'accounts',", ""), True),
        ("0019 preflight function array shrunk rejected",
         once("'guard_fail',", ""), True),
        ("0019 OWNER TO rejected",
         add("ALTER TABLE app.accounts "
             "OWNER TO duetvault_app;"), True),
        ("0019 DISABLE TRIGGER rejected",
         add("ALTER TABLE app.accounts DISABLE TRIGGER ALL;"),
         True),
        ("0019 DROP rejected",
         add("DROP TABLE app.accounts;"), True),
        ("0019 CASCADE rejected",
         add("REVOKE SELECT ON app.accounts FROM duetvault_app "
             "CASCADE;"), True),
        ("0019 SECURITY DEFINER function rejected",
         add("CREATE FUNCTION app.evil() RETURNS void "
             "LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;"),
         True),
        ("0019 create object rejected",
         add("CREATE TABLE app.extra (id uuid);"), True),
        ("0019 dynamic EXECUTE rejected",
         add("DO $$ BEGIN EXECUTE 'GRANT SELECT ON "
             "app.accounts TO PUBLIC'; END $$;"), True),
        ("0019 app SELECT dropped for one table rejected",
         once("GRANT SELECT, INSERT ON\n"
              "    app.account_access_ticket_entries,\n",
              "GRANT SELECT, INSERT ON\n"), True),
        ("0019 worker undeleted-refs SELECT dropped rejected",
         once("GRANT SELECT ON "
              "app.notification_delivery_undeleted_refs\n"
              "    TO duetvault_worker;\n", ""), True),
        ("0019 dollar-quote comment hiding DROP rejected",
         once("DO $$\nDECLARE\n",
              "DO $$\nDECLARE\n    -- $$; DROP TABLE app.accounts;"
              " SELECT $$\n"), True),
        ("0019 relay grant rejected",
         add("GRANT SELECT ON app.accounts "
             "TO duetvault_relay;"), True),
        # F1: explicit vs constraint-backed index split.
        ("0019 preflight explicit index array shrunk rejected",
         once("'ix_tombstones_retain_until',", ""), True),
        ("0019 preflight constraint index array shrunk "
         "rejected",
         once("'pk_accounts',", ""), True),
        ("0019 preflight PK count weakened rejected",
         once("AND con.contype = 'p') <> 43",
              "AND con.contype = 'p') <> 42"), True),
        ("0019 preflight UNIQUE count weakened rejected",
         once("AND con.contype = 'u') <> 17",
              "AND con.contype = 'u') <> 16"), True),
        # F2: precise TOAST exception, never blanket pg_toast.
        ("0019 preflight toast type link weakened rejected",
         nth("AND reltoastrelid <> 0)",
             "AND reltoastrelid >= 0)", 2), True),
        ("0019 preflight toast array type link inverted "
         "rejected",
         nth("OR t.typelem IN (", "OR t.typelem NOT IN (", 2),
         True),
        # F3: C collation on every exact name array.
        ("0019 preflight table array collate dropped rejected",
         nth('ORDER BY relname COLLATE "C"',
              "ORDER BY relname", 3), True),
        ("0019 preflight index array collate dropped rejected",
         nth('ORDER BY c.relname COLLATE "C"',
             "ORDER BY c.relname", 1), True),
        ("0019 preflight trigger array collate dropped "
         "rejected",
         nth('ORDER BY t.tgname COLLATE "C"',
             "ORDER BY t.tgname", 1), True),
        ("0019 preflight table array reordered rejected",
         once("'accounts',\n                    'lease_lineage',",
              "'lease_lineage',\n                    'accounts',"),
         True),
        # F4: unknown grantees on database and public schema.
        ("0019 preflight database unknown grantee allowed "
         "rejected",
         once("a.grantee NOT IN (migrator_oid, app_oid,",
              "a.grantee IN (0, owner_oid, migrator_oid, "
              "app_oid,"), True),
        ("0019 preflight database owner role allowed rejected",
         once("AND datdba IN (owner_oid",
              "AND datdba NOT IN (owner_oid"), True),
        ("0019 preflight public schema unknown grantee "
         "allowed rejected",
         once("a.grantee <> (SELECT oid FROM pg_roles",
              "a.grantee = (SELECT oid FROM pg_roles"), True),
        ("0019 preflight public schema null ACL allowed "
         "rejected",
         once("WHERE nspname = 'public' AND nspacl IS NULL",
              "WHERE nspname = 'public' AND nspacl IS NOT "
              "NULL"), True),
        # F5: all-roles search_path row and session value.
        ("0019 preflight search_path setrole 0 dropped "
         "rejected",
         once("OR (setrole = 0\n", "OR (setrole = 1\n"), True),
        ("0019 preflight session search_path weakened "
         "rejected",
         once("OR current_setting('search_path') <> pg_catalog.quote_ident('')",
              "OR current_setting('search_path') <> 'public'"),
         True),
        # F6: publication reach by all-tables and by schema.
        ("0019 preflight publication all-tables inverted "
         "rejected",
         once("WHERE puballtables", "WHERE NOT puballtables"),
         True),
        ("0019 preflight publication namespace inverted "
         "rejected",
         once("WHERE pnnspid IN (app_schema_oid,",
              "WHERE pnnspid <> app_schema_oid OR pnnspid IN ("),
         True),
        # F7: trigger bindings and function language/volatility.
        ("0019 preflight trigger array shrunk rejected",
         once("'trg_tombstones_guard:tombstones:"
              "app.guard_tombstones'",
              "'trg_tombstones_guard'"),
         True),
        ("0019 preflight trigger disabled allowed rejected",
         once("AND t.tgenabled <> 'O'",
              "AND t.tgenabled = 'O'"), True),
        ("0019 preflight function language weakened rejected",
         once("WHERE lanname = 'plpgsql'",
              "WHERE lanname = 'sql'"), True),
        ("0019 preflight function volatility weakened "
         "rejected",
         once("OR provolatile <> 'v'",
              "OR provolatile <> 'i'"), True),
        # Exact config equality (never containment, which would
        # let a second GUC ride along) and no parameter ACL
        # grant to the four roles or PUBLIC (the
        # session_replication_role trigger-disable path).
        ("0019 preflight setconfig containment weakened "
         "rejected",
         once("AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 4",
              "AND setconfig @> ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 4"),
         True),
        ("0019 preflight proconfig containment weakened "
         "rejected",
         once("OR proconfig IS DISTINCT FROM\n"
              "                        ARRAY['search_path=' || pg_catalog.quote_ident('')]",
              "OR NOT (proconfig @> ARRAY['search_path=' || pg_catalog.quote_ident('')])"),
         True),
        ("0019 preflight parameter ACL assert dropped "
         "rejected",
         once("        OR EXISTS (\n"
              "            SELECT 1 FROM pg_parameter_acl AS pa\n"
              "            CROSS JOIN LATERAL aclexplode(\n"
              "                nullif(pa.paracl, "
              "'{}'::aclitem[])) AS a\n"
              "            WHERE a.grantee IN (0, owner_oid, "
              "migrator_oid,\n"
              "                app_oid, worker_oid))\n", ""),
         True),
        ("0019 preflight parameter ACL PUBLIC allowed "
         "rejected",
         once("WHERE a.grantee IN (0, owner_oid, "
              "migrator_oid,",
              "WHERE a.grantee IN (owner_oid, migrator_oid,"),
         True),
        # Database ACL exact per design role: distinct
        # grantees and total entries both 4 (CONNECT x3 login
        # roles plus CREATE for the owner).
        ("0019 preflight CONNECT distinct weakened rejected",
         once("SELECT count(DISTINCT a.grantee) <> 4",
              "SELECT count(a.grantee) <> 4"), True),
        ("0019 preflight CONNECT total dropped rejected",
         once("count(DISTINCT a.grantee) <> 4\n"
              "                OR count(*) <> 4",
              "count(DISTINCT a.grantee) <> 4"), True),
        # Schema public ACL exact: USAGE and CREATE both
        # present, neither grantable, neither duplicated.
        ("0019 preflight public schema grantable allowed "
         "rejected",
         once("                        'CREATE')\n"
              "                    OR a.is_grantable))",
              "                        'CREATE')))"), True),
        ("0019 preflight public schema privilege distinct "
         "weakened rejected",
         once("SELECT count(DISTINCT a.privilege_type) <> 2",
              "SELECT count(a.privilege_type) <> 2"), True),
        ("0019 preflight public schema privilege total "
         "dropped rejected",
         once("count(DISTINCT a.privilege_type) <> 2\n"
              "                OR count(*) <> 2",
              "count(DISTINCT a.privilege_type) <> 2"), True),
        # Definition hashes, drift outside schema app, type
        # ACL/default privileges, owner search_path pin,
        # session_replication_role and Unicode edges.
        ("0019 definition prosrc hash weakened rejected",
         once("'29b9c8512d6be347b4406d80818d0861ab9068ba710de2cd3f1a7e91225732c3'",
              "'09b9c8512d6be347b4406d80818d0861ab9068ba710de2cd3f1a7e91225732c3'"), True),
        ("0019 definition trigger hash weakened rejected",
         once("'3a512c2f193608414e0fe629f26924ae1b16cf99aaf39"
              "bc76c33d4638bfd1ea4'",
              "'0a512c2f193608414e0fe629f26924ae1b16cf99aaf39"
              "bc76c33d4638bfd1ea4'"), True),
        ("0019 definition column hash weakened rejected",
         once("'d46a53f98674e6788c64c735feff3c23e73d9036f1a31ce"
              "da37af82512ab23d3'",
              "'046a53f98674e6788c64c735feff3c23e73d9036f1a31ce"
              "da37af82512ab23d3'"), True),
        ("0019 definition constraint hash weakened rejected",
         once("'2e150c46dfab31014ef6388013a31023eb66c7696663"
              "addd17228195bb1e0948'",
              "'0e150c46dfab31014ef6388013a31023eb66c7696663"
              "addd17228195bb1e0948'"), True),
        ("0019 definition index hash weakened rejected",
         once("'4b84f1d851dbe050bea1bec9167bf3805594e380f5045"
              "afbd97005d97a640267'",
              "'0b84f1d851dbe050bea1bec9167bf3805594e380f5045"
              "afbd97005d97a640267'"), True),
        ("0019 preflight tgqual assert inverted rejected",
         once("AND (t.tgqual IS NOT NULL",
              "AND (t.tgqual IS NULL"), True),
        ("0019 preflight tgargs assert weakened rejected",
         once("AND (t.tgqual IS NOT NULL\n"
              "                    OR t.tgargs <> ''::bytea",
              "AND (t.tgqual IS NOT NULL\n"
              "                    OR t.tgargs <> 'x'::bytea"), True),
        ("0019 preflight check constraint count weakened "
         "rejected",
         once("AND con.contype = 'c') <> 401",
              "AND con.contype = 'c') <> 400"), True),
        ("0019 preflight FK constraint count weakened rejected",
         once("AND con.contype = 'f') <> 113",
              "AND con.contype = 'f') <> 112"), True),
        ("0019 preflight typacl drift allowed rejected",
         once("WHERE t.typnamespace = app_schema_oid\n"
              "                AND (a.grantee <> owner_oid",
              "WHERE t.typnamespace = app_schema_oid\n"
              "                AND (a.grantee = owner_oid"), True),
        ("0019 default TYPES dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n    IN SCHEMA app REVOKE ALL ON "
              "TYPES FROM PUBLIC;\n", ""), True),
        ("0019 default SCHEMAS dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n    REVOKE ALL ON SCHEMAS FROM "
              "PUBLIC;\n", ""), True),
        ("0019 default TYPES auto-grant to app rejected",
         once("IN SCHEMA app REVOKE ALL ON TYPES FROM PUBLIC;",
              "IN SCHEMA app GRANT USAGE ON TYPES TO "
              "duetvault_app;"), True),
        ("0019 preflight owner search_path count weakened "
         "rejected",
         once("AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 4",
              "AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 3"),
         True),
        ("0019 preflight session_replication_role weakened "
         "rejected",
         once("OR current_setting('session_replication_role')"
              "\n            <> 'origin'",
              "OR current_setting('session_replication_role')"
              "\n            <> 'replica'"), True),
        ("0019 preflight template database allowed rejected",
         once("OR current_database() IN ('template0', "
              "'template1',",
              "OR current_database() IN ('template0',"), True),
        ("0019 preflight event trigger assert dropped rejected",
         once("IF EXISTS (SELECT 1 FROM pg_event_trigger)\n",
              "IF EXISTS (SELECT 1 FROM pg_event_trigger "
              "WHERE false)\n"), True),
        ("0019 preflight subscription assert inverted rejected",
         once("WHERE subdbid = (SELECT oid FROM pg_database",
              "WHERE subdbid <> (SELECT oid FROM pg_database"),
         True),
        ("0019 preflight implicit PUBLIC EXECUTE outside app "
         "allowed rejected",
         once("AND (p.proacl IS NULL",
              "AND (p.proacl IS NOT NULL"), True),
        ("0019 preflight implicit PUBLIC type USAGE outside "
         "app allowed rejected",
         once("AND (t.typacl IS NULL",
              "AND (t.typacl IS NOT NULL"), True),
        ("0019 preflight PUBLIC user mapping allowed rejected",
         once("WHERE umuser IN (0, owner_oid, migrator_oid,",
              "WHERE umuser IN (owner_oid, migrator_oid,"),
         True),
        ("0019 preflight large object assert inverted "
         "rejected",
         once("WHERE lo.lomowner IN (owner_oid, migrator_oid,",
              "WHERE lo.lomowner NOT IN (owner_oid, "
              "migrator_oid,"), True),
        ("0019 preflight foreign server assert inverted "
         "rejected",
         once("WHERE s.srvowner IN (owner_oid, migrator_oid,",
              "WHERE s.srvowner NOT IN (owner_oid, "
              "migrator_oid,"), True),
        # Rewrite rule / extended statistics / inheritance on
        # app tables, foreign keys crossing the schema
        # boundary, the internal RI trigger inventory, and
        # support-function/leakproof flags on the 69
        # functions: weakening any one assert rejects.
        ("0019 preflight pg_rewrite assert weakened rejected",
         once("JOIN pg_class AS c ON c.oid = rw.ev_class",
              "JOIN pg_class AS c ON c.oid <> rw.ev_class"),
         True),
        ("0019 CREATE RULE DO INSTEAD rejected",
         add("CREATE RULE r AS ON INSERT TO app.accounts "
             "DO INSTEAD NOTHING;"), True),
        ("0019 CREATE RULE DO ALSO rejected",
         add("CREATE RULE r AS ON UPDATE TO app.accounts "
             "DO ALSO NOTHING;"), True),
        ("0019 preflight pg_statistic_ext namespace weakened "
         "rejected",
         once("WHERE se.stxnamespace = app_schema_oid",
              "WHERE se.stxnamespace <> app_schema_oid"), True),
        ("0019 preflight pg_statistic_ext relid weakened "
         "rejected",
         once("OR se.stxrelid IN (", "OR se.stxrelid NOT IN ("),
         True),
        ("0019 CREATE STATISTICS rejected",
         add("CREATE STATISTICS app.s ON a, b "
             "FROM app.accounts;"), True),
        ("0019 preflight pg_inherits parent weakened rejected",
         once("WHERE inh.inhparent IN (",
              "WHERE inh.inhparent NOT IN ("), True),
        ("0019 preflight pg_inherits child weakened rejected",
         once("OR inh.inhrelid IN (", "OR inh.inhrelid NOT IN ("),
         True),
        ("0019 preflight external FK confrelid weakened "
         "rejected",
         once("AND ((con.confrelid IN (",
              "AND ((con.confrelid NOT IN ("), True),
        ("0019 preflight app FK target outside weakened "
         "rejected",
         once("AND con.confrelid NOT IN (",
              "AND con.confrelid IN ("), True),
        ("0019 preflight RI trigger count weakened rejected",
         once("AND t.tgisinternal) <> 452",
              "AND t.tgisinternal) <> 451"), True),
        ("0019 preflight RI function name weakened rejected",
         once("'RI_FKey_restrict_del'", "'RI_FKey_cascade_del'"),
         True),
        ("0019 preflight RI tgconstraint weakened rejected",
         once("AND (t.tgconstraint = '0'::oid",
              "AND (t.tgconstraint <> '0'::oid"), True),
        ("0019 preflight RI distinct function count weakened "
         "rejected",
         once("OR (SELECT count(DISTINCT t.tgfoid)",
              "OR (SELECT count(t.tgfoid)"), True),
        ("0019 preflight prosupport weakened rejected",
         once("OR prosupport <> '0'::oid",
              "OR prosupport = '0'::oid"), True),
        ("0019 preflight proleakproof inverted rejected",
         once("OR proleakproof", "OR NOT proleakproof"), True),
        # Collation hash carries schema/provider/deterministic
        # and the function hash the schema-qualified return
        # type: dropping any component rejects.
        ("0019 definition collation schema dropped rejected",
         nth("ELSE (SELECT cn.nspname || '.'",
              "ELSE (SELECT '' || '.'", 2), True),
        ("0019 definition collation provider dropped rejected",
         nth("|| co.collprovider::text || ':'", "|| ':'", 2), True),
        ("0019 definition collation deterministic dropped "
         "rejected",
         nth("|| co.collisdeterministic", "|| true", 2), True),
        ("0019 definition return type schema dropped rejected",
         once("SELECT string_agg(p.proname || ':' || tn.nspname",
              "SELECT string_agg(p.proname || ':' || ''"), True),
        # Trigger function identity is namespace-exact in both
        # the array and the hash (pronamespace = schema app
        # plus app.<function> in the compared string), RI
        # internal triggers stay pg_catalog, and index table
        # identity is namespace-exact (indrelid in app plus
        # app.<table> in the hash, conindid index in app on
        # the constraint's own table): dropping or changing
        # any namespace component rejects, so a same-named
        # SECURITY DEFINER function or table outside app
        # cannot stand in on proname/relname alone.
        ("0019 trigger array pronamespace dropped rejected",
         once("AND p.pronamespace = app_schema_oid\n"
              "                AND NOT t.tgisinternal) "
              "IS DISTINCT FROM",
              "AND NOT t.tgisinternal) IS DISTINCT FROM"),
         True),
        ("0019 trigger array pronamespace changed rejected",
         once("AND p.pronamespace = app_schema_oid\n"
              "                AND NOT t.tgisinternal) "
              "IS DISTINCT FROM",
              "AND p.pronamespace <> app_schema_oid\n"
              "                AND NOT t.tgisinternal) "
              "IS DISTINCT FROM"), True),
        ("0019 trigger array function schema dropped "
         "rejected",
         once("|| ':' || fn.nspname || '.' || p.proname\n"
              "                ORDER BY t.tgname",
              "|| ':' || '' || '.' || p.proname\n"
              "                ORDER BY t.tgname"), True),
        ("0019 trigger hash pronamespace dropped rejected",
         once("AND p.pronamespace = app_schema_oid\n"
              "                AND NOT t.tgisinternal), ''),",
              "AND NOT t.tgisinternal), ''),"), True),
        ("0019 trigger hash pronamespace changed rejected",
         once("AND p.pronamespace = app_schema_oid\n"
              "                AND NOT t.tgisinternal), ''),",
              "AND p.pronamespace <> app_schema_oid\n"
              "                AND NOT t.tgisinternal), ''),"),
         True),
        ("0019 trigger hash function schema dropped rejected",
         once("|| ':' || fn.nspname || '.' || p.proname\n"
              "                    || ':' || t.tgtype",
              "|| ':' || '' || '.' || p.proname\n"
              "                    || ':' || t.tgtype"), True),
        ("0019 RI trigger namespace changed rejected",
         once("AND n.nspname = 'pg_catalog'",
              "AND n.nspname = 'app'"), True),
        ("0019 index indrelid namespace inverted rejected",
         once("AND t.relnamespace <> app_schema_oid)",
              "AND t.relnamespace = app_schema_oid)"), True),
        ("0019 index hash table schema dropped rejected",
         once("SELECT string_agg(c.relname || ':' || "
              "tn.nspname",
              "SELECT string_agg(c.relname || ':' || ''"),
         True),
        ("0019 index hash indrelid namespace dropped "
         "rejected",
         once("AND t.relnamespace = app_schema_oid), ''),",
              "), ''),"), True),
        ("0019 constraint conindid link weakened rejected",
         once("WHERE ix.indexrelid = con.conindid",
              "WHERE ix.indexrelid <> con.conindid"), True),
        ("0019 constraint conindid namespace changed "
         "rejected",
         once("AND ic.relnamespace\n"
              "                            = app_schema_oid",
              "AND ic.relnamespace\n"
              "                            <> app_schema_oid"),
         True),
        # Reverse direction: an extra non-internal trigger
        # on an app table running a function outside app and
        # an extra index on an app table residing outside
        # app are invisible to the name arrays (they filter
        # on the object's own namespace), so the two EXISTS
        # asserts anchored on the app table are the only
        # thing rejecting them: inverting the outside-app
        # namespace test, weakening the app-table anchor, or
        # weakening the join/internal filter rejects.
        ("0019 extra trigger outside app pronamespace "
         "inverted rejected",
         once("AND p.pronamespace <> app_schema_oid)",
              "AND p.pronamespace = app_schema_oid)"), True),
        ("0019 extra trigger outside app tgrelid anchor "
         "weakened rejected",
         once("JOIN pg_class AS c ON c.oid = t.tgrelid\n"
              "            JOIN pg_proc AS p "
              "ON p.oid = t.tgfoid\n"
              "            WHERE c.relnamespace "
              "= app_schema_oid\n"
              "                AND NOT t.tgisinternal\n"
              "                AND p.pronamespace "
              "<> app_schema_oid)",
              "JOIN pg_class AS c ON c.oid <> t.tgrelid\n"
              "            JOIN pg_proc AS p "
              "ON p.oid = t.tgfoid\n"
              "            WHERE c.relnamespace "
              "= app_schema_oid\n"
              "                AND NOT t.tgisinternal\n"
              "                AND p.pronamespace "
              "<> app_schema_oid)"), True),
        ("0019 extra trigger outside app internal filter "
         "inverted rejected",
         once("WHERE c.relnamespace = app_schema_oid\n"
              "                AND NOT t.tgisinternal\n"
              "                AND p.pronamespace "
              "<> app_schema_oid)",
              "WHERE c.relnamespace = app_schema_oid\n"
              "                AND t.tgisinternal\n"
              "                AND p.pronamespace "
              "<> app_schema_oid)"), True),
        ("0019 extra index outside app relnamespace "
         "inverted rejected",
         once("AND ic.relnamespace <> app_schema_oid)",
              "AND ic.relnamespace = app_schema_oid)"), True),
        ("0019 extra index outside app indrelid anchor "
         "inverted rejected",
         once("WHERE t.relnamespace = app_schema_oid\n"
              "                AND ic.relnamespace "
              "<> app_schema_oid)",
              "WHERE t.relnamespace <> app_schema_oid\n"
              "                AND ic.relnamespace "
              "<> app_schema_oid)"), True),
        ("0019 extra index outside app indexrelid join "
         "weakened rejected",
         once("JOIN pg_class AS ic "
              "ON ic.oid = ix.indexrelid\n"
              "            JOIN pg_class AS t "
              "ON t.oid = ix.indrelid\n"
              "            WHERE t.relnamespace",
              "JOIN pg_class AS ic "
              "ON ic.oid <> ix.indexrelid\n"
              "            JOIN pg_class AS t "
              "ON t.oid = ix.indrelid\n"
              "            WHERE t.relnamespace"), True),
        # Migration state inventory: dropping or inverting
        # any state assert, widening the app+migration
        # carve-out, or letting a grant/default/insert touch
        # migration rejects. Database CREATE belongs to the
        # owner alone, exactly once, without grant option.
        ("0019 state schema owner inverted rejected",
         once("WHERE oid = migration_schema_oid\n"
              "                AND nspowner = owner_oid",
              "WHERE oid = migration_schema_oid\n"
              "                AND nspowner <> owner_oid"), True),
        ("0019 owner third schema allowed rejected",
         once("AND oid NOT IN (app_schema_oid,\n"
              "                        migration_schema_oid)",
              "AND oid NOT IN (app_schema_oid,\n"
              "                        migration_schema_oid,\n"
              "                        (SELECT oid FROM "
              "pg_namespace WHERE nspname = 'extra'))"),
         True),
        ("0019 state extra table allowed rejected",
         once("ARRAY['applied_migrations']",
              "ARRAY['applied_migrations', 'extra']"), True),
        ("0019 state extra index allowed rejected",
         once("ARRAY['pk_applied_migrations']",
              "ARRAY['pk_applied_migrations', 'extra']"), True),
        ("0019 state constraint deparse weakened rejected",
         once("'CHECK ((version >= 1))'",
              "'CHECK ((version >= 0))'"), True),
        ("0019 state constraint type weakened rejected",
         once("'ck_applied_migrations_sha256:c:'",
              "'ck_applied_migrations_sha256:x:'"), True),
        ("0019 state column type changed rejected",
         once("'2:name:text:true:'",
              "'2:name:integer:true:'"), True),
        ("0019 state column order changed rejected",
         once("'1:version:integer:true:-'",
              "'2:version:integer:true:-'"), True),
        ("0019 state default changed rejected",
         once("= 'clock_timestamp()')", "= 'now()')"), True),
        ("0019 state default count weakened rejected",
         once("WHERE d.adrelid = state_table_oid) <> 1",
              "WHERE d.adrelid = state_table_oid) <> 0"), True),
        ("0019 state ACL app allowed rejected",
         once("WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid",
              "WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee NOT IN "
              "(owner_oid, app_oid)"), True),
        ("0019 state ACL worker allowed rejected",
         once("WHERE msc.relnamespace = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid",
              "WHERE msc.relnamespace = migration_schema_oid\n"
              "                AND (a.grantee NOT IN "
              "(owner_oid, worker_oid)"), True),
        ("0019 state ACL PUBLIC allowed rejected",
         once("WHERE mst.typnamespace = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid",
              "WHERE mst.typnamespace = migration_schema_oid\n"
              "                AND (a.grantee NOT IN "
              "(owner_oid, 0)"), True),
        ("0019 state ACL unknown grantor allowed rejected",
         once("WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid\n"
              "                    OR a.grantor <> owner_oid))",
              "WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid\n"
              "                    OR a.grantor NOT IN "
              "(owner_oid, 999999::oid)))"), True),
        ("0019 state rows missing rejected",
         once(",\n                    '19:0019_grants.sql']",
              "]"), True),
        ("0019 state rows extra rejected",
         once("'19:0019_grants.sql']",
              "'19:0019_grants.sql',\n"
              "                    '20:0020_extra.sql']"), True),
        ("0019 state rows renamed rejected",
         once("'19:0019_grants.sql']",
              "'19:0019_grant.sql']"), True),
        ("0019 state rows count weakened rejected",
         once("FROM migration.applied_migrations) <> 19",
              "FROM migration.applied_migrations) <> 18"), True),
        ("0019 publication migration schema dropped rejected",
         once("WHERE pnnspid IN (app_schema_oid,\n"
              "                migration_schema_oid)",
              "WHERE pnnspid = app_schema_oid"), True),
        ("0019 publication state table dropped rejected",
         once("OR pr.prrelid = state_table_oid", ""), True),
        ("0019 state FK in allowed rejected",
         once("OR con.confrelid = state_table_oid",
              "OR con.confrelid <> state_table_oid"), True),
        ("0019 state FK out allowed rejected",
         once("AND (con.conrelid = state_table_oid\n"
              "                    OR con.confrelid",
              "AND (con.conrelid <> state_table_oid\n"
              "                    OR con.confrelid"), True),
        ("0019 state trigger allowed rejected",
         once("WHERE t.tgrelid = state_table_oid",
              "WHERE t.tgrelid <> state_table_oid"), True),
        ("0019 state rule allowed rejected",
         once("WHERE rw.ev_class = state_table_oid",
              "WHERE rw.ev_class <> state_table_oid"), True),
        ("0019 state statistics allowed rejected",
         once("OR se.stxrelid = state_table_oid",
              "OR se.stxrelid <> state_table_oid"), True),
        ("0019 state inheritance parent allowed rejected",
         once("WHERE inh.inhparent = state_table_oid",
              "WHERE inh.inhparent <> state_table_oid"), True),
        ("0019 state inheritance child allowed rejected",
         once("OR inh.inhrelid = state_table_oid",
              "OR inh.inhrelid <> state_table_oid"), True),
        ("0019 state policy allowed rejected",
         once("WHERE p.polrelid = state_table_oid",
              "WHERE p.polrelid <> state_table_oid"), True),
        ("0019 state extra function allowed rejected",
         once("WHERE pronamespace = migration_schema_oid",
              "WHERE pronamespace <> migration_schema_oid"),
         True),
        ("0019 state extra type allowed rejected",
         once("ARRAY['_applied_migrations',",
              "ARRAY['_applied_migrations', 'extra',"), True),
        ("0019 state other relkind allowed rejected",
         nth("AND relkind NOT IN ('r', 'i'))",
             "AND relkind NOT IN ('r', 'i', 'S'))", 1), True),
        ("0019 state column ACL allowed rejected",
         once("OR at.attidentity <> ''\n"
              "                    OR at.attacl IS NOT NULL",
              "OR at.attidentity <> ''"), True),
        ("0019 state constraint validated dropped rejected",
         once("WHERE con.conrelid = state_table_oid\n"
              "                AND (NOT con.convalidated",
              "WHERE con.conrelid = state_table_oid\n"
              "                AND (con.convalidated"), True),
        ("0019 state index partial allowed rejected",
         once("AND ix.indislive AND ix.indpred IS NULL",
              "AND ix.indislive"), True),
        ("0019 drift carve-out widened rejected",
         nth("WHERE n.oid NOT IN (app_schema_oid,\n"
             "                    migration_schema_oid)",
             "WHERE n.oid NOT IN (app_schema_oid,\n"
             "                    migration_schema_oid,\n"
             "                    (SELECT oid FROM pg_namespace "
             "WHERE nspname = 'extra'))", 1), True),
        ("0019 owner outside state widened rejected",
         once("AND (c.oid = state_table_oid",
              "AND (c.oid <> state_table_oid"), True),
        ("0019 database owner CREATE missing rejected",
         once("worker_oid, owner_oid, d.datdba",
              "worker_oid, d.datdba"), True),
        ("0019 database owner CONNECT allowed rejected",
         once("a.privilege_type <> 'CREATE'",
              "a.privilege_type <> 'CONNECT'"), True),
        ("0019 database owner TEMP allowed rejected",
         once("a.privilege_type <> 'CREATE'",
              "a.privilege_type <> 'TEMP'"), True),
        ("0019 database owner grant option allowed rejected",
         once("AND (a.privilege_type <> 'CREATE'\n"
              "                            OR a.is_grantable))",
              "AND a.privilege_type <> 'CREATE')"), True),
        ("0019 database CREATE app allowed rejected",
         once("OR (a.grantee = owner_oid",
              "OR (a.grantee IN (owner_oid, app_oid)"), True),
        ("0019 database CREATE worker allowed rejected",
         once("OR (a.grantee = owner_oid",
              "OR (a.grantee IN (owner_oid, worker_oid)"),
         True),
        ("0019 database CREATE migrator allowed rejected",
         once("OR (a.grantee = owner_oid",
              "OR (a.grantee IN (owner_oid, migrator_oid)"),
         True),
        ("0019 database CREATE PUBLIC allowed rejected",
         once("OR (a.grantee = owner_oid",
              "OR (a.grantee IN (owner_oid, 0)"), True),
        ("0019 database CREATE unknown allowed rejected",
         once("OR (a.grantee = owner_oid",
              "OR (a.grantee IN (owner_oid, 999999::oid)"),
         True),
        ("0019 database ACL distinct count weakened rejected",
         once("count(DISTINCT a.grantee) <> 4",
              "count(DISTINCT a.grantee) <> 3"), True),
        ("0019 database ACL total count weakened rejected",
         once("OR count(*) <> 4", "OR count(*) <> 3"), True),
        ("0019 grant SELECT migration to app rejected",
         add("GRANT SELECT ON migration.applied_migrations "
             "TO duetvault_app;"), True),
        ("0019 grant SELECT migration to worker rejected",
         add("GRANT SELECT ON migration.applied_migrations "
             "TO duetvault_worker;"), True),
        ("0019 grant USAGE migration to app rejected",
         add("GRANT USAGE ON SCHEMA migration "
             "TO duetvault_app;"), True),
        ("0019 grant USAGE migration to worker rejected",
         add("GRANT USAGE ON SCHEMA migration "
             "TO duetvault_worker;"), True),
        ("0019 default migration tables dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n"
              "    IN SCHEMA migration REVOKE ALL ON TABLES "
              "FROM PUBLIC;\n", ""), True),
        ("0019 default migration sequences dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n"
              "    IN SCHEMA migration REVOKE ALL ON SEQUENCES "
              "FROM PUBLIC;\n", ""), True),
        ("0019 default migration functions dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n"
              "    IN SCHEMA migration REVOKE ALL ON FUNCTIONS "
              "FROM PUBLIC;\n", ""), True),
        ("0019 default migration types dropped rejected",
         once("ALTER DEFAULT PRIVILEGES FOR ROLE "
              "duetvault_owner\n"
              "    IN SCHEMA migration REVOKE ALL ON TYPES "
              "FROM PUBLIC;\n", ""), True),
        ("0019 insert into migration rejected",
         add("INSERT INTO migration.applied_migrations "
             "(version, name, sha256) VALUES (20, "
             "'0020_extra.sql', 'x');"), True),
        ("0019 revoke owner CREATE rejected",
         add("REVOKE CREATE ON DATABASE duetvault "
             "FROM duetvault_owner;"), True),
        ("0019 create schema migration rejected",
         add("CREATE SCHEMA migration;"), True),
        # Normalize limitation, fail-closed (see the grant
        # section header): PostgreSQL-equivalent spellings
        # normalize() does not fold reject instead of passing
        # as comment/reformat noise.
        ("0019 BOM rejected",
         "\ufeff" + sql, True),
        ("0019 dollar-quote tag rename rejected",
         sql.replace("DO $$\n", "DO $body$\n").replace(
             "\n$$;\n", "\n$body$;\n"), True),
        ("0019 E-string literal rejected",
         once("session_user <> 'duetvault_migrator'",
              "session_user <> E'duetvault_migrator'"), True),
        ("0019 U& string literal rejected",
         once("session_user <> 'duetvault_migrator'",
              "session_user <> U&'duetvault_migrator'"), True),
        ("0019 string literal concatenation rejected",
         once("AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]",
              "AND setconfig = ARRAY['search_'\n"
              "                        'path=']"), True),
        ("0019 NBSP statement edge rejected",
         "\u00a0" + sql, True),
        ("0019 NEL statement edge rejected",
         once("\nCOMMIT;", "\n\u0085COMMIT;"), True),
        ("0019 LS statement edge rejected",
         once("\nCOMMIT;", "\n\u2028COMMIT;"), True),
        ("0019 EM space statement edge rejected",
         once("\nCOMMIT;", "\n\u2003COMMIT;"), True),
        ("0019 comment noise accepted",
         once("\nCOMMIT;",
              "\n-- password broker grant drop $$ noise\n"
              "/* security definer create policy */\n\nCOMMIT;"),
         False),
        ("0019 comment inside preflight accepted",
         once("DO $$\nDECLARE\n",
              "DO $$\nDECLARE\n    -- preflight inventory\n"),
         False),
        ("0019 reformat accepted",
         once("GRANT USAGE ON SCHEMA app TO duetvault_app, "
              "duetvault_worker;",
              'grant\n    usage on schema "app" to '
              '"duetvault_app",   "duetvault_worker";'), False),
    ]
    _assert_fixtures_mutated(sql, fixtures, "0019 ")
    return fixtures


# ---------------------------------------------------------------------
# STATE_INVENTORY_ASSERT_SQL: the executor-contract constant in
# migration_runner.py. Pure data here too: this checker only reads
# the Python source as text, extracts the one string literal with
# ast, and freezes it by hash and markers, cross-checked against
# the 0019 preflight so the assert the executor runs before
# trusting state rows cannot drift looser than the inventory 0019
# re-asserts. It must contain no row read, no INSERT/GRANT/REVOKE/
# DDL and no credential: it can only raise inconsistent_state.
# ---------------------------------------------------------------------

MIGRATION_RUNNER = (Path(__file__).resolve().parent
                    / "migration_runner.py")

# Fragments that must appear, normalized, in both the assert and
# the 0019 preflight DO block, with the assert-side exact count.
_STATE_ASSERT_FRAGMENTS = [
    ("array['applied_migrations']", 1),
    ("array['pk_applied_migrations']", 1),
    ("relowner <> owner_oid", 3),
    ("ic.relname = 'pk_applied_migrations'", 1),
    ("ix.indpred is null", 1),
    ("con.conindid = ic.oid", 1),
    ("pronamespace = migration_schema_oid", 1),
    ("array['_applied_migrations','applied_migrations']", 1),
    ("arr.typelem = rt.oid", 1),
    ("collnamespace = migration_schema_oid", 1),
    ("oprnamespace = migration_schema_oid", 1),
    ("extnamespace = migration_schema_oid", 1),
    ("at.attrelid = state_table_oid", 2),
    ("1:version:integer:true:-", 1),
    ("pg_get_expr(d.adbin,d.adrelid)", 1),
    ("'clock_timestamp()'", 1),
    ("pg_get_constraintdef(con.oid)", 1),
    ("ck_applied_migrations_name:c:", 1),
    ("t.tgrelid = state_table_oid", 1),
    ("rw.ev_class = state_table_oid", 1),
    ("p.polrelid = state_table_oid", 1),
    ("inh.inhparent = state_table_oid", 1),
    ("con.confrelid = state_table_oid", 1),
    ("se.stxrelid = state_table_oid", 1),
    ("msn.oid = migration_schema_oid", 1),
    ("msc.relnamespace = migration_schema_oid", 1),
    ("mst.typnamespace = migration_schema_oid", 1),
    ("a.grantee <> owner_oid", 5),
    ("relkind not in('r','i')", 1),
    ("attacl is not null", 1),
    ("con.coninhcount <> 0", 1),
]


def _state_inventory_assert_sql(runner_text: str):
    """The one STATE_INVENTORY_ASSERT_SQL string literal, or None
    if the assignment is missing, duplicated or not a plain str."""
    try:
        tree = ast.parse(runner_text)
    except SyntaxError:
        return None
    values = []
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if any(isinstance(t, ast.Name)
               and t.id == "STATE_INVENTORY_ASSERT_SQL"
               for t in node.targets):
            if isinstance(node.value, ast.Constant) and \
                    isinstance(node.value.value, str):
                values.append(node.value.value)
            else:
                values.append(None)
    return values[0] if len(values) == 1 else None


def validate_state_inventory_assert(runner_text: str):
    """Frozen executor-contract assert: exact inventory, raise-only."""
    checker = _Checker()
    check = checker.check
    assert_sql = _state_inventory_assert_sql(runner_text)
    check(assert_sql is not None,
          "state assert constant is exactly one string literal")
    if assert_sql is None:
        return checker.checks, checker.failures
    statements = _grant_statements(assert_sql)
    check(len(statements) == 1
          and statements[0].startswith("do $$ declare")
          and statements[0].endswith("end $$"),
          "state assert is exactly one DO block")
    do_stmt = statements[0] if statements else ""
    check(digest(do_stmt) == EXPECTED_HASH_STATE_INVENTORY_ASSERT,
          "state assert frozen normalized hash exact")
    _check_preflight_markers(check, do_stmt, [
            ("inconsistent_state", 5),
            ("migration_schema_oid is null", 2),
            ("state_table_oid is null", 2),
            ("then return", 1),
            ("nspowner = owner_oid", 2),
            ("puballtables", 1),
            ("pnnspid = migration_schema_oid", 1),
            ("pr.prrelid = state_table_oid", 1),
            ("from pg_event_trigger", 1),
            ("from pg_subscription", 1),
            ("reltoastrelid", 4),
    ], "state-assert ")
    # Cross-check against 0019: every fragment is in both, so
    # loosening either side alone fails here or in validate_0019.
    do_0019 = _grant_statements(
        MIGRATION_0019.read_text(encoding="utf-8"))[1]
    for fragment, count in _STATE_ASSERT_FRAGMENTS:
        check(do_stmt.count(fragment) == count
              and fragment in do_0019,
              f"state assert fragment {fragment!r} x{count} "
              f"and present in 0019 preflight")
    scan = _grant_scan(assert_sql)
    for label, pattern in [
            ("no state row read",
             r"from migration\.applied_migrations"),
            ("no INSERT/UPDATE/DELETE",
             r"\b(insert|update|delete)\b"),
            ("no GRANT/REVOKE", r"\b(grant|revoke)\b"),
            ("no DDL", r"\b(create|alter|drop|truncate)\b"),
            ("no COPY or dynamic SQL", r"\b(copy|execute)\b"),
            ("no password or credential literal",
             r"\bpassword\b|\bpasswd\b|\bcredential"),
    ]:
        check(not re.search(pattern, scan),
              f"state assert {label}")
    return checker.checks, checker.failures


def mutation_fixtures_state_inventory_assert(runner_text: str):
    def once(old: str, new: str) -> str:
        assert runner_text.count(old) == 1, (
            f"state-assert fixture anchor "
            f"x{runner_text.count(old)}: {old[:60]}")
        return runner_text.replace(old, new)

    fixtures = [
        ("state assert trigger clause dropped rejected",
         once("WHERE t.tgrelid = state_table_oid",
              "WHERE false"), True),
        ("state assert rule clause dropped rejected",
         once("WHERE rw.ev_class = state_table_oid",
              "WHERE false"), True),
        ("state assert policy clause dropped rejected",
         once("WHERE p.polrelid = state_table_oid",
              "WHERE false"), True),
        ("state assert FK clause dropped rejected",
         once("OR con.confrelid = state_table_oid",
              "OR false"), True),
        ("state assert statistics clause dropped rejected",
         once("OR se.stxrelid = state_table_oid",
              "OR false"), True),
        ("state assert inheritance clause dropped rejected",
         once("WHERE inh.inhparent = state_table_oid",
              "WHERE false"), True),
        ("state assert publication clause dropped rejected",
         once("WHERE pr.prrelid = state_table_oid",
              "WHERE false"), True),
        ("state assert table owner inverted rejected",
         once("AND (relowner <> owner_oid OR relrowsecurity",
              "AND (relowner = owner_oid OR relrowsecurity"),
         True),
        ("state assert unknown ACL allowed rejected",
         once("WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee <> owner_oid",
              "WHERE msn.oid = migration_schema_oid\n"
              "                AND (a.grantee = owner_oid"), True),
        ("state assert column inventory weakened rejected",
         once("'1:version:integer:true:-'",
              "'1:version:bigint:true:-'"), True),
        ("state assert constraint deparse dropped rejected",
         once("pg_get_constraintdef(con.oid)",
              "con.conname"), True),
        ("state assert default weakened rejected",
         once("= 'clock_timestamp()')",
              "IS NOT NULL)"), True),
        ("state assert extra object allowed rejected",
         once("AND relkind NOT IN ('r', 'i'))",
              "AND relkind NOT IN ('r', 'i', 'S'))"), True),
        ("state assert PK index weakened rejected",
         once("ic.relname = 'pk_applied_migrations'",
              "ic.relname = 'pk_applied'"), True),
        ("state assert schema/table xor weakened rejected",
         once("    IF migration_schema_oid IS NULL\n"
              "        OR state_table_oid IS NULL THEN",
              "    IF migration_schema_oid IS NULL\n"
              "        AND state_table_oid IS NULL THEN"), True),
        ("state assert GRANT added rejected",
         once("END\n$$;\n\"\"\"",
              "GRANT SELECT ON migration.applied_migrations "
              "TO duetvault_app;\nEND\n$$;\n\"\"\""), True),
        ("state assert row read added rejected",
         once("END\n$$;\n\"\"\"",
              "PERFORM count(*) FROM "
              "migration.applied_migrations;\nEND\n$$;\n\"\"\""),
         True),
    ]
    _assert_fixtures_mutated(runner_text, fixtures, "state-assert ")
    return fixtures


def main() -> int:
    suites = [
        ("0000_roles (bootstrap, not a migration)", BOOTSTRAP_0000,
         validate_bootstrap, mutation_fixtures_bootstrap),
        ("0001_foundation", MIGRATION, validate, mutation_fixtures),
        ("0002_device_registry", MIGRATION_0002, validate_0002,
         mutation_fixtures_0002),
        ("0003_device_directive", MIGRATION_0003, validate_0003,
         mutation_fixtures_0003),
        ("0004_account_audit_log", MIGRATION_0004, validate_0004,
         mutation_fixtures_0004),
        ("0005_space_audit_log", MIGRATION_0005, validate_0005,
         mutation_fixtures_0005),
        ("0006_account_quota_ledger", MIGRATION_0006, validate_0006,
         mutation_fixtures_0006),
        ("0007_space_membership", MIGRATION_0007, validate_0007,
         mutation_fixtures_0007),
        ("0008_space_configuration", MIGRATION_0008, validate_0008,
         mutation_fixtures_0008),
        ("0009_space_item_upload", MIGRATION_0009, validate_0009,
         mutation_fixtures_0009),
        ("0010_space_item_deletion", MIGRATION_0010, validate_0010,
         mutation_fixtures_0010),
        ("0011_account_cloud_connection", MIGRATION_0011,
         validate_0011, mutation_fixtures_0011),
        ("0012_account_email_change", MIGRATION_0012,
         validate_0012, mutation_fixtures_0012),
        ("0013_space_cloud_storage", MIGRATION_0013,
         validate_0013, mutation_fixtures_0013),
        ("0014_notification_delivery", MIGRATION_0014,
         validate_0014, mutation_fixtures_0014),
        ("0015_account_closure", MIGRATION_0015,
         validate_0015, mutation_fixtures_0015),
        ("0016_account_vault_backup", MIGRATION_0016,
         validate_0016, mutation_fixtures_0016),
        ("0017_space_lifecycle", MIGRATION_0017,
         validate_0017, mutation_fixtures_0017),
        ("0018_account_access_tickets", MIGRATION_0018,
         validate_0018, mutation_fixtures_0018),
        ("0019_grants", MIGRATION_0019, validate_0019,
         mutation_fixtures_0019),
        ("0020_account_lock", MIGRATION_0020, validate_0020,
         mutation_fixtures_0020),
        ("0021_account_recovery_key_attempts", MIGRATION_0021,
         validate_0021, mutation_fixtures_0021),
        ("migration_runner STATE_INVENTORY_ASSERT_SQL "
         "(executor contract, not executed)", MIGRATION_RUNNER,
         validate_state_inventory_assert,
         mutation_fixtures_state_inventory_assert),
    ]
    total_checks = 0
    total_fixtures = 0
    failed = 0
    for label, path, validator, fixture_fn in suites:
        if not path.is_file():
            print(f"FAIL checked file exists: {path}")
            return 1
        sql = path.read_text(encoding="utf-8")
        checks, failures = validator(sql)
        total_checks += checks
        for failure in failures:
            print(f"FAIL {label} {failure}")
        print(f"{'FAIL' if failures else 'PASS'} {label}: "
              f"{checks - len(failures)}/{checks} checks")
        fixtures = fixture_fn(sql)
        total_fixtures += len(fixtures)
        mutation_failures = []
        for fixture_label, mutated, expect_rejected in fixtures:
            _, mutated_failures = validator(mutated)
            rejected = bool(mutated_failures)
            ok = rejected == expect_rejected
            print(f"{'PASS' if ok else 'FAIL'} mutation fixture: "
                  f"{fixture_label}"
                  + ("" if ok
                     else f" (failures: {mutated_failures[:3]})"))
            if not ok:
                mutation_failures.append(fixture_label)
        failed += len(failures) + len(mutation_failures)
    print()
    if failed:
        print(f"FAILED: {failed} checks/fixtures across migrations")
        return 1
    print(f"OK: all {total_checks} static checks and "
          f"{total_fixtures} mutation fixtures passed")
    print("NOTE: static text checks only; the SQL files have not "
          "been parsed or applied by PostgreSQL.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
