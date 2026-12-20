#!/usr/bin/env python3
"""Static checks for the draft foundation migration.

This script only reads the SQL file as text. It does not connect to
a database, does not parse SQL with a PostgreSQL parser, and its
success is not evidence that the migration applies cleanly. That
proof belongs to a later slice with a real PostgreSQL 17 instance.

Checks, all on SQL with comments stripped (string literals are
blanked for forbidden-construct scans, so a word inside a comment
or message cannot fake or trip a check):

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
  normalized migration. Normalization lowercases and unquotes
  identifiers outside string literals and collapses whitespace,
  so reformatting passes but any semantic edit -- a widened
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

import hashlib
import re
import sys
from pathlib import Path

MIGRATION = Path(__file__).resolve().parent / "migrations" / "0001_foundation.sql"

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
    r"(uuid|bigint|text|bytea|timestamptz|jsonb|integer)"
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

# Frozen truncated SHA-256 of each normalized object (see module
# docstring). Update only in reviewed changes to the migration.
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
 'function-body:guard_leases': '21cb276a905f3d5b',
 'function-body:guard_outbox_events': 'c29b64c92a644ffc',
 'function-body:guard_owner_approval_consumptions': '85c8c4301c9a08d5',
 'function-body:guard_space_invite_slots': '6827a995988aa094',
 'function-body:guard_space_invites': '68882168c74cbad2',
 'function-body:guard_space_operation_ledger_entries': '13381b02d5d025b0',
 'function-body:guard_space_operation_ledgers': 'bb637c5c31201bbb',
 'function-body:guard_spaces': 'a17a32f4fb296cd1',
 'function-body:guard_tombstones': '58392614546d4818',
 'function-body:reject_ledger_mutation': '700ea5c18516d1b0',
 'function-body:validate_account_ledger': '4624cec80008022a',
 'function-body:validate_invite_slot': '0a69523d9f566c62',
 'function-body:validate_lease_session': '009925f13c96e884',
 'function-body:validate_space_ledger': '611b7e3e37b5e7a8',
 'function:guard_account_operation_ledger_entries': 'fc341f55ef5fff3e',
 'function:guard_account_operation_ledgers': '137188473646ada6',
 'function:guard_accounts': '774b5985bf4b6c3d',
 'function:guard_fail': '04757a0cf01cfb2c',
 'function:guard_lease_lineage': '85a03d16e625a785',
 'function:guard_leases': '15f99189358c8dcf',
 'function:guard_outbox_events': '0416eacb86053903',
 'function:guard_owner_approval_consumptions': 'b2ae7b122d3da6c1',
 'function:guard_space_invite_slots': 'bde2ab2af21cea57',
 'function:guard_space_invites': '7a1af43de17bd2aa',
 'function:guard_space_operation_ledger_entries': 'b7ec0197cb4eed65',
 'function:guard_space_operation_ledgers': '776273329ce98890',
 'function:guard_spaces': '1878345530a34598',
 'function:guard_tombstones': '490f82c174db18fb',
 'function:reject_ledger_mutation': 'c8521a2085aaf444',
 'function:validate_account_ledger': 'af4d7467e5cc5029',
 'function:validate_invite_slot': '01841b389a804de8',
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
 'migration:normalized': '9a63eede9bb5974b',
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


def strip_sql(sql: str, strip_strings: bool) -> str:
    """Remove -- and /* */ comments; optionally blank '...' and
    "..." literals. Dollar-quoted bodies stay as code (their inner
    comments/strings are stripped by the same scan), so a banned
    construct hidden in a function body is still seen."""
    out: list[str] = []
    i, n = 0, len(sql)
    dollar: str | None = None
    while i < n:
        if dollar is not None and sql.startswith(dollar, i):
            out.append(dollar)
            i += len(dollar)
            dollar = None
        elif sql.startswith("--", i):
            end = sql.find("\n", i)
            i = n if end == -1 else end
        elif sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        elif sql[i] == "'":
            escape = i > 0 and sql[i - 1] in "eE" and (
                i < 2 or not (sql[i - 2].isalnum() or sql[i - 2] == "_")
            )
            j = i + 1
            while j < n:
                if escape and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append("''" if strip_strings else sql[i:j])
            i = j
        elif sql[i] == '"':
            j = sql.find('"', i + 1)
            j = n if j == -1 else j + 1
            out.append('""' if strip_strings else sql[i:j])
            i = j
        elif dollar is None and sql[i] == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", sql[i:])
            if match:
                dollar = match.group(0)
                out.append(dollar)
                i += len(dollar)
            else:
                out.append(sql[i])
                i += 1
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def normalize(text: str) -> str:
    """Canonical form for hashing: string literals verbatim;
    outside them, lowercase, unquote simple identifiers, collapse
    whitespace and tighten punctuation. Reformatting (indent,
    line breaks, keyword case, quoted identifiers) is invariant;
    any semantic token change is not."""
    parts = re.split(r"('(?:[^']|'')*')", text)
    out = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
            continue
        part = re.sub(r'"([a-z][a-z0-9_]*)"', r"\1", part.lower())
        part = re.sub(r"\s+", " ", part)
        part = re.sub(r"\s*([(),;.])\s*", r"\1", part)
        part = re.sub(r"\s*::\s*", "::", part)
        out.append(part)
    return "".join(out).strip()


def digest(text: str) -> str:
    return hashlib.sha256(normalize(text).encode()).hexdigest()[:16]


def split_statements(code: str) -> list[str]:
    """Top-level statements split on ';' outside string literals,
    quoted identifiers and dollar-quoted bodies."""
    statements, buf = [], []
    i, n = 0, len(code)
    dollar = None
    while i < n:
        if dollar is not None and code.startswith(dollar, i):
            buf.append(dollar)
            i += len(dollar)
            dollar = None
        elif code[i] == "'":
            j = i + 1
            while j < n:
                if code[j] == "'":
                    if j + 1 < n and code[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            buf.append(code[i:j])
            i = j
        elif code[i] == '"':
            j = code.find('"', i + 1)
            j = n if j == -1 else j + 1
            buf.append(code[i:j])
            i = j
        elif dollar is None and code[i] == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", code[i:])
            if match:
                dollar = match.group(0)
                buf.append(dollar)
                i += len(dollar)
            else:
                buf.append(code[i])
                i += 1
        elif dollar is None and code[i] == ";":
            statements.append("".join(buf))
            buf = []
            i += 1
        else:
            buf.append(code[i])
            i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return [s.strip() for s in statements if s.strip()]


def split_segments(body: str) -> list[str]:
    """Table-body segments split on top-level commas."""
    segments, buf = [], []
    depth, i, n = 0, 0, len(body)
    while i < n:
        char = body[i]
        if char == "'":
            j = i + 1
            while j < n:
                if body[j] == "'":
                    if j + 1 < n and body[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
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
    silently skipped."""
    objects: dict[str, str] = {}
    failures: list[str] = []
    tables: dict[str, str] = {}
    indexes: dict[str, str] = {}
    functions: list[str] = []
    function_bodies: dict[str, str] = {}
    triggers: dict[str, tuple] = {}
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
            tags = list(re.finditer(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", stmt))
            if len(tags) >= 2 and tags[0].group(0) == tags[-1].group(0):
                body = stmt[tags[0].end():tags[-1].start()]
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
        else:
            failures.append(
                f"unclassified statement: {flat_stmt[:80]!r}")
    objects["migration:normalized"] = code
    return objects, failures, tables, indexes, functions, function_bodies, triggers, kinds


def object_hashes(code: str) -> dict[str, str]:
    objects, *_ = classify(code)
    return {key: digest(text) for key, text in sorted(objects.items())}


def validate(sql: str) -> tuple[int, list[str]]:
    """Return (check count, failure labels) for one SQL text."""
    failures: list[str] = []
    checks = 0

    def check(condition: bool, label: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            failures.append(label)

    lower = sql.lower()
    code = strip_sql(sql, strip_strings=False)
    bare = strip_sql(sql, strip_strings=True)
    # Forbidden-scan text: string literals blanked, quoted
    # identifiers unquoted, whitespace collapsed, lowercased.
    scan = normalize(re.sub(r"'(?:[^']|'')*'", "''", code))
    flat = norm(code)

    (objects, classify_failures, tables, indexes, functions,
     function_bodies, triggers, kinds) = classify(code)
    for label in classify_failures:
        check(False, label)

    # Header honesty (raw text: the header is a comment).
    check("draft" in lower, "header marks the file as DRAFT")
    check("not applied" in lower, "header says NOT APPLIED")
    check("not parser-verified" in lower, "header says NOT PARSER-VERIFIED")
    check("postgresql 17" in lower, "header names PostgreSQL 17 target")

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
    found_hashes = {key: digest(text) for key, text in objects.items()}
    differing = sorted(
        k for k in EXPECTED_HASHES
        if k in found_hashes and found_hashes[k] != EXPECTED_HASHES[k])
    check(found_hashes == EXPECTED_HASHES,
          "frozen object hashes match "
          f"(differing {differing[:6]}, "
          f"missing {sorted(set(EXPECTED_HASHES) - set(found_hashes))[:6]}, "
          f"extra {sorted(set(found_hashes) - set(EXPECTED_HASHES))[:6]})")

    # Exact table / column / constraint inventories, parsed from
    # body segments regardless of indent/line-break/quoting.
    check(set(tables) == EXPECTED_TABLES,
          f"table set is exactly the {len(EXPECTED_TABLES)} foundation "
          f"tables (found {sorted(tables)})")
    for table in sorted(EXPECTED_TABLES):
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
                columns.append((km.group(1).lower(), km.group(2).lower(),
                                bool(km.group(3))))
            else:
                stray.append(norm(segment)[:60])
        check(columns == EXPECTED_COLUMNS[table],
              f"{table} exact column inventory (found {columns})")
        check(not stray, f"{table} has no stray body segments {stray}")
        check(constraints == EXPECTED_CONSTRAINTS[table],
              f"{table} exact constraint inventory")
        check("00000000-0000-0000-0000-000000000000" in body,
              f"{table} rejects the nil uuid")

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
    check(functions == EXPECTED_FUNCTIONS,
          f"function inventory exact (found {functions})")
    check(flat.count("SET search_path = ''") == len(EXPECTED_FUNCTIONS),
          "every function sets search_path = ''")
    check(len(re.findall(r"\bSET\b", code)) == len(EXPECTED_FUNCTIONS),
          "no SET other than the function search_path pins")
    check(flat.count("RAISE EXCEPTION 'state guard violation'") == 2,
          "guard errors are the one generic message, no row values")
    check("DETAIL" not in code, "no DETAIL in guard errors")
    check(triggers == EXPECTED_TRIGGERS,
          "trigger inventory exact "
          f"(missing {sorted(set(EXPECTED_TRIGGERS) - set(triggers))}, "
          f"extra {sorted(set(triggers) - set(EXPECTED_TRIGGERS))}, "
          "differing "
          f"{sorted(k for k in EXPECTED_TRIGGERS if k in triggers and triggers[k] != EXPECTED_TRIGGERS[k])})")
    check(flat.count("DEFERRABLE INITIALLY DEFERRED") == 13,
          "deferred: 2 slot FKs + 11 constraint triggers")

    # No dynamic execution and no early RETURN. EXECUTE may only
    # be the trigger clause; a dynamic EXECUTE 'GRANT ...' inside
    # a body still shows the keyword after strings are blanked.
    check(len(re.findall(r"\bexecute\b", scan)) == len(EXPECTED_TRIGGERS)
          and scan.count("execute function app.") == len(EXPECTED_TRIGGERS),
          "EXECUTE only as trigger EXECUTE FUNCTION (no dynamic SQL)")
    for name in EXPECTED_FUNCTIONS:
        body_scan = normalize(
            re.sub(r"'(?:[^']|'')*'", "''", function_bodies.get(name, "")))
        returns = len(re.findall(r"\breturn\b", body_scan))
        check(returns == EXPECTED_RETURN_COUNTS.get(name),
              f"{name} RETURN count frozen "
              f"({returns} != {EXPECTED_RETURN_COUNTS.get(name)})")
        tail = re.sub(r"return (new|null); ?end;$", "end;", body_scan)
        early = len(re.findall(r"\breturn\b", tail))
        allowed = 1 if name == "validate_invite_slot" else 0
        check(early == allowed
              and (allowed == 0 or "if space_owner is null then "
                   "return null;end if;" in tail),
              f"{name} has no early RETURN beyond the frozen guard")

    # Guard markers and numeric bounds, exact counts.
    for label, marker, count in MARKERS:
        check(flat.count(marker) == count,
              f"marker x{count}: {label} (found {flat.count(marker)})")
    for label, pattern, count in BOUND_MARKERS:
        found = len(re.findall(pattern, flat))
        check(found == count,
              f"bound x{count}: {label} (found {found})")
    check("BETWEEN 16 AND 64" not in flat, "no 16-byte digest floor left")

    # Retained value rules from the foundation slice.
    check("CONSTRAINT uq_outbox_events_dedupe_key UNIQUE (dedupe_key)"
          in tables.get("outbox_events", ""),
          "outbox dedupe_key is UNIQUE")
    references = scan.count("references app.")
    check(references > 0
          and scan.count("on delete restrict on update no action")
          == references,
          f"all {references} foreign keys are ON DELETE RESTRICT "
          "ON UPDATE NO ACTION")
    check(re.search(r"\btimestamp\b", scan) is None
          and "timestamptz" in scan,
          "instants are timestamptz, never bare timestamp")

    # Forbidden constructs in stripped, unquoted, collapsed code.
    for word in FORBIDDEN_WORDS:
        check(re.search(rf"\b{word}\b", scan) is None,
              f"absent in code: {word!r}")
    for phrase in FORBIDDEN_PHRASES:
        check(phrase not in scan, f"absent in code: {phrase!r}")
    for pattern, label in FORBIDDEN_PATTERNS:
        check(re.search(pattern, scan) is None,
              f"absent in code: {label}")

    # Naming convention and identifier length.
    named = [name for names in EXPECTED_CONSTRAINTS.values()
             for name in names]
    named += sorted(EXPECTED_INDEXES) + list(EXPECTED_TRIGGERS)
    check(all(NAMED_OBJECT.match(name) for name in named),
          "constraint/index/trigger names use pk_/uq_/ck_/fk_/ix_/trg_")
    check(all(len(name) <= 63
              for name in named + list(EXPECTED_TABLES)
              + EXPECTED_FUNCTIONS),
          "all identifiers fit the 63-byte PostgreSQL limit")
    check(all(SNAKE_CASE.match(name)
              for name in list(EXPECTED_TABLES) + EXPECTED_FUNCTIONS),
          "table/function names are snake_case")

    # Balance on stripped code.
    depth, balanced = 0, True
    for char in bare:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            balanced = False
            break
    check(balanced and depth == 0, "parentheses are balanced")
    check(bare.count("$$") == 2 * len(EXPECTED_FUNCTIONS),
          "dollar-quote markers pair with the function inventory")

    return checks, failures


def mutation_fixtures(sql: str) -> list[tuple[str, str, bool]]:
    """(label, mutated sql, expect_rejected). Each mutation must
    actually change the text, or the fixture itself is broken."""
    def once(old: str, new: str) -> str:
        assert old in sql, f"fixture anchor missing: {old[:60]}"
        return sql.replace(old, new, 1)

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
    for label, mutated, _ in fixtures:
        assert mutated != sql, f"fixture did not mutate: {label}"
    return fixtures


def main() -> int:
    if not MIGRATION.is_file():
        print(f"FAIL migration file exists: {MIGRATION}")
        return 1
    sql = MIGRATION.read_text(encoding="utf-8")
    checks, failures = validate(sql)
    for label in failures:
        print(f"FAIL {label}")
    print(f"{'FAIL' if failures else 'PASS'} migration: "
          f"{checks - len(failures)}/{checks} checks")

    fixtures = mutation_fixtures(sql)
    mutation_failures = []
    for label, mutated, expect_rejected in fixtures:
        _, mutated_failures = validate(mutated)
        rejected = bool(mutated_failures)
        ok = rejected == expect_rejected
        print(f"{'PASS' if ok else 'FAIL'} mutation fixture: {label}"
              + ("" if ok else f" (failures: {mutated_failures[:3]})"))
        if not ok:
            mutation_failures.append(label)

    print()
    if failures or mutation_failures:
        print(f"FAILED: {len(failures)} migration checks, "
              f"{len(mutation_failures)} mutation fixtures")
        return 1
    print(f"OK: all {checks} static checks and "
          f"{len(fixtures)} mutation fixtures passed")
    print("NOTE: static text checks only; the migration has not been "
          "parsed or applied by PostgreSQL.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
