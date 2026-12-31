"""Check documentation coverage of model rules and registered negative controls.

No proof execution. No semantics inferred from an inventory match. The table's
individual statuses/evidence still need substantive review.
"""
from __future__ import annotations

import collections
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
from verify_modular_models import MODULES as MODULAR
from verify_pairing_protocol_models import MODULES as PAIRING

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/design-notes/g2-model-conformance.md"
MODELS = ROOT / "core/models"


def main() -> None:
    doc = DOC.read_text()
    table, controls = doc.split("## 3. Inventory toàn bộ control Tamarin đăng ký", 1)
    controls, _ = controls.split("## 4. Lệch cần quyết định trước G2", 1)
    sections = dict(re.findall(r"^### ((?:pairing|modular)-[^\n]+)\n(.*?)(?=^### |\Z)", table, re.M | re.S))
    files = sorted(MODELS.glob("pairing-*.spthy")) + sorted(MODELS.glob("modular-*.spthy"))
    assert set(sections) == {p.stem for p in files}, "missing/extra theory sections"
    rule_total = collections.Counter()
    statuses = collections.Counter()
    assumptions = collections.Counter()
    for path in files:
        expected = {}
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            match = re.match(r"\s*(rule|restriction)\s+(\w+)", line)
            if match:
                key = match.groups()
                assert key not in expected, (path.name, key)
                expected[key] = lineno
        actual = {}
        for match in re.finditer(r"^\| `(rule|restriction) (\w+)` :(\d+) \| (.*?) \| (.*?) \| (KHỚP|LỆCH|CHƯA CÓ MÃ) \|$", sections[path.stem], re.M):
            kind, name, lineno, code, test, status = match.groups()
            key = (kind, name)
            assert key not in actual and code and test, (path.name, key)
            actual[key] = int(lineno)
            statuses[status] += 1
            rule_total[kind] += 1
        assert actual == expected, (path.name, actual, expected)
        assumption_section = sections[path.stem].split("| Giả định / abstraction |", 1)
        assert len(assumption_section) == 2, path.name
        rows = re.findall(r"^\| (.*?) \| (.*?) \| (KHỚP|LỆCH|CHƯA CÓ MÃ) \|$", assumption_section[1], re.M)
        assert rows and all(a and b for a, b, _ in rows), path.name
        assumptions.update(status for _, _, status in rows)
    assert sum(assumptions.values()) == 52, "assumption table count"
    expected_controls = {(m.name, c.name): c.lemma for m in PAIRING for c in m.controls}
    expected_controls.update({("modular-" + n, c.name): c.lemma for n, m in MODULAR.items() for c in m.controls})
    actual_controls = {}
    control_statuses = collections.Counter()
    for match in re.finditer(r"^\| `([^/`]+)/([^`]+)` → `(\w+)` \| (.*?) \| (.*?) \| (ĐỐI CHỨNG|MỘT PHẦN|LỆCH|CHƯA DỰNG) \|$", controls, re.M):
        model, name, lemma, test, reason, status = match.groups()
        assert (model, name) not in actual_controls and test and reason, (model, name)
        actual_controls[(model, name)] = lemma
        control_statuses[status] += 1
    assert actual_controls == expected_controls, "control registry difference"
    assert statuses == {"KHỚP": 56, "LỆCH": 40, "CHƯA CÓ MÃ": 16}
    assert assumptions == {"KHỚP": 4, "LỆCH": 43, "CHƯA CÓ MÃ": 5}
    assert control_statuses == {"CHƯA DỰNG": 22, "MỘT PHẦN": 46, "ĐỐI CHỨNG": 24, "LỆCH": 4}
    for prefix in ("User physically compares", "Public arbitrary local request, independent current snapshot"):
        assert any(line.startswith("| " + prefix) and line.endswith("| LỆCH |") for line in table.splitlines()), prefix
    for module, name in (
        ("src/pairing_conformance", "v6_pairing_independent_screen_actions"),
        ("src/pairing_conformance_controls", "v2_copied_qr_external_consent_boundary"),
        ("src/pairing", "every_screen_binding_axis_is_independently_checked"),
        ("src/pairing", "state_requires_its_own_explicit_confirmation_even_with_matching_binding"),
        ("tests/sharing", "v4_grant_checks_current_member_snapshot_before_signing"),
    ):
        source = (ROOT / "core/vault-crypto" / (module + ".rs")).read_text()
        assert name in table and f"fn {name}()" in source, name
    # V7 deliberately does not turn the absent production verifier/checkpoint
    # producer into a KHỚP result. Require substantive references, not just totals.
    for model in ("modular-fork-gate", "modular-fork-lifecycle", "modular-receipt-gate", "modular-receipt-replay"):
        for line in sections[model].splitlines():
            if line.startswith("| `rule ") or line.startswith("| `restriction "):
                assert line.endswith("| LỆCH |"), (model, line)
    for module, name in (
        ("core/vault-crypto/src/receipt_fork_oracle.rs", "v7_real_classifier_v2_verified_tokens"),
        ("core/vault-crypto/src/receipt_fork_oracle.rs", "v7_real_token_producer_rejects_wrong_expected_history"),
        ("core/vault-store/src/space_history.rs", "v7_space_active_and_frozen_gate_real_mutators"),
        ("core/vault-store/src/space_history.rs", "v7_space_lease_and_cas_races"),
        ("core/vault-store/src/space_history.rs", "v7_space_every_transition_atomic_cutpoints"),
        ("core/vault-store/src/space_history.rs", "v7b_conflict_content_only_including_equal_issuance"),
        ("core/vault-store/src/space_history.rs", "v7b_commit_observe_auto_freeze_same_context"),
        ("core/vault-store/src/space_history.rs", "v7b_nonconflict_mismatches_do_not_freeze"),
        ("core/vault-store/src/space_history.rs", "v7b_auto_freeze_atomic_cutpoints"),
        ("core/vault-store/src/space_history.rs", "v7b_auto_freeze_races_both_orders"),
        ("core/vault-store/src/space_history.rs", "v7b_auto_freeze_preserves_competing_terminal_marker"),
        ("core/vault-store/src/space_history.rs", "v8_receipt_replay_bounded_real_gate"),
        ("core/vault-store/src/space_history.rs", "v8_receipt_replay_max_position_no_wrap"),
        ("core/vault-store/src/space_history.rs", "v8_receipt_replay_one_successor_cas_two_handles"),
    ):
        assert name in table and f"fn {name}()" in (ROOT / module).read_text(), name
    print(f"{len(files)} theories; {dict(rule_total)}; {dict(statuses)}")
    print(f"{sum(assumptions.values())} assumptions; {dict(assumptions)}")
    print(f"{len(actual_controls)} controls; {dict(control_statuses)}; inventory only")


if __name__ == "__main__":
    main()
