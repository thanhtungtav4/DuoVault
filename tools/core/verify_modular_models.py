"""Strict, bounded verifier for independent modular G2 candidate theories.

A completed symbolic verdict applies only to the named theory and assumptions.
No verdict on original theory, production implementation or G2.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from threading import Lock

from verify_candidate_models import (
    MODELS, check_outputs, formula_blocks, lemma_names, rule_names, run, sha256,
)


@dataclass(frozen=True)
class Control:
    name: str
    lemma: str
    old: str
    new: str = ""


@dataclass(frozen=True)
class Module:
    lemmas: tuple[str, ...]
    witnesses: tuple[str, ...]
    controls: tuple[Control, ...]


MODULES = {
    "epoch": Module(
        ("gate_reachable", "gate_active", "gate_scope", "gate_epoch",
         "gate_membership", "gate_device"),
        ("gate_reachable",),
        (
            Control("active_ignored", "gate_active", "Eq(status,'active'), // CHECK_ACTIVE"),
            Control("scope_ignored", "gate_scope", "Eq(s,ws), // CHECK_SCOPE"),
            Control("epoch_ignored", "gate_epoch", "Eq(e,we), // CHECK_EPOCH"),
            Control("membership_ignored", "gate_membership", "Eq(m,wm), // CHECK_MEMBERSHIP"),
            Control("device_ignored", "gate_device", "Eq(r,wr), // CHECK_DEVICE"),
        ),
    ),
    "epoch-revoke": Module(
        ("gate_reachable", "revoke_reachable", "no_gate_after_device_revoke"),
        ("gate_reachable", "revoke_reachable"),
        (Control("revoked_gate", "no_gate_after_device_revoke", "Eq(status,'active'), // CHECK_ACTIVE"),),
    ),
    "epoch-advance": Module(
        ("gate_reachable", "no_gate_at_old_epoch"),
        ("gate_reachable",),
        (Control("stale_epoch", "no_gate_at_old_epoch", "Eq(e,wire), // CHECK_EPOCH"),),
    ),
    "pair-gate": Module(
        ("pair_gate_reachable", "pair_compared", "pair_session", "pair_source",
         "pair_dest", "pair_transcript", "pair_scope"),
        ("pair_gate_reachable",),
        (
            Control("compare_ignored", "pair_compared", "Eq(state,'compared'), // CHECK_COMPARISON"),
            Control("session_ignored", "pair_session", "Eq(sid,wsid), // CHECK_SESSION"),
            Control("source_ignored", "pair_source", "Eq(src,wsrc), // CHECK_SOURCE"),
            Control("dest_ignored", "pair_dest", "Eq(dst,wdst), // CHECK_DEST"),
            Control("transcript_ignored", "pair_transcript", "Eq(t,wt), // CHECK_TRANSCRIPT"),
            Control("scope_ignored", "pair_scope", "Eq(scope,'vault-only'), // CHECK_SCOPE"),
        ),
    ),
    "pair-lifecycle": Module(
        ("pair_life_reachable", "pair_expiry_reachable", "pair_compare_precedes_send",
         "pair_sent_precedes_accept", "pair_compare_precedes_accept",
         "pair_accept_once", "pair_expiry_blocks_accept"),
        ("pair_life_reachable", "pair_expiry_reachable"),
        (
            Control("comparison_bypassed", "pair_compare_precedes_send", ", !Compared(sid) ] // CHECK_COMPARED", " ]"),
            Control("send_bypassed", "pair_sent_precedes_accept", "!SentCapability(sid), // CHECK_SENT"),
            Control("session_reusable", "pair_accept_once", "[ ] // CHECK_ONESHOT", "[ Live(sid) ] // CHECK_ONESHOT"),
            Control("deadline_ignored", "pair_expiry_blocks_accept", ", // CHECK_SENT\n    Live(sid) ] // CHECK_LIVE", " ]"),
        ),
    ),
    "pair-origin": Module(
        ("pair_origin_reachable", "pair_terms_origin"),
        ("pair_origin_reachable",),
        (Control("signature_ignored", "pair_terms_origin", "Eq(verify(sig,msg,key),true), // CHECK_SIGNATURE"),),
    ),
    "pair-secrecy": Module(
        ("pair_secret_reachable", "pair_late_copy_reachable", "pair_package_secret"),
        ("pair_secret_reachable", "pair_late_copy_reachable"),
        (
            Control("channel_exposed", "pair_package_secret",
                    "[ Out(senc(<sid,~package>,channel)) ] // CHECK_TRANSPORT",
                    "[ Out(senc(<sid,~package>,channel)), Out(channel) ] // CHECK_TRANSPORT"),
            Control("package_plaintext", "pair_package_secret",
                    "[ Out(senc(<sid,~package>,channel)) ] // CHECK_TRANSPORT",
                    "[ Out(senc(<sid,~package>,channel)), Out(~package) ] // CHECK_TRANSPORT"),
        ),
    ),
    "receipt-gate": Module(
        ("receipt_gate_reachable", "receipt_anchor", "receipt_scope", "receipt_sequence",
         "receipt_content_link", "receipt_issuance_link", "receipt_position",
         "receipt_fence", "receipt_content", "receipt_key"),
        ("receipt_gate_reachable",),
        (
            Control("anchor_ignored", "receipt_anchor", "Eq(trust,'trusted'), // CHECK_ANCHOR"),
            Control("scope_ignored", "receipt_scope", "Eq(scope,ws), // CHECK_SCOPE"),
            Control("sequence_ignored", "receipt_sequence", "Eq(seq,wseq), // CHECK_SEQUENCE"),
            Control("content_link_ignored", "receipt_content_link", "Eq(prior,wp), // CHECK_CONTENT_LINK"),
            Control("receipt_link_ignored", "receipt_issuance_link", "Eq(link,wl), // CHECK_RECEIPT_LINK"),
            Control("position_ignored", "receipt_position", "Eq(pos,wpos), // CHECK_POSITION"),
            Control("fence_ignored", "receipt_fence", "Eq(fence,wf), // CHECK_FENCE"),
            Control("content_ignored", "receipt_content", "Eq(content,wc), // CHECK_CONTENT"),
            Control("key_ignored", "receipt_key", "Eq(key,wk), // CHECK_KEY"),
        ),
    ),
    "receipt-replay": Module(
        ("receipt_two_advances", "receipt_sequence_once"),
        ("receipt_two_advances",),
        (Control("next_ignored", "receipt_sequence_once", "Eq(seq,wire), // CHECK_NEXT"),),
    ),
    "receipt-origin": Module(
        ("receipt_origin_reachable", "receipt_origin"),
        ("receipt_origin_reachable",),
        (
            Control("scope_ignored", "receipt_origin", "Eq(s,ws), // CHECK_SCOPE"),
            Control("sequence_ignored", "receipt_origin", "Eq(q,wq), // CHECK_SEQUENCE"),
            Control("key_ignored", "receipt_origin", "Eq(key,wk), // CHECK_KEY"),
            Control("signature_ignored", "receipt_origin", "Eq(verify(sig,msg,wk),true), // CHECK_SIGNATURE"),
            Control("commit_bypassed", "receipt_origin", "\n  [ !CommittedFact(s,q,body,sk) ]",
                    "\n  [ !PositionSigner(s,q,sk), In(body) ]"),
        ),
    ),
    "fork-gate": Module(
        ("fork_reachable", "metadata_only_reachable", "proposal_report_reachable",
         "fork_receipt_a", "fork_receipt_b", "fork_scope_a", "fork_scope_b",
         "fork_sequence_a", "fork_sequence_b", "fork_key_a", "fork_key_b",
         "fork_different_content", "fork_report_freezes"),
        ("fork_reachable", "metadata_only_reachable", "proposal_report_reachable"),
        (
            Control("receipt_a_ignored", "fork_receipt_a", "Eq(ta,'receipt'), // CHECK_RECEIPT_A"),
            Control("receipt_b_ignored", "fork_receipt_b", "Eq(tb,'receipt'), // CHECK_RECEIPT_B"),
            Control("scope_a_ignored", "fork_scope_a", "Eq(s,sa), // CHECK_SCOPE_A"),
            Control("scope_b_ignored", "fork_scope_b", "Eq(s,sb), // CHECK_SCOPE_B"),
            Control("sequence_a_ignored", "fork_sequence_a", "Eq(q,qa), // CHECK_SEQUENCE_A"),
            Control("sequence_b_ignored", "fork_sequence_b", "Eq(q,qb), // CHECK_SEQUENCE_B"),
            Control("key_a_ignored", "fork_key_a", "Eq(k,ka), // CHECK_KEY_A"),
            Control("key_b_ignored", "fork_key_b", "Eq(k,kb), // CHECK_KEY_B"),
            Control("same_content_freezes", "fork_different_content", "Neq(ca,cb), // CHECK_CONTENT_CONFLICT"),
            Control("report_not_frozen", "fork_report_freezes",
                    "Frozen(s,q,k,sa,qa,ka,ca,ma,ta,sb,qb,kb,cb,mb,tb) ]-> [ ] // CHECK_FREEZE",
                    "FreezeOmitted(s) ]-> [ ] // CHECK_FREEZE"),
        ),
    ),
    "fork-lifecycle": Module(
        ("fork_commit_reachable", "fork_observe_reachable", "fork_destroy_reachable",
         "fork_freeze_reachable", "fork_no_commit_after", "fork_no_observe_after",
         "fork_no_destroy_after", "fork_destroy_requires_anchor"),
        ("fork_commit_reachable", "fork_observe_reachable", "fork_destroy_reachable",
         "fork_freeze_reachable"),
        (
            Control("active_retained_commit", "fork_no_commit_after",
                    "Frozen(s) ]-> [ ] // CHECK_CONSUME", "Frozen(s) ]-> [ Active(s) ] // CHECK_CONSUME"),
            Control("active_retained_observe", "fork_no_observe_after",
                    "Frozen(s) ]-> [ ] // CHECK_CONSUME", "Frozen(s) ]-> [ Active(s) ] // CHECK_CONSUME"),
            Control("active_retained_destroy", "fork_no_destroy_after",
                    "Frozen(s) ]-> [ ] // CHECK_CONSUME", "Frozen(s) ]-> [ Active(s) ] // CHECK_CONSUME"),
            Control("commit_bypasses_active", "fork_no_commit_after",
                    ", Active(s) ] // CHECK_COMMIT_ACTIVE\n  --[ Committed(s) ]-> [ Active(s) ]", " ] // CHECK_COMMIT_ACTIVE\n  --[ Committed(s) ]-> [ ]"),
            Control("observe_bypasses_active", "fork_no_observe_after",
                    ", Active(s) ] // CHECK_OBSERVE_ACTIVE\n  --[ Observed(s) ]-> [ Active(s) ]", " ] // CHECK_OBSERVE_ACTIVE\n  --[ Observed(s) ]-> [ ]"),
            Control("destroy_bypasses_active", "fork_no_destroy_after",
                    "Active(s), // CHECK_DESTROY_ACTIVE\n    !Anchor(s,c) ] // CHECK_ANCHOR\n  --[ Destroyed(s,c) ]-> [ Active(s) ]", "!Anchor(s,c) ] // CHECK_ANCHOR\n  --[ Destroyed(s,c) ]-> [ ]"),
            Control("anchor_ignored", "fork_destroy_requires_anchor",
                    ", // CHECK_DESTROY_ACTIVE\n    !Anchor(s,c) ] // CHECK_ANCHOR", " ] // CHECK_ANCHOR"),
        ),
    ),
    "grant-origin": Module(
        ("grant_origin_reachable", "grant_origin"),
        ("grant_origin_reachable",),
        (
            Control("issuer_ignored", "grant_origin", "Eq(owner,wkey), // CHECK_ISSUER"),
            Control("signature_ignored", "grant_origin", "Eq(verify(sig,msg,wkey),true), // CHECK_SIGNATURE"),
        ),
    ),
    "grant-secrecy": Module(
        ("fresh_material_reachable", "epoch_key_secret", "epoch_dek_secret", "epoch_data_secret"),
        ("fresh_material_reachable",),
        (
            Control("former_key", "epoch_key_secret", "pk(member))) ] // CHECK_RECIPIENT",
                    "pk(former))) ] // CHECK_RECIPIENT"),
            Control("former_dek", "epoch_dek_secret", "pk(member))) ] // CHECK_RECIPIENT",
                    "pk(former))) ] // CHECK_RECIPIENT"),
            Control("former_data", "epoch_data_secret", "pk(member))) ] // CHECK_RECIPIENT",
                    "pk(former))) ] // CHECK_RECIPIENT"),
            Control("old_key_reused", "epoch_key_secret",
                    "Rotated(s,~e,~newkey,~newdek,~content) ]->\n  [ !Material(s,~e,member,former,~newkey),\n    !Receiver(s,~e,member),\n    Out(<s,~e,senc(~newdek,~newkey),senc(~content,~newdek)>) ]",
                    "Rotated(s,~e,oldkey,~newdek,~content) ]->\n  [ !Material(s,~e,member,former,oldkey),\n    !Receiver(s,~e,member),\n    Out(<s,~e,senc(~newdek,oldkey),senc(~content,~newdek)>) ]"),
            Control("old_dek_reused", "epoch_dek_secret",
                    "Rotated(s,~e,~newkey,~newdek,~content) ]->\n  [ !Material(s,~e,member,former,~newkey),\n    !Receiver(s,~e,member),\n    Out(<s,~e,senc(~newdek,~newkey),senc(~content,~newdek)>) ]",
                    "Rotated(s,~e,~newkey,olddek,~content) ]->\n  [ !Material(s,~e,member,former,~newkey),\n    !Receiver(s,~e,member),\n    Out(<s,~e,senc(olddek,~newkey),senc(~content,olddek)>) ]"),
        ),
    ),
}


# Pin exact reviewed model inputs, including formulas; changes require an
# explicit inventory/pin review, never automatic regeneration in the runner.
EXPECTED_SHA256 = {
    "epoch": "a4ef2b73e16661ec102e67b3230d9b936f419821eb962b0ba15e7ba2ac46ff10",
    "epoch-revoke": "1e5578ac4e7fed9aa257fd735c3302b6cd473e1b8ee3dbaab64e00fbb241a2ac",
    "epoch-advance": "932a907858fd10785fc2cbba86540cdf4b1ebbde0a20a47070771b2efb17b98a",
    "pair-gate": "1b8b1ec833e2a500f520cfdc549aa78b03914add6e0717fa8051b59ac3b88c67",
    "pair-lifecycle": "65ee623b9b374acfad8230f7ffc125005178f740c6c5f1054512160c46a16393",
    "pair-origin": "79e9855516deadbd1804d1a88fd707ef1eb45a10c3fb61c364ed828f5171350d",
    "pair-secrecy": "0be923725bcc041092d293d81c79f37bf602ed4a25e8b2eda5ebb7412263e8d8",
    "receipt-gate": "1ce6c72fbb9a565d4f526368ca7db000b8cc20ed51661850c39cde951921d804",
    "receipt-replay": "5df737f50fde6acbcf1097ccc974586f55416f9c7508eed182c1aa7b1c645a7a",
    "receipt-origin": "51b2a5fe371376960e00d1b5bf379ec43f6b4ce8f9320c41f00e781ff0435ff3",
    "fork-gate": "00ae81042e2e5555c2db16e2b8b886ed8201d05c9a4c71c884aeef2ddb8104de",
    "fork-lifecycle": "01cd08df4aaebaf9918f7ee0f7698204c4bc29a058326640c2395eeeae555078",
    "grant-origin": "cfa23432cf8709b10854894a3f7f07f8a714be8fa6a04c3101b5c3f102ed0afa",
    "grant-secrecy": "9865bc839c6f4a6ebe6b43d54c59a8e9f8a801c1116795fcbe911e3ab98a0777",
}


def variants(source: str, module: Module) -> dict[str, tuple[str, str, str]]:
    if lemma_names(source) != set(module.lemmas):
        raise ValueError("lemma inventory drift")
    witnesses = set(re.findall(
        r"^lemma\s+(\w+)(?:\s*\[[^\]\n]+\])?\s*:\s*exists-trace\b",
        source, re.MULTILINE,
    ))
    if witnesses != set(module.witnesses):
        raise ValueError("witness inventory drift")
    out = {lemma: (source, lemma, "verified") for lemma in module.lemmas}
    for case in module.controls:
        if (case.name in out or case.lemma not in out or case.lemma in witnesses
                or source.count(case.old) != 1):
            raise ValueError(f"bad mutation anchor or target: {case.name}")
        changed = source.replace(case.old, case.new, 1)
        if (changed == source or rule_names(changed) != rule_names(source)
                or formula_blocks(changed) != formula_blocks(source)):
            raise ValueError(f"mutation altered rules or formulas: {case.name}")
        out[case.name] = changed, case.lemma, "falsified"
    return out


def checked_source(name: str, source: str) -> str:
    if set(EXPECTED_SHA256) != set(MODULES) or sha256(source) != EXPECTED_SHA256[name]:
        raise ValueError(f"{name}: reviewed model bytes changed")
    return source


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--module", required=True, choices=MODULES)
    p.add_argument("--check", action="store_true")
    p.add_argument("--only", action="append")
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--log-dir", type=Path)
    a = p.parse_args()
    source = checked_source(a.module, (MODELS / f"modular-{a.module}.spthy").read_text())
    module = MODULES[a.module]
    tests = variants(source, module)
    check_outputs()
    try:
        checked_source(a.module, source + "\n// changed input")
    except ValueError:
        pass
    else:
        raise AssertionError("changed model accepted")
    # A mutated formula or missing anchor cannot silently pass the inventory.
    for bad in (
        source.replace("lemma " + module.lemmas[0], "lemma unexpected", 1),
        source.replace(module.controls[0].old, " ", 1),
    ):
        try:
            variants(bad, module)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid control source accepted")
    print(f"STRUCTURE {a.module}: {len(module.lemmas)} lemmas, "
          f"{len(module.witnesses)} witnesses, {len(module.controls)} mutants; "
          f"source_sha256={sha256(source)}", flush=True)
    if a.check:
        print("UNRUN: prover; structural checks only.")
        return 0
    names = a.only or list(tests)
    if (not a.log_dir or len(set(names)) != len(names)
            or not set(names) <= set(tests)):
        p.error("unique registered cases and fresh --log-dir required")
    prover = shutil.which("tamarin-prover")
    if not prover:
        p.error("Tamarin unavailable; no download")
    a.log_dir.mkdir(parents=True, exist_ok=True)
    if any((a.log_dir / f"{name}.log").exists() for name in names):
        p.error("do not overwrite raw log")
    subprocess.run([prover, "--version"], check=True, timeout=120)
    output_lock = Lock()
    with tempfile.TemporaryDirectory(prefix="duovault-modular-") as directory:
        def attempt(name: str) -> bool:
            model, lemma, expected = tests[name]
            path = Path(directory) / f"{name}.spthy"
            path.write_text(model)
            actual = run(prover, path, lemma, 120, 60, a.log_dir / f"{name}.log")
            with output_lock:
                print(f"{name}: model_sha256={sha256(model)} expected={expected} actual={actual}", flush=True)
            return actual == expected
        with ThreadPoolExecutor(max_workers=a.jobs) as executor:
            results = list(executor.map(attempt, names))
    print(f"MODULAR ONLY: {sum(results)}/{len(results)} expected verdicts. No G2 claim.")
    if not all(results):
        return 1
    return 2 if a.only else 0


if __name__ == "__main__":
    raise SystemExit(main())
