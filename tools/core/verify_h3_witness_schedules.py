#!/usr/bin/env python3
"""Existence-only H3 proof searches on exact registered model/mutant rules.

Each fresh scope has a private linear phase token. Each scheduled rule is
an exact copy with that token alone appended to premises/conclusions.
Removing the token and restoring its rule name mechanically reverses the
copy, preserving all state, cryptographic terms, inputs, outputs, guards
and action events. A found existential witness or falsifying trace thus
lifts to the full corresponding original model/mutant; omitted steps are
optional and all retained adversary deductions remain possible. There is
NO full-to-schedule general trace map and no safety claim from a schedule
that does not find a trace. Original source and formulas remain pinned.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from verify_candidate_models import (
    BOUND, MANIFEST, MODELS, SPACE, CASES, formula_blocks, mutant,
    projection_checks, rule_names, run, sha256,
)
from verify_membership_witness_schedule import copy_step, split_rules

# Each selected path uses only existing transitions and ordinary message
# production. No synthetic input, data, verifier or authority is inserted.
SPACE_PATHS = {
    "grant_unsigned": ("Issue_Grant", "Accept_Grant"),
    "grant_epoch_membership_ignored": ("Issue_Grant", "Rotate_After_Revoke", "Accept_Grant"),
}
MANIFEST_PATHS = {
    "receipt_pair_reachable": ("Issue_Conflicting_Proposals", "Server_Equivocate", "Freeze_Fork"),
    "frozen_server_authority_kept": ("Issue_Conflicting_Proposals", "Server_Equivocate",
                                     "Freeze_Fork", "Issue_Head", "Server_Commit"),
    "receipt_signature_ignored": ("Issue_Head", "Server_Commit", "Freeze_Fork"),
    "receipt_authorized_key_ignored": ("Issue_Head", "Server_Commit", "Freeze_Fork"),
    "receipt_scope_ignored": ("Issue_Head", "Server_Commit", "Freeze_Fork"),
    "receipt_sequence_ignored": ("Issue_Head", "Server_Commit", "Issue_Head", "Server_Commit", "Freeze_Fork"),
    "receipt_replay_treated_as_conflict": ("Issue_Head", "Server_Commit", "Freeze_Fork"),
    "proposal_report_freezes": ("Issue_Conflicting_Proposals", "Report_Device_Proposals"),
    "manifest_fork_does_not_freeze": ("Issue_Conflicting_Proposals", "Server_Equivocate",
                                     "Freeze_Fork", "Accept_Owner"),
    "destructive_ignores_frozen": ("Issue_Conflicting_Proposals", "Server_Equivocate",
                                  "First_Seen", "Confirm_Independent_Anchor", "Freeze_Fork",
                                  "Destructive_New_Client_Bypass"),
}
PATHS = {**SPACE_PATHS, **MANIFEST_PATHS}
CONTROLS = {case.name: case for case in CASES if case.name in PATHS}
WITNESS = "receipt_pair_reachable"


def schedule(source: str, *, name: str, lemma: str, space: bool) -> str:
    formula = formula_blocks(source)[lemma]
    if ("exists-trace" in formula) != (name == WITNESS):
        raise ValueError("schedule only permits existence or negative controls")
    prefix, rules = split_rules(source)
    setup = "Space_Setup" if space else "Space_Start"
    key_setup = "Space_Devices" if space else "Server_Setup"
    stem = "theory DuetVault_Candidate_Grant_Rotation_Projection" if space else "theory DuetVault_Candidate_Manifest"
    if prefix.count(stem) != 1 or "WitnessSchedule(" in source:
        raise ValueError("unexpected source header or existing schedule token")
    steps = (setup,) + PATHS[name]
    blocks = [rules[key_setup]]
    for i, original in enumerate(steps):
        scope = "space" if space else "s"
        premise = f"WitnessSchedule({scope},'q{i-1}')" if i else ""
        next_scope = "~space" if i == 0 else scope
        conclusion = f"WitnessSchedule({next_scope},'q{i}')"
        blocks.append(copy_step(rules[original], original, i, setup=i == 0,
                                binding=(premise, conclusion)))
    result = (prefix.replace(stem, stem + "_H3ExistenceSchedule", 1)
              + "".join(blocks) + f"lemma {lemma}:" + formula + "\nend\n")
    if (formula_blocks(result) != {lemma: formula}
            or rule_names(result) != {key_setup} | {f"Schedule_{i}_{rule}" for i, rule in enumerate(steps)}
            or result.count("WitnessSchedule(") != 1 + 2 * (len(steps)-1)):
        raise ValueError("schedule changed exact formula or rule/token inventory")
    return result


# Existence-only refinement for the most expensive Manifest schedules.
# Carry already-produced exact proposal/receipt/signature terms so the
# verifier search can choose a concrete known message. This is an extra
# restriction of the trace subset, not a source assumption: every In and
# verifier guard remains in the copied rule, and the added token reverses
# byte-for-byte. No new Out or invented knowledge is emitted.
BOUND_MANIFEST = {
    "receipt_pair_reachable_bound": "receipt_pair_reachable",
    "frozen_server_authority_kept_bound": "frozen_server_authority_kept",
    "receipt_signature_ignored_bound": "receipt_signature_ignored",
    "receipt_replay_treated_as_conflict_bound": "receipt_replay_treated_as_conflict",
}


def phase_token(scope: str, phase: int, account: str, server: str,
                *known: str) -> str:
    if len(known) > 6:
        raise ValueError("bound phase token arity")
    values = list(known) + ["'none'"] * (6 - len(known))
    return f"WitnessSchedule({scope},'q{phase}',{account},{server}," + ",".join(values) + ")"


def bound_manifest(original: str, broad_name: str) -> tuple[str, str, str]:
    name = BOUND_MANIFEST[broad_name]
    if name == WITNESS:
        lemma, expected, source = WITNESS, "verified", original
    else:
        control = CONTROLS[name]
        lemma, expected, source = control.lemma, "falsified", mutant(original, control)
    formula = formula_blocks(source)[lemma]
    prefix, rules = split_rules(source)
    stem = "theory DuetVault_Candidate_Manifest"
    if prefix.count(stem) != 1:
        raise ValueError("unexpected bound manifest source")
    def token(phase: int, *known: str) -> str:
        return phase_token("s", phase, "account", "server", *known)
    setup = ("Space_Start", "", phase_token("~space", 0, "~account", "server"))
    if name in (WITNESS, "frozen_server_authority_kept"):
        steps = [
            setup,
            ("Issue_Conflicting_Proposals", token(0), token(1, "h(head_a)", "h(head_b)")),
            ("Server_Equivocate", token(1, "a", "b"),
             token(2, "a", "b", "receipt_a", "sign(receipt_a,server)",
                   "receipt_b", "sign(receipt_b,server)")),
            ("Freeze_Fork", token(2, "digest_a", "digest_b", "receipt_a", "sig_a",
                                  "receipt_b", "sig_b"),
             token(3, "digest_a")),
        ]
        if name == "frozen_server_authority_kept":
            steps.extend([
                ("Issue_Head", token(3, "prev"), token(4, "h(head)")),
                ("Server_Commit", token(4, "digest"), token(5, "digest")),
            ])
    else:
        # A real first receipt exists before Freeze. In the replay control
        # bind the two *same* receipt/signature terms; in the signature
        # control only bind the first. The remaining network input is
        # still supplied by the actual adversary rule, without a new Out.
        replay = name == "receipt_replay_treated_as_conflict"
        produced = ("digest", "'none'", "receipt", "sign(receipt,server)")
        consumed = ("digest_a", "'none'", "receipt_a", "sig_a")
        if replay:
            produced += ("receipt", "sign(receipt,server)")
            consumed += ("receipt_b", "sig_b")
        steps = [
            setup,
            ("Issue_Head", token(0), token(1, "h(head)")),
            ("Server_Commit", token(1, "digest"), token(2, *produced)),
            ("Freeze_Fork", token(2, *consumed), token(3, "digest_a")),
        ]
    if tuple(rule for rule, _, _ in steps) != ("Space_Start",) + PATHS[name]:
        raise ValueError("bound schedule altered rule path")
    blocks = [rules["Server_Setup"]]
    for i, (rule, before, after) in enumerate(steps):
        blocks.append(copy_step(rules[rule], rule, i, setup=i == 0,
                                binding=(before, after)))
    result = (prefix.replace(stem, stem + "_H3BoundExistenceSchedule", 1)
              + "".join(blocks) + f"lemma {lemma}:" + formula + "\nend\n")
    if (formula_blocks(result) != {lemma: formula}
            or rule_names(result) != {"Server_Setup"} |
            {f"Schedule_{i}_{rule}" for i, (rule, _, _) in enumerate(steps)}
            or result.count("WitnessSchedule(") != 1 + 2 * (len(steps)-1)):
        raise ValueError("bound manifest formula/copy inventory changed")
    return lemma, expected, result


def variants(originals: dict[str, str]) -> dict[str, tuple[str, str, str]]:
    projected = projection_checks(originals)
    if set(CONTROLS) != set(PATHS) - {WITNESS}:
        raise ValueError("missing registered negative control")
    result = {}
    for name in PATHS:
        space = name in SPACE_PATHS
        base = projected[SPACE] if space else originals[MANIFEST]
        if name == WITNESS:
            lemma, expected, source = name, "verified", base
        else:
            case = CONTROLS[name]
            lemma, expected, source = case.lemma, "falsified", mutant(base, case)
        result[name] = (lemma, expected, schedule(source, name=name, lemma=lemma, space=space))
    for name in BOUND_MANIFEST:
        result[name] = bound_manifest(originals[MANIFEST], name)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", action="append", choices=tuple(PATHS) + tuple(BOUND_MANIFEST))
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--derivation-timeout", type=int, default=60)
    parser.add_argument("--budget", type=int, default=1200, help="total wall-clock budget for this single-prover invocation")
    parser.add_argument("--log-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout <= args.budget <= 10800:
        parser.error("require 0 < derivation-timeout < case-timeout <= budget <= 10800 seconds")
    originals = {name: (MODELS / f"{name}.spthy").read_text() for name in (BOUND, MANIFEST)}
    models = variants(originals)
    # The runner cannot silently treat an arbitrary modified model or an
    # omitted security property as a successful existence schedule.
    changed = dict(originals)
    changed[MANIFEST] = changed[MANIFEST].replace("Eq(verify(sig_b,receipt_b,authorized),true),", "", 1)
    try:
        variants(changed)
    except ValueError:
        pass
    else:
        raise AssertionError("unreviewed baseline accepted")
    try:
        schedule(originals[MANIFEST], name=WITNESS, lemma="freeze_stops_server_commits", space=False)
    except ValueError:
        pass
    else:
        raise AssertionError("universal safety schedule accepted")
    print(f"STRUCTURE: {len(models)} existence-only paths; original hashes, exact formula, rule-copy reversal and source/control guards checked.", flush=True)
    if args.check:
        print("UNRUN: prover.")
        return 0
    if not args.only or len(set(args.only)) != len(args.only) or args.log_dir is None:
        parser.error("select unique paths and a fresh --log-dir")
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover missing")
        return 2
    args.log_dir.mkdir(parents=True, exist_ok=True)
    if any((args.log_dir / f"{name}.log").exists() for name in args.only):
        raise ValueError("refusing existing raw proof log")
    deadline = time.monotonic() + args.budget
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    matched = 0
    attempted = 0
    with tempfile.TemporaryDirectory(prefix="duovault-h3-witness-") as directory:
        for name in args.only:
            remaining = int(deadline - time.monotonic())
            if remaining <= args.derivation_timeout + 1:
                print(f"{name}: UNRUN total budget", flush=True)
                continue
            lemma, expected, theory = models[name]
            path = Path(directory) / f"{name}.spthy"
            path.write_text(theory)
            actual = run(prover, path, lemma, min(args.timeout, remaining), args.derivation_timeout,
                         args.log_dir / f"{name}.log")
            print(f"{name}: model_sha256={sha256(theory)} expected={expected} actual={actual}", flush=True)
            attempted += 1
            matched += actual == expected
    print(f"PARTIAL: {matched}/{len(args.only)} expected existence traces, {attempted} attempted; no universal safety claim.")
    return 2 if matched == len(args.only) else 1


if __name__ == "__main__":
    raise SystemExit(main())
