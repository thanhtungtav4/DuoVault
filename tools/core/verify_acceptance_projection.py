#!/usr/bin/env python3
"""Targeted acceptance counterexample projections; never a full G2 pass.

Grant acceptance is an input-only state stutter, with no Out. A violation
of authenticity or prior-epoch rejection needs one chosen GrantAccepted
event. Erase other Accept_Grant steps: no state/output is lost, no
GrantIssued or Rotated event is erased, and the chosen event's terms,
precedence and absence of a matching earlier issuance remain exact.
A private one-accept token per fresh Space_Setup allows that one event.

For the exact once-only pairing formula, any violation needs two selected
PairAccepted events with the same session. Erase other Pair_Receive
steps. The base rule consumes live/receive facts; its reusable mutant
returns both. Neither outputs a message. Erasure leaves only additional
positive facts in the base (no negative premises); all originally kept
steps can still execute with their exact premises and terms. The mutant
is a state stutter. Two tokens per fresh Pair_Setup suffice for retaining
the selected two steps; no artificial bound on other transitions.

For full-theory variants all rules from both sections remain; the
split variants additionally require independent knowledge-erasure
review because a disjoint state alphabet alone is insufficient for
adversary knowledge preservation. Do not infer a full proof from them.
In the reverse direction delete the added token premises/conclusions,
yielding exact original/registered-mutant transitions. Keep all network
outputs, verifier checks, state changes, original formulas, and original
theories. These arguments only preserve violations of the selected
targets, not arbitrary traces/other properties.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from verify_candidate_models import (
    BOUND, MANIFEST, MODELS, PAIR, SPACE, CASES, PAIR_RULES, SPACE_RULES, PAIRING_MARKER, SPACE_MARKER,
    formula_blocks, mutant, projection_checks, rule_names, run, sha256,
)
from verify_membership_witness_schedule import copy_step, split_rules

GRANTS = {
    "grant_authenticity": "grant_unsigned",
    "reject_prior_epoch_after_rotation": "grant_epoch_membership_ignored",
}
PAIR_TARGET = "pairing_accept_once"
CONTROLS = {**GRANTS, PAIR_TARGET: "pair_reusable"}
MUTANTS = {case.name: case for case in CASES if case.name in CONTROLS.values()}

SPACE_EDITS = (
    ("FormerEligible(~space,pk(former_sk)),",
     "FormerEligible(~space,pk(former_sk)), AcceptObservation(~space),"),
    ("[ MemberCurrent(space,epoch,membership,owner_pk,member_sk),\n    In(<signed,sig>) ]",
     "[ MemberCurrent(space,epoch,membership,owner_pk,member_sk),\n    AcceptObservation(space), In(<signed,sig>) ]"),
)
PAIR_EDITS = (
    ("PairLive(~sid), !QrSecret(~sid,~qr),",
     "PairLive(~sid), ReceiveObservation(~sid,'a'), ReceiveObservation(~sid,'b'), !QrSecret(~sid,~qr),"),
    ("[ PairMayReceive(sid,src,dst,k,spk,t), PairLive(sid),\n    In(senc(<terms,sig>,k)) ]",
     "[ PairMayReceive(sid,src,dst,k,spk,t), PairLive(sid),\n    ReceiveObservation(sid,observation), In(senc(<terms,sig>,k)) ]"),
)


def slice_model(source: str, target: str) -> str:
    if target not in CONTROLS:
        raise ValueError("unreviewed target")
    formulas = formula_blocks(source)
    pair = target == PAIR_TARGET
    if rule_names(source) != (PAIR_RULES if pair else SPACE_RULES):
        raise ValueError("rule inventory changed")
    witness = "pairing_reachable" if pair else "epoch_reachable"
    first = re.search(r"^lemma\s+", source, re.M)
    if first is None or not source.endswith("\nend\n"):
        raise ValueError("missing formula section")
    old = source[:first.start()]
    if re.search(r"\b(?:ReceiveObservation|AcceptObservation)\(", old):
        raise ValueError("observation token already present")
    rules = old
    edits = PAIR_EDITS if pair else SPACE_EDITS
    for before, after in edits:
        if rules.count(before) != 1:
            raise ValueError("observation token edit not uniquely anchored")
        rules = rules.replace(before, after, 1)
    reverse = rules
    for before, after in edits:
        if reverse.count(after) != 1:
            raise ValueError("token reversal ambiguous")
        reverse = reverse.replace(after, before, 1)
    if reverse != old:
        raise ValueError("original rule body changed")
    stem = "theory DuetVault_Candidate_Pairing_Projection" if pair else "theory DuetVault_Candidate_Grant_Rotation_Projection"
    if rules.count(stem) != 1:
        raise ValueError("unexpected theory name")
    result = (rules.replace(stem, stem + "_AcceptanceDiagnostic", 1)
              + f"lemma {target}:" + formulas[target]
              + f"\n\nlemma {witness}:" + formulas[witness] + "\nend\n")
    if (formula_blocks(result) != {target: formulas[target], witness: formulas[witness]}
            or rule_names(result) != rule_names(source)
            or len(re.findall(r"\b(?:ReceiveObservation|AcceptObservation)\(", result)) != (3 if pair else 2)):
        raise ValueError("formula/rule/token inventory changed")
    return result


def full_slice(original: str, projected: dict[str, str], target: str,
               *, negative: bool = False) -> str:
    # The split+token search variants have an additional network-erasure
    # obligation: disjoint state alone does not imply disjoint attacker
    # knowledge. This full-theory variant avoids that obligation entirely
    # by retaining both sections' protocol behavior and all Out facts.
    pair = target == PAIR_TARGET
    section = PAIR if pair else SPACE
    base = projected[section]
    changed = mutant(base, MUTANTS[CONTROLS[target]]) if negative else base
    sliced = slice_model(changed, target)
    pair_source = sliced if pair else projected[PAIR]
    space_source = projected[SPACE] if pair else sliced

    def body(source: str, marker: str) -> str:
        first = re.search(r"^lemma\s+", source, re.M)
        if first is None or source.count(marker) != 1:
            raise ValueError("missing rule section")
        return source[source.index(marker):first.start()]

    first = original.index(PAIRING_MARKER)
    prefix = original[:first]
    stem = "theory DuetVault_Candidate_Boundaries"
    if prefix.count(stem) != 1:
        raise ValueError("unexpected full theory name")
    witness = "pairing_reachable" if pair else "epoch_reachable"
    formulas = formula_blocks(original)
    result = (prefix.replace(stem, stem + "_FullAcceptanceDiagnostic", 1)
              + body(pair_source, PAIRING_MARKER) + body(space_source, SPACE_MARKER)
              + f"lemma {target}:" + formulas[target]
              + f"\n\nlemma {witness}:" + formulas[witness] + "\nend\n")
    if (rule_names(result) != PAIR_RULES | SPACE_RULES
            or formula_blocks(result) != {target: formulas[target], witness: formulas[witness]}):
        raise ValueError("full token variant changed rule/formula inventory")
    return result


PAIR_SCHEDULE = "pair_reusable_schedule"


def pair_reuse_schedule(projected: dict[str, str]) -> tuple[str, str, str]:
    # One-way counterexample embedding only: honest protocol message
    # sequence in the exact reusable mutant. No absent-attack claims.
    source = mutant(projected[PAIR], MUTANTS[CONTROLS[PAIR_TARGET]])
    prefix, rules = split_rules(source)
    choices = ("Pair_Setup", "Pair_Scan", "Pair_Respond", "Pair_CheckReply",
               "Pair_Compare", "Pair_Send", "Pair_Receive", "Pair_Receive")
    stem = "theory DuetVault_Candidate_Pairing_Projection"
    if prefix.count(stem) != 1:
        raise ValueError("unexpected pair schedule header")
    blocks = []
    for i, name in enumerate(choices):
        # This narrower trace subset carries only the exact fresh session.
        premise = f"WitnessSchedule(sid,'q{i-1}')" if i else ""
        next_scope = "~sid" if i == 0 else "sid"
        conclusion = f"WitnessSchedule({next_scope},'q{i}')"
        blocks.append(copy_step(rules[name], name, i, setup=i == 0,
                                binding=(premise, conclusion)))
    formula = formula_blocks(source)[PAIR_TARGET]
    result = (prefix.replace(stem, stem + "_ReuseExistenceSchedule", 1)
              + "".join(blocks) + f"lemma {PAIR_TARGET}:" + formula + "\nend\n")
    if (rule_names(result) != {f"Schedule_{i}_{name}" for i, name in enumerate(choices)}
            or formula_blocks(result) != {PAIR_TARGET: formula}
            or result.count("WitnessSchedule(") != 1 + 2 * (len(choices)-1)):
        raise ValueError("pair reuse schedule changed exact target/copies")
    return PAIR_TARGET, "falsified", result


def variants(original: str, projected: dict[str, str]) -> dict[str, tuple[str, str, str]]:
    result = {}
    for target, control in CONTROLS.items():
        base = projected[PAIR if target == PAIR_TARGET else SPACE]
        model = slice_model(base, target)
        changed = slice_model(mutant(base, MUTANTS[control]), target)
        if mutant(model, MUTANTS[control]) != changed:
            raise ValueError("mutation did not commute with token projection")
        result[target] = (target, "verified", model)
        result[control] = (target, "falsified", changed)
        full = full_slice(original, projected, target)
        full_negative = full_slice(original, projected, target, negative=True)
        if mutant(full, MUTANTS[control]) != full_negative:
            raise ValueError("full mutant did not commute with token projection")
        result["full_" + target] = (target, "verified", full)
        result["full_" + control] = (target, "falsified", full_negative)
    result[PAIR_SCHEDULE] = pair_reuse_schedule(projected)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", action="append", choices=tuple(CONTROLS) + tuple(CONTROLS.values())
                        + tuple("full_" + name for name in (*CONTROLS, *CONTROLS.values())) + (PAIR_SCHEDULE,))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--derivation-timeout", type=int, default=60)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--log-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout <= 120 or not 1 <= args.jobs <= 2:
        parser.error("require 0 < derivation timeout < proof timeout <= 120 and 1..2 jobs")
    originals = {name: (MODELS / f"{name}.spthy").read_text() for name in (BOUND, MANIFEST)}
    projected = projection_checks(originals)
    models = variants(originals[BOUND], projected)
    for source, target in ((projected[PAIR], "pairing_exact_terms"), (projected[SPACE], "fresh_epoch_data_secrecy")):
        try:
            slice_model(source, target)
        except ValueError:
            continue
        raise AssertionError("unreviewed target accepted")
    for name, old, changed in (
        (BOUND, "FormerEligible(~space,pk(former_sk)),", "FormerEligible(~space,pk(former_sk)), Out(~key),"),
        (BOUND, "PairLive(~sid), !QrSecret(~sid,~qr),", "PairLive(~sid), Out(~sid), !QrSecret(~sid,~qr),"),
        (BOUND, "Eq(epoch,wire_epoch)", "Eq(epoch,e)"),
    ):
        altered = dict(originals)
        altered[name] = altered[name].replace(old, changed, 1)
        if altered[name] == originals[name]:
            raise ValueError("negative structural control missing")
        try:
            projection_checks(altered)
        except ValueError:
            continue
        raise AssertionError("altered original accepted")
    print("STRUCTURE: exact original hashes/formulas and rule-copy reversal; mutant commutation; 5 unsafe scope/source controls refused.", flush=True)
    if args.check:
        print("UNRUN: acceptance diagnostics.")
        return 0
    if not args.only or len(set(args.only)) != len(args.only) or args.log_dir is None:
        parser.error("select unique cases and fresh --log-dir")
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover missing")
        return 2
    args.log_dir.mkdir(parents=True, exist_ok=True)
    if any((args.log_dir / f"{name}.log").exists() for name in args.only):
        raise ValueError("refusing existing raw proof log")
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    with tempfile.TemporaryDirectory(prefix="duovault-acceptance-diag-") as directory:
        def attempt(name: str) -> bool:
            lemma, expected, theory = models[name]
            path = Path(directory) / f"{name}.spthy"
            path.write_text(theory)
            actual = run(prover, path, lemma, args.timeout, args.derivation_timeout,
                         args.log_dir / f"{name}.log")
            print(f"{name}: model_sha256={sha256(theory)} expected={expected} actual={actual}", flush=True)
            return actual == expected
        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            results = list(executor.map(attempt, args.only))
    print(f"PARTIAL: {sum(results)}/{len(results)} acceptance diagnostics; not full campaign.")
    return 2 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
