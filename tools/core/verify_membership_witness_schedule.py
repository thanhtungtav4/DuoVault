#!/usr/bin/env python3
"""Existence-only guided traces for the supplemental membership model.

Schedules restrict each fresh space to a selected sequence of existing
rules via a private linear token. Each step is an exact original/mutant
rule copy with the same state, fresh facts, events and guards, plus the
token. Erase only that token and forget the step-specific rule name;
each resulting transition is an original transition with identical
terms and relative order. Hence a found witness or mutant
counterexample lifts to the full corresponding model. There is NO
general full->schedule mapping (it is a restricted subset), so absence
of a trace here cannot prove any safety lemma. No safety cases included.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from verify_candidate_models import MODELS, formula_blocks, rule_names, run, sha256
from verify_membership_revocation import MODEL, cases

SCHEDULES = {
    "multiple_members_revoked_reachable": ("Add_Member", "Add_Member", "Revoke_Device", "Revoke_Device"),
    "readd_grant_revoke_again_reachable": ("Add_Member", "Issue_Grant", "Revoke_Device", "Readd_Member", "Issue_Grant", "Revoke_Device"),
    "multiple_former_and_readd_reachable": ("Add_Member", "Add_Member", "Revoke_Device", "Revoke_Device", "Readd_Member", "Issue_Grant"),
    "grant_status_ignored": ("Add_Member", "Revoke_Device", "Issue_Grant"),
    "revoke_status_ignored": ("Add_Member", "Revoke_Device", "Revoke_Device"),
    "readd_status_ignored": ("Add_Member", "Readd_Member"),
    "readd_old_device_reused": ("Add_Member", "Revoke_Device", "Readd_Member"),
    "grant_epoch_ignored": ("Add_Member", "Issue_Grant"),
    "grant_membership_ignored": ("Add_Member", "Issue_Grant"),
}


def split_rules(source: str) -> tuple[str, dict[str, str]]:
    starts = list(re.finditer(r"^rule\s+(\w+)\s*:", source, re.M))
    end = re.search(r"^lemma\s+", source, re.M)
    if not starts or end is None:
        raise ValueError("unexpected source rule section")
    return source[:starts[0].start()], {
        start.group(1): source[start.start():(starts[i+1].start() if i+1<len(starts) else end.start())]
        for i, start in enumerate(starts)
    }


def add_fact(section: str, fact: str) -> str:
    i = section.rfind("]")
    if i < 0:
        raise ValueError("missing state bracket")
    return section[:i] + ", " + fact + section[i:]


def copy_step(original: str, name: str, i: int, *, setup: bool = False,
              binding: tuple[str, str] | None = None) -> str:
    old = "rule " + name + ":"
    new = f"rule Schedule_{i}_{name}:"
    if original.count(old) != 1 or "WitnessSchedule(" in original:
        raise ValueError("unexpected original rule")
    renamed = original.replace(old, new, 1)
    before, sep, tail = renamed.partition("--[")
    actions, sep2, after = tail.partition("]->")
    if not sep or not sep2:
        raise ValueError("unexpected action syntax")
    # Rule comments after state bracket are unaffected by insertion.
    tokens: list[str] = []
    if not setup:
        fact = (binding[0] if binding else f"WitnessSchedule(s,'q{i-1}')")
        before = add_fact(before, fact)
        tokens.append(fact)
    fact = binding[1] if binding else (f"WitnessSchedule(~space,'q0')" if setup else f"WitnessSchedule(s,'q{i}')")
    after = add_fact(after, fact)
    tokens.append(fact)
    transformed = before + sep + actions + sep2 + after
    lifted = transformed.replace(new, old, 1)
    for token in tokens:
        insert = ", " + token
        if lifted.count(insert) != 1:
            raise ValueError("schedule token reversal ambiguous")
        lifted = lifted.replace(insert, "", 1)
    if lifted != original:
        raise ValueError("schedule changed original transition")
    return transformed


def scheduled(original: str, target_name: str) -> tuple[str, str, str]:
    source_cases = cases(original)
    if target_name not in SCHEDULES or target_name not in source_cases:
        raise ValueError("only whitelisted existence trace schedules are allowed")
    lemma, expected, source = source_cases[target_name]
    formula = formula_blocks(source)[lemma]
    if (expected == "verified" and "exists-trace" not in formula
            or expected == "falsified" and "exists-trace" in formula):
        raise ValueError("refusing universal proof by schedule")
    prefix, rules = split_rules(source)
    stem = "theory DuetVault_Candidate_Membership_Revocation"
    if prefix.count(stem) != 1:
        raise ValueError("unexpected theory header")
    prefix = prefix.replace(stem, stem + "_ExistenceSchedule", 1)
    blocks = [copy_step(rules["Space_Setup"], "Space_Setup", 0, setup=True)]
    for i, name in enumerate(SCHEDULES[target_name], 1):
        blocks.append(copy_step(rules[name], name, i))
    result = prefix + "".join(blocks) + f"lemma {lemma}:" + formula + "\nend\n"
    if formula_blocks(result) != {lemma: formula} or len(rule_names(result)) != len(blocks):
        raise ValueError("scheduled formula or rule inventory changed")
    if result.count("WitnessSchedule(") != 1 + 2 * len(SCHEDULES[target_name]):
        raise ValueError("unexpected schedule token count")
    return lemma, expected, result


# Additional existence-only refinement: carry the *already existing* selected
# member/device and axis values between steps, and match current requested
# axes on the two Issue_Grant steps. Every token still reverses exactly.
# This is a more restricted trace subset, not a safety or completeness proof.
BOUND_WITNESS = "readd_grant_revoke_again_bound"
BOUND_TARGET = "readd_grant_revoke_again_reachable"
BOUND_TOKENS = (
    ("", "WitnessSchedule(~space,'q0','none','none',~epoch,~membership)"),
    ("WitnessSchedule(s,'q0','none','none',e,m)",
     "WitnessSchedule(s,'q1',~member,~device,~epoch,~membership)"),
    ("WitnessSchedule(s,'q1',u,d,request_epoch,request_membership)",
     "WitnessSchedule(s,'q2',u,d,e,m)"),
    ("WitnessSchedule(s,'q2',u,d,e,m)",
     "WitnessSchedule(s,'q3',u,d,~epoch,~membership)"),
    ("WitnessSchedule(s,'q3',u,old,e,m)",
     "WitnessSchedule(s,'q4',u,~device,~epoch,~membership)"),
    ("WitnessSchedule(s,'q4',u,d,request_epoch,request_membership)",
     "WitnessSchedule(s,'q5',u,d,e,m)"),
    ("WitnessSchedule(s,'q5',u,d,e,m)",
     "WitnessSchedule(s,'q6',u,d,~epoch,~membership)"),
)


def bound_witness(original: str) -> tuple[str, str, str]:
    lemma, expected, source = cases(original)[BOUND_TARGET]
    formula = formula_blocks(source)[lemma]
    if expected != "verified" or "exists-trace" not in formula:
        raise ValueError("bound witness is existence-only")
    prefix, rules = split_rules(source)
    stem = "theory DuetVault_Candidate_Membership_Revocation"
    if prefix.count(stem) != 1:
        raise ValueError("unexpected theory header")
    prefix = prefix.replace(stem, stem + "_BoundExistenceSchedule", 1)
    names = ("Space_Setup",) + SCHEDULES[BOUND_TARGET]
    if len(names) != len(BOUND_TOKENS):
        raise ValueError("bound token/rule mismatch")
    blocks = [copy_step(rules[name], name, i, setup=i == 0, binding=token)
              for i, (name, token) in enumerate(zip(names, BOUND_TOKENS, strict=True))]
    result = prefix + "".join(blocks) + f"lemma {lemma}:" + formula + "\nend\n"
    if (formula_blocks(result) != {lemma: formula} or len(rule_names(result)) != len(blocks)
            or result.count("WitnessSchedule(") != 1 + 2 * (len(names)-1)):
        raise ValueError("unexpected bound schedule change")
    return lemma, expected, result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", action="append", choices=tuple(SCHEDULES) + (BOUND_WITNESS,))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--derivation-timeout", type=int, default=60)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--log-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout <= 120 or not 1 <= args.jobs <= 2:
        parser.error("require 0 < derivation timeout < proof timeout <= 120 and 1..2 jobs")
    original = (MODELS / f"{MODEL}.spthy").read_text()
    variants = {name: scheduled(original, name) for name in SCHEDULES}
    variants[BOUND_WITNESS] = bound_witness(original)
    try:
        scheduled(original, "grant_uses_active_device")
    except ValueError:
        pass
    else:
        raise AssertionError("universal safety schedule accepted")
    print("STRUCTURE: 10 existence-only schedules; exact rule-copy reversal and formula; universal safety schedule refused.", flush=True)
    if args.check:
        print("UNRUN: supplemental scheduled witness/counterexample diagnostics.")
        return 0
    selected = args.only or list(SCHEDULES)
    if len(set(selected)) != len(selected) or args.log_dir is None:
        parser.error("select unique cases and fresh --log-dir")
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover missing")
        return 2
    args.log_dir.mkdir(parents=True, exist_ok=True)
    if any((args.log_dir / f"{name}.log").exists() for name in selected):
        raise ValueError("refusing existing raw proof log")
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    with tempfile.TemporaryDirectory(prefix="duovault-membership-witness-") as directory:
        def attempt(name: str) -> bool:
            lemma, expected, theory = variants[name]
            path = Path(directory) / f"{name}.spthy"
            path.write_text(theory)
            actual = run(prover, path, lemma, args.timeout, args.derivation_timeout,
                         args.log_dir / f"{name}.log")
            print(f"{name}: model_sha256={sha256(theory)} expected={expected} actual={actual}", flush=True)
            return actual == expected
        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            results = list(executor.map(attempt, selected))
    print(f"SUPPLEMENTAL EXISTENCE ONLY: {sum(results)}/{len(results)} expected traces; not full proofs.")
    return 2 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
