#!/usr/bin/env python3
"""Independent supplemental multi-member revoke/re-add state model runner.

All cases use the exact full supplemental theory (not a projection or
proof of real cryptographic/DB authority). Strict completed verdicts
only. Results are disjoint from the original G2 campaign and projection
counts. Negative controls remove one explicit protection at a time.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import tempfile

from verify_candidate_models import Case, MODELS, formula_blocks, mutant, rule_names, run, sha256

MODEL = "candidate-membership-revocation"
PIN = "033c5a1744d4690f2968a2f1e27a6a25fac8780cea21543746b15b90c1d0cde3"
WITNESSES = (
    "multiple_members_revoked_reachable", "readd_grant_revoke_again_reachable",
    "multiple_former_and_readd_reachable",
)
SAFETY = (
    "grant_uses_active_device", "device_revoked_once", "readd_requires_prior_revocation",
    "readd_changes_device", "grant_checks_current_epoch", "grant_checks_current_membership",
)
CONTROLS = (
    Case("grant_status_ignored", MODEL, SAFETY[0], (
        ("  --[ Eq(status,'active'), // MUT_GRANT_STATUS",
         "  --[ // MUT_GRANT_STATUS"),)),
    Case("revoke_status_ignored", MODEL, SAFETY[1], (
        ("Eq(status,'active'), MemberRevoked", "MemberRevoked"),)),
    Case("readd_status_ignored", MODEL, SAFETY[2], (
        ("Eq(status,'revoked'), MemberReadded", "MemberReadded"),)),
    Case("readd_old_device_reused", MODEL, SAFETY[3], (
        ("Fr(~epoch), Fr(~membership), Fr(~device) ] // MUT_READD_FRESH",
         "Fr(~epoch), Fr(~membership) ] // MUT_READD_FRESH"),
        ("MemberReadded(s,u,old,~device,~epoch,~membership)",
         "MemberReadded(s,u,old,old,~epoch,~membership)"),
        ("MemberHead(s,u,~device), MemberDevice(s,u,old,status),\n    MemberDevice(s,u,~device,'active')",
         "MemberHead(s,u,old), MemberDevice(s,u,old,status),\n    MemberDevice(s,u,old,'active')"),
    )),
    Case("grant_epoch_ignored", MODEL, SAFETY[4], (
        ("      Eq(request_epoch,e), // MUT_GRANT_EPOCH",
         "      // MUT_GRANT_EPOCH"),)),
    Case("grant_membership_ignored", MODEL, SAFETY[5], (
        ("      Eq(request_membership,m), // MUT_GRANT_MEMBERSHIP",
         "      // MUT_GRANT_MEMBERSHIP"),)),
)
RULES = {"Space_Setup", "Add_Member", "Revoke_Device", "Readd_Member", "Issue_Grant"}


def cases(source: str) -> dict[str, tuple[str, str, str]]:
    if sha256(source) != PIN or rule_names(source) != RULES:
        raise ValueError("unreviewed supplemental theory")
    formulas = formula_blocks(source)
    if set(formulas) != set(SAFETY + WITNESSES):
        raise ValueError("supplemental formula inventory changed")
    if any(("exists-trace" in formula) != (name in WITNESSES)
           for name, formula in formulas.items()):
        raise ValueError("witness classification changed")
    result = {name: (name, "verified", source) for name in SAFETY + WITNESSES}
    if {case.lemma for case in CONTROLS} != set(SAFETY):
        raise ValueError("unpaired safety control")
    for case in CONTROLS:
        changed = mutant(source, case)
        if rule_names(changed) != RULES or formula_blocks(changed) != formulas:
            raise ValueError("negative lost rule or changed formula")
        result[case.name] = (case.lemma, "falsified", changed)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", action="append")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--derivation-timeout", type=int, default=60)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--log-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout <= 120 or not 1 <= args.jobs <= 2:
        parser.error("require 0 < derivation timeout < proof timeout <= 120 and 1..2 jobs")
    source = (MODELS / f"{MODEL}.spthy").read_text()
    variants = cases(source)
    for old, new in (
        ("Eq(status,'active'), // MUT_GRANT_STATUS", " // MUT_GRANT_STATUS"),
        ("Eq(status,'revoked'), MemberReadded", "MemberReadded"),
        ("MemberDevice(s,u,old,status),", ""),
        ("Eq(request_epoch,e),", ""),
        ("Eq(request_membership,m),", ""),
        ("not (#i < #j)", "#i < #j"),
    ):
        changed = source.replace(old, new, 1)
        if changed == source:
            raise ValueError("negative structural fixture missing")
        try:
            cases(changed)
        except ValueError:
            continue
        raise AssertionError("unreviewed source accepted")
    print("STRUCTURE: exact supplemental source, 9 lemmas (3 witnesses), 6 distinct registered controls; 6 unsafe edits refused.", flush=True)
    if args.check:
        print("UNRUN: supplemental prover; not a verdict.")
        return 0
    selected = args.only or list(variants)
    if (len(set(selected)) != len(selected)
            or not all(case in variants for case in selected) or args.log_dir is None):
        parser.error(f"select unique cases and a fresh --log-dir; choices: {', '.join(variants)}")
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover missing")
        return 2
    args.log_dir.mkdir(parents=True, exist_ok=True)
    if any((args.log_dir / f"{name}.log").exists() for name in selected):
        raise ValueError("refusing existing raw proof log")
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    with tempfile.TemporaryDirectory(prefix="duovault-membership-diag-") as directory:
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
    print(f"SUPPLEMENTAL ONLY: {sum(results)}/{len(results)} expected verdicts; not original G2 campaign.")
    return 2 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
