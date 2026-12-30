#!/usr/bin/env python3
"""Exact issuance-only trace projection diagnostic; never a complete G2 pass.

Every full trace maps to a trace with Pairing and Accept_Grant erased:
Pairing's state fact names are disjoint from the space rules; Accept_Grant
has no output and consumes/reproduces exactly the same MemberCurrent
fact. All retained space rules have no In premise, so erased protocol or
intruder steps cannot enable any retained rule. Fresh values and order of
kept events remain unchanged; Equality restricts only erased actions.
Consequently a full-trace violation of the exact two-event universal
issuance property also violates it in the projection. Conversely a
projected mutant's violation extends to the full corresponding mutant
by using just the retained protocol rules (no erased rule is mandatory).
This argument is restricted to this property, not acceptance or secrecy.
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
    BOUND, CASES, MANIFEST, MODELS, SPACE, SPACE_RULES, formula_blocks,
    mutant, projection_checks, rule_names, run, sha256,
)

TARGET = "grant_never_issued_to_revoked_endpoint"
WITNESS = "former_old_grant_reachable"
MUTANT = next(case for case in CASES if case.name == "grant_after_revocation")
STUTTER = """rule Accept_Grant:
  let recipient = pk(member_sk)
      payload = <'grant',wire_space,wire_epoch,wire_membership,recipient,key>
      ciphertext = aenc(payload,recipient)
      signed = <'grant',wire_space,wire_epoch,wire_membership,recipient,ciphertext>
  in
  [ MemberCurrent(space,epoch,membership,owner_pk,member_sk),
    In(<signed,sig>) ]
  --[ Eq(verify(sig,signed,owner_pk),true),
      Eq(space,wire_space), Eq(epoch,wire_epoch), Eq(membership,wire_membership),
      GrantAccepted(wire_space,wire_epoch,wire_membership,recipient,key),
      GrantContext(space,wire_space,epoch,wire_epoch,membership,wire_membership) ]->
  [ MemberCurrent(space,epoch,membership,owner_pk,member_sk) ]

"""


def issuance_model(space: str, *, induction: bool = False) -> str:
    if space.count(STUTTER) != 1 or rule_names(space) != SPACE_RULES:
        raise ValueError("Accept_Grant stutter or space rule inventory changed")
    formulas = formula_blocks(space)
    first = re.search(r"^lemma\s+", space, re.M)
    if first is None or not space.endswith("\nend\n"):
        raise ValueError("unexpected lemma section")
    # Keep the complete rule text except the exact input-only stutter.
    rules = space[:first.start()].replace(STUTTER, "", 1)
    if re.search(r"\bIn\s*\(", rules) or rule_names(rules) != SPACE_RULES - {"Accept_Grant"}:
        raise ValueError("retained rule reads network or rule inventory changed")
    # The Equality restriction and builtins remain byte-for-byte exact.
    prefix = "theory DuetVault_Candidate_Grant_Rotation_Projection"
    if rules.count(prefix) != 1:
        raise ValueError("unexpected theory name")
    rules = rules.replace(prefix, "theory DuetVault_Issuance_Only_Diagnostic", 1)
    strategy = " [use_induction]" if induction else ""
    # Other lemmas are absent only in this generated diagnostic because
    # their observed events may be erased. Original files are untouched.
    result = (rules + f"lemma {TARGET}{strategy}:" + formulas[TARGET]
              + f"\n\nlemma {WITNESS}:" + formulas[WITNESS] + "\nend\n")
    if formula_blocks(result) != {name: formulas[name] for name in (TARGET, WITNESS)}:
        raise ValueError("target/witness formula changed")
    # Exact reversal of the solely permitted removal in the generated rules.
    retained = result[:result.index(f"lemma {TARGET}")]
    if retained.replace("theory DuetVault_Issuance_Only_Diagnostic", prefix, 1) != space[:first.start()].replace(STUTTER, "", 1):
        raise ValueError("retained rules changed")
    return result


# This more aggressive projection is valid only for the event-only issuance
# target and witness. With no In premises, Out facts do not influence any
# retained transition. Removing the outputs (and the two let blocks whose
# bindings occur only in those outputs) preserves the state transition and
# its complete action label. No claim about adversary K follows from it.
NETWORK_EDITS = (
    (",\n    Out(<pk(~owner_sk),pk(~member_sk),~former_sk>)", ""),
    (",\n    // The revoked endpoint represents a former trusted device/member. It\n"
     "    // retains its own private key, old space key and old DEK.\n"
     "    Out(<~key,~dek>)", ""),
    (",\n    Out(<signed,sign(signed,owner_sk)>)", ""),
    (", Out(<signed,sign(signed,owner_sk)>)", ""),
    (",\n    Out(<space,~epoch,~membership,senc(~dek,~key),senc(~content,~dek)>)", ""),
    ("  let payload = <'grant',space,epoch,membership,recipient,key>\n"
     "      ciphertext = aenc(payload,recipient)\n"
     "      signed = <'grant',space,epoch,membership,recipient,ciphertext>\n  in\n", ""),
    ("  let payload = <'grant',space,epoch,membership,former,key>\n"
     "      ciphertext = aenc(payload,former)\n"
     "      signed = <'grant',space,epoch,membership,former,ciphertext>\n  in\n", ""),
)


def network_erased_model(issuance: str) -> str:
    formulas = formula_blocks(issuance)
    if set(formulas) != {TARGET, WITNESS} or any(re.search(r"\bK\s*\(", f) for f in formulas.values()):
        raise ValueError("network erasure requires exact event-only proof scope")
    if re.search(r"\bIn\s*\(", issuance):
        raise ValueError("network input enables retained rule")
    source = issuance
    for old, new in NETWORK_EDITS:
        if source.count(old) != 1:
            raise ValueError(f"network-only edit no longer uniquely anchored: {old!r}")
        source = source.replace(old, new, 1)
    # All exact output terms and two output-only lets are accounted for.
    # No changes to builtins, restriction, Fr, facts, events or formulas.
    if (re.search(r"\b(?:In|Out)\s*\(", source)
            or re.search(r"(?m)^\s*let\s", source)
            or rule_names(source) != rule_names(issuance)
            or formula_blocks(source) != formulas
            or re.findall(r"--\[[\s\S]*?\]->", source) !=
               re.findall(r"--\[[\s\S]*?\]->", issuance)):
        raise ValueError("unexpected remaining network term or changed event/formula")
    name = "theory DuetVault_Issuance_Only_Diagnostic"
    if source.count(name) != 1:
        raise ValueError("unexpected network source name")
    return source.replace(name, "theory DuetVault_Issuance_Network_Erased_Diagnostic", 1)


# Targeted counterexample slice, NOT a trace-equivalent general model.
# Falsity of TARGET needs just one chosen GrantIssued j after Revoked i,
# with the same s,e,r. After network erasure, both Issue rules are linear
# state stutters; every other Issue event can be erased without influencing
# the chosen pair. Each space has exactly one fresh setup and its own
# observation token. Keep the selected j and erase all other grants; its
# token necessarily remains. Conversely a sliced trace embeds by ignoring
# the token. WITNESS is similarly a single grant preceded by setup. No
# bound on spaces, device setup, rotate or other transitions; NOT valid for
# unbounded-count/replay/acceptance/secrecy or any other formula.
SLICE_EDITS = (
    ("FormerEligible(~space,pk(former_sk)) ]",
     "FormerEligible(~space,pk(former_sk)), ObserveOneGrant(~space) ]"),
    ("[ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former) ]\n"
     "  --[ GrantIssued(space,epoch,membership,recipient,key) ]->",
     "[ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former), ObserveOneGrant(space) ]\n"
     "  --[ GrantIssued(space,epoch,membership,recipient,key) ]->"),
    ("    FormerEligible(space,former) ]\n"
     "  --[ GrantIssued(space,epoch,membership,former,key) ]->",
     "    FormerEligible(space,former), ObserveOneGrant(space) ]\n"
     "  --[ GrantIssued(space,epoch,membership,former,key) ]->"),
)


def witness_slice(state: str) -> str:
    formulas = formula_blocks(state)
    if set(formulas) != {TARGET, WITNESS} or re.search(r"\b(?:In|Out|ObserveOneGrant)\s*\(", state):
        raise ValueError("witness slicing requires unmodified network-erased event-only source")
    ordinary = (
        "rule Issue_Grant:\n"
        "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former) ]\n"
        "  --[ GrantIssued(space,epoch,membership,recipient,key) ]->\n"
        "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former) ]\n"
    )
    former = (
        "rule Issue_Former_Grant:\n"
        "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former),\n"
        "    FormerEligible(space,former) ]\n"
        "  --[ GrantIssued(space,epoch,membership,former,key) ]->\n"
        "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former),\n"
        "    FormerEligible(space,former) ]\n"
    )
    if state.count(ordinary) != 1 or state.count(former) != 1:
        raise ValueError("issuance rules no longer exact state stutters")
    source = state
    for old, new in SLICE_EDITS:
        if source.count(old) != 1:
            raise ValueError("observation token edit not anchored exactly once")
        source = source.replace(old, new, 1)
    reversed_source = source
    for old, new in SLICE_EDITS:
        if reversed_source.count(new) != 1:
            raise ValueError("observation token reversal ambiguous")
        reversed_source = reversed_source.replace(new, old, 1)
    if (reversed_source != state or formula_blocks(source) != formulas
            or len(re.findall(r"ObserveOneGrant\(", source)) != 3
            or rule_names(source) != rule_names(state)):
        raise ValueError("unexpected witness slice change")
    return source.replace("theory DuetVault_Issuance_Network_Erased_Diagnostic",
                          "theory DuetVault_Issuance_Witness_Slice_Diagnostic", 1)


def variants(space: str) -> dict[str, tuple[str, str, str]]:
    return {
        "issuance": (TARGET, "verified", issuance_model(space)),
        "issuance_induction": (TARGET, "verified", issuance_model(space, induction=True)),
        "former_witness": (WITNESS, "verified", issuance_model(space)),
        "grant_after_revocation": (TARGET, "falsified", issuance_model(mutant(space, MUTANT))),
        "state_issuance": (TARGET, "verified", network_erased_model(issuance_model(space))),
        "state_issuance_induction": (TARGET, "verified", network_erased_model(issuance_model(space, induction=True))),
        "state_former_witness": (WITNESS, "verified", network_erased_model(issuance_model(space))),
        "state_grant_after_revocation": (TARGET, "falsified",
            network_erased_model(issuance_model(mutant(space, MUTANT)))),
        "slice_issuance": (TARGET, "verified", witness_slice(network_erased_model(issuance_model(space)))),
        "slice_grant_after_revocation": (TARGET, "falsified",
            witness_slice(network_erased_model(issuance_model(mutant(space, MUTANT))))),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", action="append", choices=(
        "issuance", "issuance_induction", "former_witness", "grant_after_revocation",
        "state_issuance", "state_issuance_induction", "state_former_witness", "state_grant_after_revocation",
        "slice_issuance", "slice_grant_after_revocation"))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--derivation-timeout", type=int, default=60)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--log-dir", type=Path)
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout <= 120 or not 1 <= args.jobs <= 2:
        parser.error("require 0 < derivation timeout < proof timeout <= 120 and 1..2 jobs")
    originals = {name: (MODELS / f"{name}.spthy").read_text() for name in (BOUND, MANIFEST)}
    space = projection_checks(originals)[SPACE]
    cases = variants(space)
    for changed in (
        space.replace("    In(<signed,sig>) ]", "    In(<signed,sig>), Fr(~new) ]", 1),
        space.replace("  [ MemberCurrent(space,epoch,membership,owner_pk,member_sk) ]",
                      "  [ MemberCurrent(space,epoch,membership,owner_pk,member_sk), Out(key) ]", 1),
        space.replace("  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former) ]",
                      "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former), In(key) ]", 1),
    ):
        try:
            issuance_model(changed)
        except ValueError:
            continue
        raise AssertionError("unsafe stutter/network projection accepted")
    # The mutant's retained rule text must differ by exactly the registered
    # edit, not just the presence of the extra eligibility fact.
    baseline = cases["issuance"][2]
    if cases["grant_after_revocation"][2] != mutant(baseline, MUTANT):
        raise ValueError("mutant projection not commuting with exact mutation")
    state = cases["state_issuance"][2]
    before = "MemberCurrent(space,~epoch,~membership,pk(owner_sk),member_sk) ] // MUT_REVOKED"
    after = "MemberCurrent(space,~epoch,~membership,pk(owner_sk),member_sk), FormerEligible(space,former) ] // MUT_REVOKED"
    if state.count(before) != 1 or cases["state_grant_after_revocation"][2] != state.replace(before, after):
        raise ValueError("network erasure discarded negative-control eligibility mutation")
    for changed in (
        baseline.replace("Fr(~owner_sk)", "In(~owner_sk)", 1),
        baseline.replace("Out(<~key,~dek>)", "Out(<~key,~dek>), Out(~key)", 1),
        baseline.replace("not (#i < #j)", "not (#i < #j) & not (Ex #q. K(k) @ q)", 1),
    ):
        try:
            network_erased_model(changed)
        except ValueError:
            continue
        raise AssertionError("unsafe network erasure accepted")
    if cases["slice_grant_after_revocation"][2] != cases["slice_issuance"][2].replace(before, after):
        raise ValueError("witness slice discarded negative-control eligibility mutation")
    for changed in (
        state.replace("  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former) ]\n\nrule Issue_Former_Grant:",
                      "  [ SpaceCurrent(space,epoch,membership,key,dek,owner_sk,recipient,former), FormerEligible(space,former) ]\n\nrule Issue_Former_Grant:", 1),
        state.replace("  [ Fr(~owner_sk)", "  [ In(~owner_sk)", 1),
    ):
        try:
            witness_slice(changed)
        except ValueError:
            continue
        raise AssertionError("unsafe witness slicing accepted")
    print("STRUCTURE: exact source hashes, target, witness and retained rules; 8 unsafe projection controls rejected.", flush=True)
    if args.check:
        print("UNRUN: prover; not a candidate campaign pass.")
        return 0
    if not args.only or len(set(args.only)) != len(args.only) or args.log_dir is None:
        parser.error("select nonempty unique diagnostics and fresh --log-dir")
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover missing")
        return 2
    args.log_dir.mkdir(parents=True, exist_ok=True)
    if any((args.log_dir / f"{name}.log").exists() for name in args.only):
        raise ValueError("refusing existing raw proof log")
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    with tempfile.TemporaryDirectory(prefix="duovault-issuance-diag-") as directory:
        def attempt(name: str) -> bool:
            lemma, expected, source = cases[name]
            path = Path(directory) / f"{name}.spthy"
            path.write_text(source)
            actual = run(prover, path, lemma, args.timeout, args.derivation_timeout,
                         args.log_dir / f"{name}.log")
            print(f"{name}: model_sha256={sha256(source)} expected={expected} actual={actual}", flush=True)
            return actual == expected
        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            results = list(executor.map(attempt, args.only))
    print(f"PARTIAL: {sum(results)}/{len(results)} diagnostic verdicts; not a complete campaign.")
    return 2 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
