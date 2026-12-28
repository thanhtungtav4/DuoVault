#!/usr/bin/env python3
"""Generate auditable negative-control mutants and run local Tamarin, if present.

This tool never installs dependencies. --check only validates the mutation
transformations/lemma references (NOT the Tamarin grammar or any proof).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "core" / "models"
BOUND = "candidate-boundaries"
MANIFEST = "candidate-manifest"


@dataclass(frozen=True)
class Case:
    name: str
    model: str
    lemma: str
    edits: tuple[tuple[str, str], ...]


CASES = (
    Case("pair_key_exposed", BOUND, "pairing_package_key_secrecy", (
        ("[ Out(senc(<terms,sign(terms,sk)>,k)) ]",
         "[ Out(senc(<terms,sign(terms,sk)>,k)), Out(~package_key) ]"),
    )),
    # Permit the final pair state without user comparison. This control
    # measures the user-confirmation dependency, not finite-code grinding.
    Case("pair_comparison_bypassed", BOUND,
         "pairing_accept_requires_comparison_and_matching_sender", (
        ("--[ UserCompared(sid,src,dst,t) ]->",
         "--[ UnconfirmedPair(sid,src,dst,t) ]->"),
    )),
    # Combined weakened-channel control: for an actor that has obtained the
    # channel key, dropping the independent sender signature permits changing
    # the terms. This is not a claim that the base ideal channel is breakable.
    Case("pair_terms_unsigned_with_channel_key_exposed", BOUND, "pairing_exact_terms", (
        ("[ Out(senc(<terms,sign(terms,sk)>,k)) ]",
         "[ Out(senc(<terms,sign(terms,sk)>,k)), Out(k) ]"),
        ("--[ Eq(verify(sig,terms,spk),true),\n      PairAccepted",
         "--[ PairAccepted"),
    )),
    Case("pair_reusable", BOUND, "pairing_accept_once", (
        ("[ ] // MUT_PAIR_ONESHOT",
         "[ PairMayReceive(sid,src,dst,k,spk,t), PairLive(sid) ] // MUT_PAIR_ONESHOT"),
    )),
    Case("pair_deadline_ignored", BOUND, "pairing_deadline_event", (
        ("PairMayReceive(sid,src,dst,k,spk,t), PairLive(sid),\n    In",
         "PairMayReceive(sid,src,dst,k,spk,t),\n    In"),
    )),
    Case("grant_unsigned", BOUND, "grant_authenticity", (
        ("Eq(verify(sig,signed,owner_pk),true),\n      Eq(space,wire_space)",
         "Eq(space,wire_space)"),
    )),
    Case("grant_epoch_membership_ignored", BOUND, "reject_prior_epoch_after_rotation", (
        ("Eq(space,wire_space), Eq(epoch,wire_epoch), Eq(membership,wire_membership),",
         "Eq(space,wire_space),"),
    )),
    # In the base model identities can appear in both spaces and initial
    # epoch/membership versions coincide, so this is not a fresh-key artifact.
    Case("grant_space_ignored", BOUND, "grant_context_matches_trusted_snapshot", (
        ("Eq(space,wire_space), Eq(epoch,wire_epoch), Eq(membership,wire_membership),",
         "Eq(epoch,wire_epoch), Eq(membership,wire_membership),"),
    )),
    Case("grant_key_public", BOUND, "fresh_epoch_key_and_dek_secrecy", (
        ("Out(<signed,sign(signed,owner_sk)>) ]\n\nrule Issue_Former_Grant:",
         "Out(<signed,sign(signed,owner_sk)>), Out(key) ]\n\nrule Issue_Former_Grant:"),
    )),
    Case("grant_after_revocation", BOUND, "grant_never_issued_to_revoked_endpoint", (
        ("senc(~content,~dek)>) ] // MUT_REVOKED",
         "senc(~content,~dek)>), FormerEligible(space,former) ] // MUT_REVOKED"),
    )),
    Case("epoch_reuses_dek", BOUND, "fresh_epoch_data_secrecy", (
        ("Fr(~epoch), Fr(~membership), Fr(~key), Fr(~dek), Fr(~content)",
         "Fr(~epoch), Fr(~membership), Fr(~key), Fr(~content)"),
        ("Rotated(space,old_epoch,~epoch,~membership,~key,~dek)",
         "Rotated(space,old_epoch,~epoch,~membership,~key,old_dek)"),
        ("SpaceCurrent(space,~epoch,~membership,~key,~dek,owner_sk",
         "SpaceCurrent(space,~epoch,~membership,~key,old_dek,owner_sk"),
        ("senc(~dek,~key),senc(~content,~dek)",
         "senc(old_dek,~key),senc(~content,old_dek)"),
    )),
    Case("manifest_content_hash_ignored", MANIFEST, "owner_head_content_authenticated", (
        ("Eq(verify(sig,head,pk(owner)),true), Eq(bh,h(body)),\n      Eq(seq",
         "Eq(verify(sig,head,pk(owner)),true),\n      Eq(seq"),
    )),
    Case("manifest_epoch_membership_ignored", MANIFEST, "no_old_epoch_after_revoke", (
        ("Eq(wire_epoch,e), Eq(wire_membership,m),\n      OwnerAcceptedHead",
         "OwnerAcceptedHead"),
    )),
    Case("manifest_former_authority_kept", MANIFEST, "no_former_signer_after_revoke", (
        ("Out(<s,~epoch,~membership>) ] // MUT_PRESERVE_FORMER",
         "Out(<s,~epoch,~membership>), FormerMaySign(s,former) ] // MUT_PRESERVE_FORMER"),
    )),
    Case("manifest_link_ignored", MANIFEST, "no_silent_fork", (
        ("Eq(seq,successor(previous_seq)), Eq(wire_prev,prev),\n      Eq(wire_epoch,e), Eq(wire_membership,m),\n      OwnerAcceptedHead",
         "Eq(wire_epoch,e), Eq(wire_membership,m),\n      OwnerAcceptedHead"),
    )),
    Case("manifest_fork_does_not_freeze", MANIFEST, "freeze_stops_anchored_observations", (
        ("FrozenAnchor(s,seq,first,digest) ]",
         "FrozenAnchor(s,seq,first,digest), Anchor(s,seq,first) ]"),
    )),
    Case("manifest_first_seen_unrestricted", MANIFEST, "destructive_requires_independent_anchor", (
        ("FirstSeenOnly(s,client,seq,digest) ]",
         "NewAnchored(s,client,seq,digest) ]"),
    )),
)


def lemma_names(source: str) -> set[str]:
    return set(re.findall(r"^lemma\s+(\w+)\s*:", source, re.MULTILINE))


def mutant(source: str, case: Case) -> str:
    if case.lemma not in lemma_names(source):
        raise ValueError(f"{case.name}: unknown lemma {case.lemma}")
    for old, new in case.edits:
        if source.count(old) != 1:
            raise ValueError(f"{case.name}: edit is not uniquely anchored: {old!r}")
        source = source.replace(old, new)
    return source


def verdict(output: str, lemma: str) -> str:
    # Only a final, named verdict counts. Unknown output, duplicate results,
    # warnings or unfinished proofs fail closed. Never count exit code alone.
    if re.search(r"wellformedness checks? failed", output, re.I):
        raise ValueError("Tamarin wellformedness checks failed")
    matches = re.findall(
        rf"^\s*{re.escape(lemma)}\s+\((?:all-traces|exists-trace)\)\s*:\s*(verified|falsified)\b",
        output, re.MULTILINE,
    )
    if len(matches) != 1:
        raise ValueError(f"{lemma}: missing or ambiguous verifier verdict")
    return matches[0]


def check_outputs() -> None:
    valid = "summary of summaries:\n  sample (all-traces): verified (12 steps)\n"
    wrong = "sample (all-traces): falsified - found trace (8 steps)\n"
    assert verdict(valid, "sample") == "verified"
    assert verdict(wrong, "sample") == "falsified"
    for malformed in (
        "sample (all-traces): analysis incomplete",
        valid + wrong,
        "WARNING: the following wellformedness checks failed!\n" + valid,
        "sample_extra (all-traces): verified",
    ):
        try:
            verdict(malformed, "sample")
        except ValueError:
            continue
        raise AssertionError("ambiguous/incomplete result accepted")


def run(prover: str, path: Path, lemmas: set[str], expected: str,
        timeout: int) -> None:
    command = [prover, "--prove", "--quit-on-warning", str(path)]
    if len(lemmas) == 1:
        command[1] = f"--prove={next(iter(lemmas))}"
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    output = result.stdout + "\n" + result.stderr
    print(output, flush=True)
    if result.returncode:
        raise RuntimeError(f"{path.name}: prover failed with {result.returncode}")
    for lemma in sorted(lemmas):
        actual = verdict(output, lemma)
        if actual != expected:
            raise ValueError(f"{path.name}: {lemma}: wanted {expected}, got {actual}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate mutation edits only")
    parser.add_argument("--timeout", type=int, default=300, help="seconds per proof process")
    args = parser.parse_args()
    sources = {name: (MODELS / f"{name}.spthy").read_text()
               for name in (BOUND, MANIFEST)}
    mutants = [(case, mutant(sources[case.model], case)) for case in CASES]
    check_outputs()
    print(f"Prepared {len(sources)} models, {len(mutants)} mutation controls; "
          "mutation anchors and verdict-parser fixtures passed.")
    if args.check:
        print("UNRUN: model syntax, proofs and negative counterexample traces.")
        return 0
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover unavailable", file=sys.stderr)
        return 2
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    with tempfile.TemporaryDirectory(prefix="duovault-models-") as directory:
        folder = Path(directory)
        for name, source in sources.items():
            run(prover, MODELS / f"{name}.spthy", lemma_names(source), "verified", args.timeout)
        for case, source in mutants:
            path = folder / f"{case.name}.spthy"
            path.write_text(source)
            run(prover, path, {case.lemma}, "falsified", args.timeout)
    print("All expected symbolic verdicts observed; independent review still required.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Model verification incomplete: {error}", file=sys.stderr)
        sys.exit(1)
