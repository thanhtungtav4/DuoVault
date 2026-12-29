#!/usr/bin/env python3
"""Generate auditable negative-control mutants and run local Tamarin, if present.

This tool never installs dependencies. --check only validates the mutation
transformations/lemma references (NOT the Tamarin grammar or any proof).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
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


# Register every safety AND non-vacuity lemma explicitly. A deleted/renamed
# reachable witness must not silently shrink the campaign.
REQUIRED_LEMMAS = {
    BOUND: {
        "pairing_late_qr_copy_reachable", "pairing_reachable",
        "pairing_accept_requires_comparison_and_matching_sender", "pairing_accept_once",
        "pairing_deadline_event", "pairing_exact_terms", "pairing_package_key_secrecy",
        "epoch_reachable", "former_old_grant_reachable", "grant_never_issued_to_revoked_endpoint",
        "grant_context_matches_trusted_snapshot", "grant_authenticity",
        "reject_prior_epoch_after_rotation", "fresh_epoch_key_and_dek_secrecy",
        "fresh_epoch_data_secrecy",
    },
    MANIFEST: {
        "owner_head_reachable", "former_before_revoke_reachable", "fork_reachable",
        "destructive_reachable", "owner_head_content_authenticated", "no_old_epoch_after_revoke",
        "no_former_signer_after_revoke", "no_silent_fork", "freeze_stops_anchored_observations",
        "destructive_requires_independent_anchor",
    },
}
REACHABLE_LEMMAS = {
    "pairing_late_qr_copy_reachable", "pairing_reachable", "epoch_reachable",
    "former_old_grant_reachable", "owner_head_reachable", "former_before_revoke_reachable",
    "fork_reachable", "destructive_reachable",
}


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
         "FirstSeenOnly(s,client,seq,digest), NewAnchored(s,client,seq,digest) ]"),
    )),
)


def lemma_names(source: str) -> set[str]:
    return set(re.findall(r"^lemma\s+(\w+)(?:\s*\[[^\]\n]+\])?\s*:", source, re.MULTILINE))


def mutant(source: str, case: Case) -> str:
    if case.lemma not in lemma_names(source):
        raise ValueError(f"{case.name}: unknown lemma {case.lemma}")
    for old, new in case.edits:
        if source.count(old) != 1:
            raise ValueError(f"{case.name}: edit is not uniquely anchored: {old!r}")
        source = source.replace(old, new)
    return source


def verdict(output: str, lemma: str) -> str:
    # Only the final summary and an explicit, named completed proof/trace count.
    # A model body, duplicate summary, warning or unfinished proof cannot pass.
    if re.search(r"wellformedness checks? failed", output, re.I):
        raise ValueError("Tamarin wellformedness checks failed")
    sections = output.split("summary of summaries:")
    if len(sections) != 2:
        raise ValueError("missing or duplicate final summary")
    matches = re.findall(
        rf"^\s*{re.escape(lemma)}\s+\((all-traces|exists-trace)\)\s*:\s*(.*?)\s*$",
        sections[1], re.MULTILINE,
    )
    if len(matches) != 1:
        raise ValueError(f"{lemma}: missing or ambiguous verifier verdict")
    kind, result = matches[0]
    if re.fullmatch(r"verified \(\d+ steps?\)", result):
        return "verified"
    if kind == "all-traces" and re.fullmatch(r"falsified - found trace \(\d+ steps?\)", result):
        return "falsified"
    raise ValueError(f"{lemma}: incomplete or unexpected verifier verdict")


def check_outputs() -> None:
    valid = "summary of summaries:\n  sample (all-traces): verified (12 steps)\n"
    wrong = "summary of summaries:\n  sample (all-traces): falsified - found trace (8 steps)\n"
    assert verdict(valid, "sample") == "verified"
    assert verdict(wrong, "sample") == "falsified"
    assert lemma_names("lemma with_attribute [use_induction]:") == {"with_attribute"}
    for malformed in (
        "summary of summaries:\n  sample (all-traces): analysis incomplete (1 steps)",
        valid + wrong,
        valid + "  sample (all-traces): analysis incomplete (1 steps)\n",
        "WARNING: the following wellformedness checks failed!\n" + valid,
        "sample (all-traces): verified (2 steps)",
        "summary of summaries:\n  sample_extra (all-traces): verified (2 steps)",
        "summary of summaries:\n  sample (all-traces): falsified (2 steps)",
        "summary of summaries:\n  sample (exists-trace): falsified - found trace (2 steps)",
    ):
        try:
            verdict(malformed, "sample")
        except ValueError:
            continue
        raise AssertionError("ambiguous/incomplete result accepted")


def run(prover: str, path: Path, lemma: str,
        timeout: int, derivation_timeout: int, log_path: Path | None) -> str:
    # Run each lemma independently so one search cannot hide other verdicts.
    # A finite timeout is an incomplete result, never evidence of safety.
    command = [prover, f"--prove={lemma}", "--quit-on-warning",
               f"--derivcheck-timeout={derivation_timeout}", str(path)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        def text(value: bytes | str | None) -> str:
            return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
        output = text(error.stdout) + "\n" + text(error.stderr)
        status = "timeout"
    else:
        output = result.stdout + "\n" + result.stderr
        status = f"exit-{result.returncode}"
        if result.returncode == 0:
            try:
                status = verdict(output, lemma)
            except ValueError:
                status = "incomplete"
    if log_path is not None:
        log_path.write_text(output)
    else:
        print(output, flush=True)
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate mutation edits only")
    parser.add_argument("--timeout", type=int, default=300, help="seconds per proof process")
    parser.add_argument("--derivation-timeout", type=int, default=60,
                        help="seconds allowed for wellformedness derivation checks (never disabled)")
    parser.add_argument("--jobs", type=int, default=1, help="parallel independent proof processes")
    parser.add_argument("--log-dir", type=Path, help="save every proof/trace or incomplete log")
    parser.add_argument("--only", action="append", metavar="CASE",
                        help="diagnostic subset; never returns a full model pass")
    args = parser.parse_args()
    if not 0 < args.derivation_timeout < args.timeout or not 1 <= args.jobs <= 4:
        parser.error("require 0 < derivation timeout < proof timeout and 1..4 jobs")
    sources = {name: (MODELS / f"{name}.spthy").read_text()
               for name in (BOUND, MANIFEST)}
    for name, source in sources.items():
        if lemma_names(source) != REQUIRED_LEMMAS[name]:
            raise ValueError(f"{name}: candidate lemma inventory changed")
        reachable = set(re.findall(
            r"^lemma\s+(\w+)(?:\s*\[[^\]\n]+\])?\s*:\s*exists-trace\b",
            source, re.MULTILINE,
        ))
        if reachable != REQUIRED_LEMMAS[name] & REACHABLE_LEMMAS:
            raise ValueError(f"{name}: candidate reachability inventory changed")
    if len({case.name for case in CASES}) != 17 or len(CASES) != 17:
        raise ValueError("mutation inventory changed")
    if any(case.lemma in REACHABLE_LEMMAS for case in CASES):
        raise ValueError("negative mutation must target an all-traces lemma")
    mutants = [(case, mutant(sources[case.model], case)) for case in CASES]
    check_outputs()
    print(f"Prepared {len(sources)} models, {sum(map(len, REQUIRED_LEMMAS.values()))} lemmas, {len(mutants)} mutation controls; "
          "mutation anchors and verdict-parser fixtures passed.", flush=True)
    if args.check:
        print("UNRUN: model syntax, proofs and negative counterexample traces.")
        return 0
    prover = shutil.which("tamarin-prover")
    if prover is None:
        print("UNRUN: tamarin-prover unavailable", file=sys.stderr)
        return 2
    subprocess.run([prover, "--version"], check=True, timeout=args.timeout)
    if args.log_dir is not None:
        args.log_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="duovault-models-") as directory:
        folder = Path(directory)
        jobs = []
        for name, source in sources.items():
            for lemma in sorted(lemma_names(source)):
                jobs.append((lemma, MODELS / f"{name}.spthy", lemma, "verified"))
        for case, source in mutants:
            path = folder / f"{case.name}.spthy"
            path.write_text(source)
            jobs.append((case.name, path, case.lemma, "falsified"))
        if len({job[0] for job in jobs}) != len(jobs):
            raise ValueError("duplicate proof case names")
        if args.only:
            selected = set(args.only)
            if len(selected) != len(args.only) or not selected <= {job[0] for job in jobs}:
                raise ValueError("unknown or duplicate diagnostic case")
            jobs = [job for job in jobs if job[0] in selected]

        def attempt(job: tuple[str, Path, str, str]) -> bool:
            name, path, lemma, expected = job
            log_path = args.log_dir / f"{name}.log" if args.log_dir is not None else None
            actual = run(prover, path, lemma, args.timeout,
                         args.derivation_timeout, log_path)
            print(f"{name}: expected={expected} actual={actual}", flush=True)
            return actual == expected

        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            results = list(executor.map(attempt, jobs))
    print(f"Observed {sum(results)}/{len(results)} expected symbolic verdicts.")
    if not all(results):
        print("INCOMPLETE: missing/incorrect verdicts; no model pass.", file=sys.stderr)
        return 1
    if args.only:
        print("PARTIAL: diagnostic subset only; no full model pass.", file=sys.stderr)
        return 2
    print("All expected symbolic verdicts observed; independent review still required.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Model verification incomplete: {error}", file=sys.stderr)
        sys.exit(1)
