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
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "core" / "models"
BOUND = "candidate-boundaries"
MANIFEST = "candidate-manifest"
PAIR = "candidate-pairing-projection"
SPACE = "candidate-grant-rotation-projection"
# The projection is an audited change of proof-search scope, not a new
# protocol model. A change to either original theory requires review.
PROJECTION_INPUT_HASHES = {
    BOUND: "c3e2dcae8bb2f3b4f432995693b08e1b71b208dcbf983f49eaf30c1017c4c8cd",
    MANIFEST: "1d9f658c62433b4e861b7c0d8cf7e2b16832e883ece1e9e8bf5edef7ab140c24",
}
PAIRING_MARKER = "// PAIRING: public offer, one-shot ideal KEM message and encrypted response."
SPACE_MARKER = "// SPACE KEY: authenticated out-of-band issuer key and membership snapshot are"
PAIR_RULES = {
    "Pair_Setup", "Pair_Expire", "Pair_Copy_QR", "Pair_Scan", "Pair_Respond",
    "Pair_CheckReply", "Pair_Compare", "Pair_Send", "Pair_Receive",
}
SPACE_RULES = {
    "Space_Devices", "Space_Setup", "Issue_Grant", "Issue_Former_Grant",
    "Accept_Grant", "Rotate_After_Revoke",
}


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
        "receipt_pair_reachable", "device_proposal_report_reachable", "concurrent_device_report_reachable",
        "destructive_reachable", "owner_head_content_authenticated", "no_old_epoch_after_revoke",
        "no_former_signer_after_revoke", "no_silent_fork", "freeze_stops_anchored_observations",
        "frozen_requires_conflicting_server_receipts", "freeze_stops_server_commits",
        "freeze_stops_destructive_new_client",
        "destructive_requires_independent_anchor",
    },
}
REACHABLE_LEMMAS = {
    "pairing_late_qr_copy_reachable", "pairing_reachable", "epoch_reachable",
    "former_old_grant_reachable", "owner_head_reachable", "former_before_revoke_reachable",
    "fork_reachable", "receipt_pair_reachable", "device_proposal_report_reachable",
    "concurrent_device_report_reachable", "destructive_reachable",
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
    # Retain the legitimate producer of UserCompared and add the alternative
    # path only in the weakened fixture. A warning about an absent action
    # symbol is not a counterexample to the security lemma.
    Case("pair_comparison_bypassed", BOUND,
         "pairing_accept_requires_comparison_and_matching_sender", (
        ("\nrule Pair_Send:",
         """
rule Pair_Compare_Bypass:
  [ PairSourceReady(sid,src,dst,k,sk,t,code),
    PairDestinationReady(sid,src,dst,k,pk(sk),t,code) ]
  --[ UnconfirmedPair(sid,src,dst,t) ]->
  [ PairMaySend(sid,src,dst,k,sk,t),
    PairMayReceive(sid,src,dst,k,pk(sk),t) ]

rule Pair_Send:"""),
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
        ("FrozenAnchor(s,anchor_seq,first,commitment_b) ]",
         "FrozenAnchor(s,anchor_seq,first,commitment_b), Anchor(s,anchor_seq,first) ]"),
    )),
    # B5 requires the authenticated server pair, not a device report, same
    # receipt twice or a receipt with a different context. Each mutation
    # preserves all legitimate producers and the original theorem text.
    Case("proposal_report_freezes", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("Neq(h(head_a),h(head_b)), DeviceProposalsReported(s,version) ]->",
         "Neq(h(head_a),h(head_b)), DeviceProposalsReported(s,version), Frozen(s) ]->"),
    )),
    Case("receipt_signature_ignored", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("Eq(verify(sig_b,receipt_b,authorized),true),", ""),
    )),
    Case("receipt_authorized_key_ignored", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("    !ReceiptKey(account,s,seq,authorized),\n    In(<receipt_a,sig_a,receipt_b,sig_b>)",
         "    In(<receipt_a,sig_a,receipt_b,sig_b,authorized>)"),
    )),
    Case("receipt_scope_ignored", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("receipt_b = <'commit-receipt',account,s,seq,hash_b,digest_b,fence_b>",
         "receipt_b = <'commit-receipt',other_account,other_space,seq,hash_b,digest_b,fence_b>"),
    )),
    Case("receipt_sequence_ignored", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("receipt_b = <'commit-receipt',account,s,seq,hash_b,digest_b,fence_b>",
         "receipt_b = <'commit-receipt',account,s,other_seq,hash_b,digest_b,fence_b>"),
    )),
    Case("receipt_replay_treated_as_conflict", MANIFEST, "frozen_requires_conflicting_server_receipts", (
        ("Neq(commitment_a,commitment_b),", ""),
    )),
    Case("frozen_server_authority_kept", MANIFEST, "freeze_stops_server_commits", (
        ("FrozenAnchor(s,anchor_seq,first,commitment_b) ]",
         "FrozenAnchor(s,anchor_seq,first,commitment_b), ServerActive(account,s,server),"
         " ServerHead(s,last_seq,last_hash,policy,state,last_version,last_manifest) ]"),
    )),
    Case("destructive_ignores_frozen", MANIFEST, "freeze_stops_destructive_new_client", (
        ("\nlemma owner_head_reachable:",
         """
rule Destructive_New_Client_Bypass:
  [ NewAnchored(s,client,seq,digest) ]
  --[ Destructive(s,client,seq,digest) ]->
  [ NewAnchored(s,client,seq,digest) ]

lemma owner_head_reachable:"""),
    )),
    Case("manifest_first_seen_unrestricted", MANIFEST, "destructive_requires_independent_anchor", (
        ("FirstSeenOnly(s,client,seq,digest) ]",
         "FirstSeenOnly(s,client,seq,digest), NewAnchored(s,client,seq,digest) ]"),
    )),
)


def lemma_names(source: str) -> set[str]:
    return set(re.findall(r"^lemma\s+(\w+)(?:\s*\[[^\]\n]+\])?\s*:", source, re.MULTILINE))


def sha256(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def formula_blocks(source: str) -> dict[str, str]:
    # Preserve formula text (including quantifiers and exists-trace) exactly.
    # The grammar is deliberately constrained to the original quoted lemmas;
    # any new syntax or duplicate name is a review boundary.
    pairs = re.findall(
        r'^lemma\s+(\w+)(?:\s*\[[^\]\n]+\])?\s*:(\s*(?:exists-trace\s*)?"[^"]*")',
        source, re.MULTILINE,
    )
    result = dict(pairs)
    if len(pairs) != len(result) or set(result) != lemma_names(source):
        raise ValueError("missing, duplicate or noncanonical formula")
    return result


def rule_names(source: str) -> set[str]:
    rules = re.findall(r"^rule\s+(\w+)\s*:", source, re.MULTILINE)
    if len(rules) != len(set(rules)):
        raise ValueError("duplicate rule")
    return set(rules)


def split_boundaries(source: str) -> dict[str, str]:
    if sha256(source) != PROJECTION_INPUT_HASHES[BOUND]:
        raise ValueError("original boundaries theory changed; review the projection first")
    if source.count(PAIRING_MARKER) != 1 or source.count(SPACE_MARKER) != 1:
        raise ValueError("ambiguous projection boundary")
    prefix, pair_marker, remainder = source.partition(PAIRING_MARKER)
    pair_body, space_marker, space_tail = remainder.partition(SPACE_MARKER)
    space_body, end, trailing = space_tail.rpartition("\nend\n")
    if not end or trailing or rule_names(prefix) or lemma_names(prefix):
        raise ValueError("unexpected common preamble or theory end")
    pair_section = pair_marker + pair_body
    space_section = space_marker + space_body
    if prefix + pair_section + space_section + end != source:
        raise ValueError("projection reconstruction changed original bytes")
    # The preamble (builtins and Equality) is copied verbatim. A fresh theory
    # name alone identifies a projected proof-search scope.
    pair = prefix.replace("theory DuetVault_Candidate_Boundaries",
                          "theory DuetVault_Candidate_Pairing_Projection", 1) + pair_section + end
    space = prefix.replace("theory DuetVault_Candidate_Boundaries",
                           "theory DuetVault_Candidate_Grant_Rotation_Projection", 1) + space_section + end
    if rule_names(pair) != PAIR_RULES or rule_names(space) != SPACE_RULES:
        raise ValueError("projection rule inventory changed")
    if rule_names(source) != PAIR_RULES | SPACE_RULES or PAIR_RULES & SPACE_RULES:
        raise ValueError("projection dropped or duplicated a protocol rule")
    original_formulas = formula_blocks(source)
    pair_formulas, space_formulas = formula_blocks(pair), formula_blocks(space)
    if (set(pair_formulas) & set(space_formulas)
            or {**pair_formulas, **space_formulas} != original_formulas
            or set(pair_formulas) != {name for name in REQUIRED_LEMMAS[BOUND] if name.startswith("pairing_")}
            or len(space_formulas) != 8):
        raise ValueError("projection changed formula bytes or inventory")
    return {PAIR: pair, SPACE: space}


def projected_models(sources: dict[str, str]) -> dict[str, str]:
    if sha256(sources[MANIFEST]) != PROJECTION_INPUT_HASHES[MANIFEST]:
        raise ValueError("original manifest theory changed; review the projection first")
    return {**split_boundaries(sources[BOUND]), MANIFEST: sources[MANIFEST]}


def projection_checks(sources: dict[str, str]) -> dict[str, str]:
    projected = projected_models(sources)
    assert formula_blocks(projected[MANIFEST]) == formula_blocks(sources[MANIFEST])
    assert len(formula_blocks(projected[PAIR])) == 7
    assert len(formula_blocks(projected[SPACE])) == 8
    # A changed assumption, rule or formula cannot silently select a smaller
    # state-space. These are structural negative controls, not prover results.
    for old, new in (
        ("restriction Equality:", "restriction Other:"),
        ("rule Pair_Respond:", "rule Pair_Respond_Changed:"),
        ("lemma pairing_accept_once:", "lemma pairing_accept_once_changed:"),
        ("==> #i = #j", "==> #i < #j"),
    ):
        changed = dict(sources)
        changed[BOUND] = sources[BOUND].replace(old, new, 1)
        try:
            projected_models(changed)
        except ValueError:
            continue
        raise AssertionError("changed baseline accepted by projection guard")
    return projected


def check_pair_comparison_mutant(source: str) -> None:
    # Compare the entire two rules, not only their action names. The sole
    # difference must be the event/label; premises and conclusions (including
    # all fact arities) remain exact. Missing code once produced arity 6 and
    # an unproducible source state under strict Tamarin wellformedness.
    normal = re.search(r"^rule Pair_Compare:\n(.*?)(?=^rule Pair_Compare_Bypass:)", source, re.M | re.S)
    bypass = re.search(r"^rule Pair_Compare_Bypass:\n(.*?)(?=^rule Pair_Send:)", source, re.M | re.S)
    if (normal is None or bypass is None
            or normal.group(1).strip().replace("UserCompared", "UnconfirmedPair")
            != bypass.group(1).strip()
            or source.count("--[ UserCompared(sid,src,dst,t) ]->") != 1
            or source.count("--[ UnconfirmedPair(sid,src,dst,t) ]->") != 1):
        raise ValueError("pairing comparison negative rule differs from its legitimate producer")


def mutant(source: str, case: Case) -> str:
    if case.lemma not in lemma_names(source):
        raise ValueError(f"{case.name}: unknown lemma {case.lemma}")
    formulas = formula_blocks(source)
    for old, new in case.edits:
        if source.count(old) != 1:
            raise ValueError(f"{case.name}: edit is not uniquely anchored: {old!r}")
        source = source.replace(old, new)
    if formula_blocks(source) != formulas:
        raise ValueError(f"{case.name}: mutation changed a lemma formula")
    if case.name == "pair_comparison_bypassed":
        check_pair_comparison_mutant(source)
    if case.name == "destructive_ignores_frozen" and (
        not {"Destructive_New_Client", "Destructive_New_Client_Bypass"} <= rule_names(source)
        or source.count("--[ Destructive(s,client,seq,digest) ]->") != 2
    ):
        raise ValueError("destructive negative control dropped the legitimate producer")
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
    parser.add_argument("--check", action="store_true", help="validate projection and mutation edits only")
    parser.add_argument("--projected", action="store_true",
                        help="diagnostic 3-model projection; always partial until full original proof review")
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
    if len({case.name for case in CASES}) != 25 or len(CASES) != 25:
        raise ValueError("mutation inventory changed")
    if any(case.lemma in REACHABLE_LEMMAS for case in CASES):
        raise ValueError("negative mutation must target an all-traces lemma")
    original_mutants = [(case, mutant(sources[case.model], case)) for case in CASES]
    projected = projection_checks(sources)
    projected_mutants = [
        (case, mutant(projected[next(name for name, model in projected.items()
                                     if case.lemma in lemma_names(model))], case))
        for case in CASES
    ]
    if len(projected_mutants) != len(original_mutants):
        raise ValueError("projection lost a mutation control")
    # Prove the structural guard catches the old absent-producer fixture and
    # an accidental formula edit, rather than relying on a strict warning
    # from the external prover.
    for invalid in (
        Case("pair_comparison_bypassed", BOUND,
             "pairing_accept_requires_comparison_and_matching_sender", (
                 ("--[ UserCompared(sid,src,dst,t) ]->", "--[ UnconfirmedPair(sid,src,dst,t) ]->"),
             )),
        Case("formula_mutation", BOUND, "pairing_accept_once", (
            ("==> #i = #j", "==> #i < #j"),
        )),
    ):
        try:
            mutant(sources[BOUND], invalid)
        except ValueError:
            continue
        raise AssertionError("invalid mutant accepted")
    comparison = next(source for case, source in original_mutants
                      if case.name == "pair_comparison_bypassed")
    wrong_arity = comparison.replace(
        "rule Pair_Compare_Bypass:\n  [ PairSourceReady(sid,src,dst,k,sk,t,code),",
        "rule Pair_Compare_Bypass:\n  [ PairSourceReady(sid,src,dst,k,sk,t),", 1)
    if wrong_arity == comparison:
        raise AssertionError("comparison arity negative control did not mutate")
    try:
        check_pair_comparison_mutant(wrong_arity)
    except ValueError:
        pass
    else:
        raise AssertionError("comparison arity mismatch accepted")
    check_outputs()
    print(f"Prepared {len(sources)} original and {len(projected)} projected models, "
          f"{sum(map(len, REQUIRED_LEMMAS.values()))} original lemmas, {len(original_mutants)} mutation controls; "
          "formula, rule inventory, projection reconstruction, mutation anchors and verdict-parser fixtures passed.",
          flush=True)
    active_sources = projected if args.projected else sources
    mutants = projected_mutants if args.projected else original_mutants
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
        for name, source in active_sources.items():
            path = folder / f"{name}.spthy"
            path.write_text(source)
            for lemma in sorted(lemma_names(source)):
                jobs.append((lemma, path, lemma, "verified"))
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

        if args.log_dir is not None and any((args.log_dir / f"{job[0]}.log").exists() for job in jobs):
            raise ValueError("refusing to overwrite an existing raw proof log; select a fresh log directory")

        def attempt(job: tuple[str, Path, str, str]) -> bool:
            name, path, lemma, expected = job
            log_path = args.log_dir / f"{name}.log" if args.log_dir is not None else None
            actual = run(prover, path, lemma, args.timeout,
                         args.derivation_timeout, log_path)
            print(f"{name}: model_sha256={sha256(path.read_text())} expected={expected} actual={actual}", flush=True)
            return actual == expected

        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            results = list(executor.map(attempt, jobs))
    print(f"Observed {sum(results)}/{len(results)} expected symbolic verdicts.")
    if not all(results):
        print("INCOMPLETE: missing/incorrect verdicts; no model pass.", file=sys.stderr)
        return 1
    if args.only or args.projected:
        print("PARTIAL: diagnostic subset or projected theory only; no full original model pass.", file=sys.stderr)
        return 2
    print("All expected symbolic verdicts observed; independent review still required.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Model verification incomplete: {error}", file=sys.stderr)
        sys.exit(1)
