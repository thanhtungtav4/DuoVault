"""Strict independent pairing protocol projections; no G2 verdict."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
from threading import Lock

from verify_candidate_models import MODELS, lemma_names, run, sha256


@dataclass(frozen=True)
class Control:
    name: str
    lemma: str
    edits: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Module:
    name: str
    lemmas: tuple[str, ...]
    controls: tuple[Control, ...]


def change(name: str, lemma: str, *edits: tuple[str, str]) -> Control:
    return Control(name, lemma, edits)


MODULES = (
    Module("pairing-hybrid-components", (
        "hybrid_agreement_reachable", "hybrid_classical_leak_reachable",
        "hybrid_pq_leak_reachable", "hybrid_one_component_secrecy",
    ), (
        change("hybrid_disagree", "hybrid_agreement_reachable",
               ("psk = h(<'psk',qr,hybrid,oh,ep,ct>) // HYBRID_AGREEMENT",
                "psk = h(<'other-psk',qr,hybrid,oh,ep,ct>) // HYBRID_AGREEMENT")),
        change("hybrid_classical_wrong_identity", "hybrid_classical_leak_reachable",
               ("ClassicalLeak(sid,ep,ct)", "ClassicalLeak(sid,ep,h(ct))")),
        change("hybrid_pq_wrong_identity", "hybrid_pq_leak_reachable",
               ("PQLeak(sid,ep,ct)", "PQLeak(sid,ep,h(ct))")),
        change("hybrid_omit_classical", "hybrid_one_component_secrecy",
               ("h(<'hybrid',dh,~pq>) // HYBRID_SENDER", "h(<'hybrid',~pq>) // HYBRID_SENDER"),
               ("h(<'hybrid',dh,pq>) // HYBRID_RECEIVER", "h(<'hybrid',pq>) // HYBRID_RECEIVER")),
        change("hybrid_omit_pq", "hybrid_one_component_secrecy",
               ("h(<'hybrid',dh,~pq>) // HYBRID_SENDER", "h(<'hybrid',dh>) // HYBRID_SENDER"),
               ("h(<'hybrid',dh,pq>) // HYBRID_RECEIVER", "h(<'hybrid',dh>) // HYBRID_RECEIVER")),
    )),
    Module("pairing-hybrid-key-leak", (
        "hybrid_private_agreement_reachable", "hybrid_classical_private_leak_reachable",
        "hybrid_pq_private_leak_reachable", "hybrid_one_private_component_secrecy",
    ), (
        change("hybrid_private_disagree", "hybrid_private_agreement_reachable",
               ("psk = h(<'psk',qr,hybrid,oh,ep,ct>) // PRIVATE_HYBRID_AGREEMENT",
                "psk = h(<'other-psk',qr,hybrid,oh,ep,ct>) // PRIVATE_HYBRID_AGREEMENT")),
        change("hybrid_private_classical_wrong_identity", "hybrid_classical_private_leak_reachable",
               ("ClassicalPrivateLeak(sid)", "ClassicalPrivateLeak(h(sid))")),
        change("hybrid_private_pq_wrong_identity", "hybrid_pq_private_leak_reachable",
               ("PQPrivateLeak(sid)", "PQPrivateLeak(h(sid))")),
        change("hybrid_private_omit_classical", "hybrid_one_private_component_secrecy",
               ("h(<'hybrid',dh,~pq>) // PRIVATE_HYBRID_SENDER", "h(<'hybrid',~pq>) // PRIVATE_HYBRID_SENDER"),
               ("h(<'hybrid',dh,pq>) // PRIVATE_HYBRID_RECEIVER", "h(<'hybrid',pq>) // PRIVATE_HYBRID_RECEIVER")),
        change("hybrid_private_omit_pq", "hybrid_one_private_component_secrecy",
               ("h(<'hybrid',dh,~pq>) // PRIVATE_HYBRID_SENDER", "h(<'hybrid',dh>) // PRIVATE_HYBRID_SENDER"),
               ("h(<'hybrid',dh,pq>) // PRIVATE_HYBRID_RECEIVER", "h(<'hybrid',dh>) // PRIVATE_HYBRID_RECEIVER")),
    )),
    Module("pairing-qr-factor", (
        "qr_factor_agreement_reachable", "qr_factor_secrecy",
    ), (
        change("qr_factor_disagree", "qr_factor_agreement_reachable",
               ("h(<'psk',qr,hybrid,oh,ep,ct>) // QR_RECEIVER",
                "h(<'different',qr,hybrid,oh,ep,ct>) // QR_RECEIVER")),
        change("qr_factor_salt_omitted", "qr_factor_secrecy",
               ("h(<'psk',qr,hybrid,oh,ep,ct>) // QR_SENDER",
                "h(<'psk',hybrid,oh,ep,ct>) // QR_SENDER"),
               ("h(<'psk',qr,hybrid,oh,ep,ct>) // QR_RECEIVER",
                "h(<'psk',hybrid,oh,ep,ct>) // QR_RECEIVER")),
    )),
    Module("pairing-noise-psk", (
        "noise_honest_complete", "noise_dest_authenticates_initiator",
        "noise_initiator_authenticates_dest", "noise_session_secret",
        "noise_late_lt_reachable", "noise_late_lt_secrecy",
        "noise_receiver_once", "noise_initiator_once",
    ), (
        change("noise_wrong_split_key", "noise_honest_complete",
               ("h(<'transport',psk,er^e,oh,encap,ei,er>) // NOISE_SRC_KDF",
                "h(<'other-transport',psk,er^e,oh,encap,ei,er>) // NOISE_SRC_KDF")),
        change("noise_first_tag_ignored", "noise_dest_authenticates_initiator",
               ("In(<sid,oh,encap,ei,senc(<'empty',oh,encap,ei>,k1)>) ] // NOISE_M1_IN",
                "In(<sid,oh,encap,ei,'empty'>) ] // NOISE_M1_IN")),
        change("noise_reply_plain", "noise_initiator_authenticates_dest",
               ("m2 = senc(<nonce,oh,encap,ei,er>,k)", "m2 = <nonce,oh,encap,ei,er>"),
               ("In(<sid,oh,encap,er,senc(<nonce,oh,encap,ei,er>,k)>) ] // NOISE_M2_IN",
                "In(<sid,oh,encap,er,<nonce,oh,encap,ei,er>>) ] // NOISE_M2_IN")),
        change("noise_public_key_derivation", "noise_session_secret",
               ("h(<'transport',psk,ei^~er,oh,encap,ei,er>) // NOISE_DST_KDF",
                "h(<'transport',oh,encap,ei,er>) // NOISE_DST_KDF"),
               ("h(<'transport',psk,er^e,oh,encap,ei,er>) // NOISE_SRC_KDF",
                "h(<'transport',oh,encap,ei,er>) // NOISE_SRC_KDF")),
        change("noise_wrong_late_leak_identity", "noise_late_lt_reachable",
               ("LongTermLeak(sid) ]", "LongTermLeak(h(sid)) ]")),
        change("noise_session_retained_with_identity", "noise_late_lt_secrecy",
               ("Out(lt) ] // NOISE_LATE_LEAK", "Out(<lt,k>) ] // NOISE_LATE_LEAK")),
        change("noise_offer_cached_replay", "noise_receiver_once",
               ("Out(<sid,oh,encap,er,m2>) ] // NOISE_REPLY_OUT",
                "Out(<sid,oh,encap,er,m2>), ReplayOffer(sid,oh,encap,ei,er,k,t,senc(<'empty',oh,encap,ei>,k1)) ] // NOISE_REPLY_OUT"),
               ("rule Source_Read_Reply:",
                """// Broken receiver keeps a one-use cached accept record. Replayed
// DVP1 is counted as another accept, not an idempotent network retry.
rule Broken_Receiver_Replay:
  [ ReplayOffer(sid,oh,encap,ei,er,k,t,m1), In(<sid,oh,encap,ei,m1>) ]
  --[ DestinationReply(sid,oh,encap,ei,er,k,t) ]-> [ ]

rule Source_Read_Reply:""")),
        change("noise_pending_cached_replay", "noise_initiator_once",
               ("!Finished(sid,lt,k) ] // NOISE_SOURCE_OUT",
                "!Finished(sid,lt,k), ReplayReply(sid,oh,encap,ei,er,k,t,senc(<nonce,oh,encap,ei,er>,k)) ] // NOISE_SOURCE_OUT"),
               ("rule Reveal_Long_Term_After_Session:",
                """// Broken source keeps a one-use cached accept record. Replayed
// DVP2 is accepted twice under the same ephemeral and transcript.
rule Broken_Source_Replay:
  [ ReplayReply(sid,oh,encap,ei,er,k,t,m2), In(<sid,oh,encap,er,m2>) ]
  --[ SourceComplete(sid,oh,encap,ei,er,k,t) ]-> [ ]

rule Reveal_Long_Term_After_Session:""")),
    )),
    Module("pairing-noise-late-psk", (
        "late_psk_joint_disclosure_reachable", "late_psk_ee_secrecy",
    ), (
        change("late_psk_wrong_disclosure_identity", "late_psk_joint_disclosure_reachable",
               ("LateDisclosure(sid)", "LateDisclosure(h(sid))")),
        change("late_psk_omit_ee", "late_psk_ee_secrecy",
               ("h(<'transport',~psk,ei^~er,~offer,~encap,ei,er>) // FS_KDF",
                "h(<'transport',~psk,~offer,~encap,ei,er>) // FS_KDF")),
        change("late_psk_ephemeral_retained", "late_psk_ee_secrecy",
               ("Out(<psk,source_lt,dest_lt>) ] // FS_LEAK",
                "Out(<psk,source_lt,dest_lt,ei>) ] // FS_LEAK")),
    )),
    Module("pairing-sas-consent", (
        "sas_honest_reachable", "sas_copied_qr_unconfirmed_reachable",
        "sas_selected_source_auth", "sas_source_consent_before_send",
        "sas_destination_consent_before_accept", "sas_accept_once",
    ), (
        change("sas_different_display", "sas_honest_reachable",
               ("code = h(<'sas',oh,first,nonce>)\n  in\n  [ SrcPending",
                "code = h(<'wrong-display',oh,first,nonce>)\n  in\n  [ SrcPending")),
        change("sas_wrong_other_channel", "sas_copied_qr_unconfirmed_reachable",
               ("!ChannelFinal(sid,first,other)", "!ChannelFinal(sid,h(first),other)")),
        change("sas_no_comparison_identity", "sas_selected_source_auth",
               (", !ComparisonPermit(sid,selected,code) ] // SAS_CONFIRM_COMPARE",
                " ] // SAS_CONFIRM_COMPARE")),
        change("sas_send_without_comparison", "sas_source_consent_before_send",
               (", !ComparisonPermit(sid,selected,code) ] // SAS_SEND_COMPARE",
                " ] // SAS_SEND_COMPARE")),
        change("sas_no_comparison_consent", "sas_destination_consent_before_accept",
               (", !ComparisonPermit(sid,selected,code) ] // SAS_CONFIRM_COMPARE",
                " ] // SAS_CONFIRM_COMPARE")),
        change("sas_confirm_reused", "sas_accept_once",
               ("Accepted(sid,selected,actual,code) ]-> [ ] // SAS_ONCE",
                "Accepted(sid,selected,actual,code) ]-> [ Incoming(sid,selected,actual,code) ] // SAS_ONCE")),
    )),
    Module("pairing-sas-precommit", (
        "precommit_two_scans", "precommit_one_nonce_for_offer", "precommit_order_before_open",
    ), (
        change("precommit_wrong_open", "precommit_two_scans",
               ("Eq(h(nonce),commitment), // PRECOMMIT_OPEN",
                "Eq(h(h(nonce)),commitment), // PRECOMMIT_OPEN")),
        change("precommit_open_ignored", "precommit_one_nonce_for_offer",
               ("Eq(h(nonce),commitment), // PRECOMMIT_OPEN", "// PRECOMMIT_OPEN removed")),
        change("precommit_first_bypassed", "precommit_order_before_open",
               ("lemma precommit_two_scans: exists-trace",
                """rule Open_Without_First:
  [ !OfferCommit(sid,commitment), Fr(~first), In(nonce) ]
  --[ Eq(h(nonce),commitment), Opened(sid,~first,nonce) ]-> [ ]

lemma precommit_two_scans: exists-trace""")),
    )),
    Module("pairing-offer-signature", ("offer_honest_reachable", "offer_scanned_actual_destination"), (
        change("offer_wrong_hash", "offer_honest_reachable",
               ("Eq(oh,expected), // OFFER_QR_BINDING", "Eq(h(oh),expected), // OFFER_QR_BINDING")),
        change("offer_qr_unbound", "offer_scanned_actual_destination",
               ("Eq(oh,expected), // OFFER_QR_BINDING", "// OFFER_QR_BINDING removed")),
    )),
    Module("pairing-final-signature", (
        "final_signature_reachable", "final_signature_transcript_authentication",
        "final_signature_receive_once",
    ), (
        change("final_terms_wrong", "final_signature_reachable",
               ("Eq(terms_session,transcript), // FINAL_TERMS_SESSION",
                "Eq(<terms_session,'wrong'>,transcript), // FINAL_TERMS_SESSION")),
        change("final_cross_session", "final_signature_transcript_authentication",
               ("signed = <transcript,body> // FINAL_SIGN_TRANSCRIPT",
                "signed = body // FINAL_SIGN_TRANSCRIPT"),
               ("signed = <transcript,body> // FINAL_VERIFY_TRANSCRIPT",
                "signed = body // FINAL_VERIFY_TRANSCRIPT"),
               ("Eq(terms_session,transcript), // FINAL_TERMS_SESSION", "// FINAL_TERMS_SESSION removed")),
        change("final_receive_reused", "final_signature_receive_once",
               ("FinalAccepted(src,transfer,dest,transcript,material) ]-> [ ] // FINAL_ONCE",
                "FinalAccepted(src,transfer,dest,transcript,material) ]-> [ ReceiveOnce(src,transfer,dest,transcript) ] // FINAL_ONCE")),
    )),
)



def edits(source: str, control: Control) -> str:
    result = source
    for before, after in control.edits:
        if result.count(before) != 1:
            raise ValueError(f"nonunique edit {control.name}: {before}")
        result = result.replace(before, after, 1)
    if result == source:
        raise ValueError(f"unchanged mutant: {control.name}")
    return result


def no_trace_verdict(output: str, lemma: str) -> bool:
    """The existing generic runner only recognizes counterexamples to
    all-traces. For an exists-trace negative control, a completed proof of
    no trace is the exact opposite verdict. Never reinterpret a timeout or
    nonzero process result; caller invokes only on exit-0 'incomplete'."""
    if ("/* All wellformedness checks were successful. */" not in output
            or re.search(r"wellformedness checks? failed",output,re.I)):
        return False
    sections=output.split("summary of summaries:")
    if len(sections)!=2:
        return False
    matches=re.findall(
        rf"^\s*{re.escape(lemma)}\s+\((all-traces|exists-trace)\)\s*:\s*(.*?)\s*$",
        sections[1], re.M,
    )
    return (len(matches)==1 and matches[0][0]=="exists-trace"
            and bool(re.fullmatch(r"falsified - no trace found \(\d+ steps?\)",matches[0][1])))


def check_no_trace_parser() -> None:
    good="/* All wellformedness checks were successful. */\nsummary of summaries:\n  sample (exists-trace): falsified - no trace found (1 steps)\n"
    assert no_trace_verdict(good,"sample")
    for bad in (good.replace("no trace found","found trace"),
                good.replace("exists-trace","all-traces"),
                good.replace("All wellformedness checks were successful.","wellformedness checks failed"),
                good+good,good.replace("falsified - no trace found","analysis incomplete"),
                good.replace("summary of summaries:","proof body:"),
                good+"  sample (exists-trace): verified (1 steps)\n"):
        assert not no_trace_verdict(bad,"sample")
    assert not no_trace_verdict(good,"unrelated")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    parser.add_argument("--log-dir", type=Path)
    parser.add_argument("--only", action="append")
    args = parser.parse_args()
    check_no_trace_parser()
    cases: dict[str, tuple[str, str, str]] = {}
    for module in MODULES:
        source = (MODELS / (module.name + ".spthy")).read_text()
        if set(lemma_names(source)) != set(module.lemmas):
            raise ValueError(f"lemma inventory mismatch: {module.name}")
        if set(module.lemmas) != {c.lemma for c in module.controls}:
            raise ValueError(f"missing control: {module.name}")
        if not re.search(r"^lemma\s+\w+\s*:\s*exists-trace",source,re.M):
            raise ValueError(f"no reachability lemma: {module.name}")
        for lemma in module.lemmas:
            cases[lemma] = (source, lemma, "verified")
        for control in module.controls:
            variant = edits(source, control)
            if set(lemma_names(variant)) != set(module.lemmas):
                raise ValueError(f"mutant changes lemma inventory: {control.name}")
            cases[control.name] = (variant,control.lemma,"falsified")
        print(f"{module.name}: {len(module.lemmas)} lemmas, {len(module.controls)} controls; "
              f"sha256={sha256(source)}",flush=True)
    if args.check:
        print("STRUCTURE ONLY; no prover verdict.")
        return 0
    names=args.only or list(cases)
    if not args.log_dir or len(set(names))!=len(names) or not set(names)<=set(cases):
        parser.error("fresh --log-dir and known unique case names required")
    prover=shutil.which("tamarin-prover")
    if not prover:
        parser.error("Tamarin unavailable; no download")
    args.log_dir.mkdir(parents=True,exist_ok=False)
    (args.log_dir/"inventory.json").write_text(json.dumps({
        name: {"lemma":cases[name][1],"expected":cases[name][2],"source_sha256":sha256(cases[name][0])}
        for name in names
    },indent=2))
    lock=Lock()
    def attempt(name: str) -> str:
        theory,lemma,expected=cases[name]
        path=args.log_dir/(name+".spthy")
        path.write_text(theory)
        log=args.log_dir/(name+".log")
        actual=run(prover,path,lemma,120,60,log)
        output=log.read_text()
        if actual=="incomplete" and no_trace_verdict(output,lemma):
            actual="falsified"
        if actual in {"verified","falsified"} and "/* All wellformedness checks were successful. */" not in output:
            actual="incomplete"
        with lock:
            with (args.log_dir/"summary.tsv").open("a") as summary:
                summary.write(f"{name}\t{lemma}\t{expected}\t{actual}\n")
            print(f"{name}: expected={expected} actual={actual}",flush=True)
        return actual
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        actual=list(executor.map(attempt,names))
    good=sum(v==cases[n][2] for n,v in zip(names,actual))
    print(f"PAIRING MODEL ONLY {good}/{len(names)} expected; no G2 claim.",flush=True)
    return 0 if good==len(names) and not args.only else 2 if good==len(names) else 1


if __name__=="__main__":
    raise SystemExit(main())
