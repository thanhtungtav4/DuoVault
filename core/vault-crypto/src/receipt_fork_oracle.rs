//! V7 acceptance oracle, deliberately compiled only with the receipt V2 model.
//! The labels describe the ideal verifier premise, NOT a production token or
//! a new receipt wire format. No store durability is claimed by this model.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Receipt,
    Proposal,
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Conflict,
    IssuanceMismatch,
    Identical,
    ProposalReport,
    Rejected,
}

#[derive(Clone, Copy)]
struct Fact {
    origin: Origin,
    scope_matches: bool,
    sequence_matches: bool,
    historical_key_matches: bool,
    content: u8,
    issuance: u8,
}

// Written as a decision table before the runtime classifier. It consumes the
// *ideal* model facts, not network claims about verification.
fn decision(a: Fact, b: Fact) -> Expected {
    if ![
        a.scope_matches,
        b.scope_matches,
        a.sequence_matches,
        b.sequence_matches,
        a.historical_key_matches,
        b.historical_key_matches,
    ]
    .into_iter()
    .all(|x| x)
    {
        return Expected::Rejected;
    }
    match (a.origin, b.origin) {
        (Origin::Unverified, _) | (_, Origin::Unverified) => Expected::Rejected,
        (Origin::Proposal, _) | (_, Origin::Proposal) => Expected::ProposalReport,
        (Origin::Receipt, Origin::Receipt) => {
            match (a.content == b.content, a.issuance == b.issuance) {
                (false, _) => Expected::Conflict,
                (true, false) => Expected::IssuanceMismatch,
                (true, true) => Expected::Identical,
            }
        }
    }
}

#[test]
fn v7_oracle_complete_gate_table() {
    let origins = [Origin::Receipt, Origin::Proposal, Origin::Unverified];
    let mut histogram = [0; 5];
    for a in origins {
        for b in origins {
            for mask in 0_u8..64 {
                for content in 0..2 {
                    for issuance in 0..2 {
                        let left = Fact {
                            origin: a,
                            scope_matches: mask & 1 != 0,
                            sequence_matches: mask & 2 != 0,
                            historical_key_matches: mask & 4 != 0,
                            content: 0,
                            issuance: 0,
                        };
                        let right = Fact {
                            origin: b,
                            scope_matches: mask & 8 != 0,
                            sequence_matches: mask & 16 != 0,
                            historical_key_matches: mask & 32 != 0,
                            content,
                            issuance,
                        };
                        let result = decision(left, right);
                        assert_eq!(decision(right, left), result);
                        if result == Expected::Conflict {
                            assert_eq!(
                                (mask, a, b, content),
                                (63, Origin::Receipt, Origin::Receipt, 1)
                            );
                        }
                        histogram[result as usize] += 1;
                    }
                }
            }
        }
    }
    // 9 provenance pairs × 64 context match masks × 4 equality combinations.
    assert_eq!(histogram, [2, 1, 1, 12, 2288]);
}

#[test]
fn v7_oracle_receipt_v2_signature_scope_history() {
    let f = Fixture::new();
    let journey = Journey::base(&f);
    let a = journey.last();
    let keys = f.keys();
    let mut b = a.clone();
    assert_eq!(classify_pair(&keys, f.chain, a, &b), ForkVerdict::NotFork);
    b.observed_at += 1;
    resign_v2(&f, &mut b);
    assert_eq!(
        classify_pair(&keys, f.chain, a, &b),
        ForkVerdict::IssuanceMismatch
    );
    b.hashes.2[0] ^= 1;
    resign_v2(&f, &mut b);
    assert_eq!(classify_pair(&keys, f.chain, a, &b), ForkVerdict::Fork);
    assert_eq!(classify_pair(&keys, f.chain, &b, a), ForkVerdict::Fork);
    // Each independently signed context axis, and invalid signature, on either side.
    for axis in 0..5 {
        let mut other = b.clone();
        match axis {
            0 => other.chain.deployment[0] ^= 1,
            1 => other.chain.chain_account[0] ^= 1,
            2 => other.chain.space = ContainerId::new([99; 16]).unwrap(),
            3 => other.kid = 2, // outside its authorized interval
            _ => {}
        }
        resign_v2(&f, &mut other);
        if axis == 4 {
            other.sig[0] ^= 1;
        }
        assert_eq!(
            classify_pair(&keys, f.chain, a, &other),
            ForkVerdict::Invalid,
            "axis {axis}"
        );
        assert_eq!(
            classify_pair(&keys, f.chain, &other, a),
            ForkVerdict::Invalid,
            "axis {axis}"
        );
    }
    assert_eq!(
        classify_pair(&keys, f.chain, &journey.receipts[1], a),
        ForkVerdict::NotFork
    );
    let mut stale = f.keys();
    stale.minimum_list_version += 1;
    assert_eq!(classify_pair(&stale, f.chain, a, &b), ForkVerdict::Invalid);
    let mut compromised = f.keys();
    compromised.keys.get_mut(&1).unwrap().compromised_at_list = Some(2);
    compromised.previously_observed.insert(a.digest(), 1);
    assert_eq!(
        classify_pair(&compromised, f.chain, a, &b),
        ForkVerdict::Invalid
    );
    compromised.previously_observed.insert(b.digest(), 1);
    assert_eq!(
        classify_pair(&compromised, f.chain, a, &b),
        ForkVerdict::Fork
    );
}

#[test]
fn v7_oracle_signed_proposal_is_not_receipt() {
    let f = Fixture::new();
    let journey = Journey::base(&f);
    let bytes = journey.bytes.last().unwrap().as_ref().unwrap();
    let proposal = f.proposal(bytes);
    assert_eq!(proposal.head().scope.id(), f.chain.space);
    let receipt = journey.last();
    // The proposal's real signature is valid, but its transcript is not a
    // server receipt signature, and it cannot serve as conflict evidence.
    let mut not_receipt = receipt.clone();
    let head = Manifest::head_bytes(bytes).unwrap();
    not_receipt.sig.copy_from_slice(&head[head.len() - 64..]);
    assert_eq!(
        classify_pair(&f.keys(), f.chain, receipt, &not_receipt),
        ForkVerdict::Invalid
    );
}

#[derive(Clone, Copy)]
enum Action {
    Freeze,
    Commit,
    Observe,
    Destroy,
    Read,
    Reopen,
}

// Ideal lifecycle state; Reopen must preserve freeze. This is a sequence
// oracle for future store tests, not an implementation of crash persistence.
#[test]
fn v7_oracle_lifecycle_schedules() {
    let actions = [
        Action::Freeze,
        Action::Commit,
        Action::Observe,
        Action::Destroy,
        Action::Read,
        Action::Reopen,
    ];
    let mut frozen_traces = 0;
    for schedule in 0..6_usize.pow(6) {
        for has_anchor in [false, true] {
            let mut n = schedule;
            let mut freeze_at = None;
            for step in 0..6 {
                let action = actions[n % 6];
                n /= 6;
                let active = freeze_at.is_none();
                let allowed = match action {
                    Action::Freeze => {
                        freeze_at.get_or_insert(step);
                        true
                    }
                    Action::Commit | Action::Observe => active,
                    Action::Destroy => active && has_anchor,
                    Action::Read | Action::Reopen => true,
                };
                if freeze_at.is_some_and(|first| first < step) {
                    assert_eq!(
                        allowed,
                        matches!(action, Action::Freeze | Action::Read | Action::Reopen)
                    );
                }
                if matches!(action, Action::Destroy) && !has_anchor {
                    assert!(!allowed);
                }
            }
            frozen_traces += usize::from(freeze_at.is_some());
        }
    }
    assert_eq!(frozen_traces, 2 * (6_usize.pow(6) - 5_usize.pow(6)));
}

// Test-only producer for the real, format-independent classifier. No unchecked
// constructors escape the crate; the existing V2 verifier checks exact bytes.
use crate::receipt_fork::{
    self as gate, Chain, Context, Evidence, Verdict, VerifiedAnchor, VerifiedReceipt,
};

fn model_context(keys: &KeyHistory, receipt: &ReceiptV2) -> Context {
    let chain = Chain::new(
        receipt.chain.deployment,
        receipt.chain.chain_account,
        receipt.chain.space,
    )
    .unwrap();
    Context::new(
        chain,
        receipt.sequence,
        keys.keys[&receipt.kid].public.to_bytes(),
    )
    .unwrap()
}

fn verified_model(
    keys: &KeyHistory,
    chain: ChainIdentity,
    expected: Context,
    receipt: &ReceiptV2,
) -> Result<VerifiedReceipt, AdvanceError> {
    provenance(keys, chain, std::slice::from_ref(receipt))?;
    if model_context(keys, receipt) != expected {
        return Err(Error::ContextMismatch.into());
    }
    Ok(VerifiedReceipt::model_verified(
        expected,
        receipt.committed_hash(),
        receipt.digest(),
        receipt.prior_commit,
        receipt.prior_receipt,
    ))
}

#[test]
fn v7_real_classifier_v2_verified_tokens() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let keys = f.keys();
    let raw = j.last();
    let context = model_context(&keys, raw);
    let a = verified_model(&keys, f.chain, context, raw).unwrap();
    let mut b = raw.clone();
    b.observed_at += 1;
    resign_v2(&f, &mut b);
    let metadata = verified_model(&keys, f.chain, context, &b).unwrap();
    b.hashes.2[0] ^= 1;
    resign_v2(&f, &mut b);
    let conflict = verified_model(&keys, f.chain, context, &b).unwrap();
    let proposal = f.proposal(j.bytes.last().unwrap().as_ref().unwrap());
    let classify = |left, right| gate::classify(context, left, right);
    assert!(matches!(
        classify(Evidence::Receipt(&a), Evidence::Receipt(&a)),
        Verdict::Identical
    ));
    assert!(matches!(
        classify(Evidence::Receipt(&a), Evidence::Receipt(&metadata)),
        Verdict::IssuanceMismatch
    ));
    for (left, right) in [(&a, &conflict), (&conflict, &a)] {
        let Verdict::Conflict(proof) = classify(Evidence::Receipt(left), Evidence::Receipt(right))
        else {
            panic!("real conflict missing");
        };
        assert_eq!(proof.context(), context);
        assert_eq!(proof.contents(), [left.content(), right.content()]);
        assert_eq!(proof.issuances(), [left.issuance(), right.issuance()]);
    }
    for (left, right) in [
        (Evidence::Receipt(&a), Evidence::Proposal(&proposal)),
        (Evidence::Proposal(&proposal), Evidence::Receipt(&conflict)),
        (Evidence::Proposal(&proposal), Evidence::Proposal(&proposal)),
    ] {
        assert!(matches!(classify(left, right), Verdict::ProposalReport));
    }
    for value in [
        Evidence::Receipt(&a),
        Evidence::Proposal(&proposal),
        Evidence::Unverified,
    ] {
        assert!(matches!(
            classify(value, Evidence::Unverified),
            Verdict::Rejected
        ));
        assert!(matches!(
            classify(Evidence::Unverified, value),
            Verdict::Rejected
        ));
    }
    // Valid signatures in other contexts are not valid evidence in this one.
    let mut variants = Vec::new();
    for axis in 0..3 {
        let mut other = b.clone();
        match axis {
            0 => other.chain.deployment[0] ^= 1,
            1 => other.chain.chain_account[0] ^= 1,
            _ => other.chain.space = ContainerId::new([99; 16]).unwrap(),
        }
        resign_v2(&f, &mut other);
        let outside = model_context(&keys, &other);
        assert!(verified_model(&keys, f.chain, context, &other).is_err());
        variants.push(verified_model(&keys, other.chain, outside, &other).unwrap());
    }
    let prior = &j.receipts[1];
    variants.push(verified_model(&keys, f.chain, model_context(&keys, prior), prior).unwrap());
    let mut rotated = f.keys();
    rotated.keys.get_mut(&2).unwrap().first = 1;
    let mut different_key = b.clone();
    different_key.kid = 2;
    resign_v2(&f, &mut different_key);
    variants.push(
        verified_model(
            &rotated,
            f.chain,
            model_context(&rotated, &different_key),
            &different_key,
        )
        .unwrap(),
    );
    for token in &variants {
        assert!(matches!(
            classify(Evidence::Receipt(&a), Evidence::Receipt(token)),
            Verdict::Rejected
        ));
        assert!(matches!(
            classify(Evidence::Receipt(token), Evidence::Receipt(&a)),
            Verdict::Rejected
        ));
    }
    b.sig[0] ^= 1;
    assert!(verified_model(&keys, f.chain, context, &b).is_err());
    let mut compromised = f.keys();
    compromised.keys.get_mut(&1).unwrap().compromised_at_list = Some(2);
    assert!(verified_model(&compromised, f.chain, context, raw).is_err());
    compromised.previously_observed.insert(raw.digest(), 1);
    assert!(verified_model(&compromised, f.chain, context, raw).is_ok());
}

#[test]
fn v7_real_anchor_token_needs_independent_checkpoint() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let registry = j.registry(&keys, &boot);
    let verifier = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    assert!(
        verifier
            .checkpoint(&mut local, &j.steps(), &peer_sign(&f.signing, j.last()))
            .is_err()
    );
    let checkpoint = verifier
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    assert!(checkpoint.anchor().is_some());
    let r = checkpoint.latest();
    let token = VerifiedAnchor::model_checkpoint(
        verified_model(&keys, f.chain, model_context(&keys, r), r).unwrap(),
    );
    assert_eq!(token.receipt().issuance(), j.last().digest());
}

#[test]
fn v7_real_foreign_proposal_never_reports_for_expected_space() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let keys = f.keys();
    let context = model_context(&keys, j.last());
    let a = verified_model(&keys, f.chain, context, j.last()).unwrap();
    let classify = |left, right| gate::classify(context, left, right);
    let mut outside_fixture = Fixture::new();
    outside_fixture.chain.space = ContainerId::new([98; 16]).unwrap();
    let outside_journey = Journey::base(&outside_fixture);
    let foreign_proposal =
        outside_fixture.proposal(outside_journey.bytes.last().unwrap().as_ref().unwrap());
    assert!(matches!(
        classify(Evidence::Proposal(&foreign_proposal), Evidence::Receipt(&a)),
        Verdict::Rejected
    ));
    assert!(matches!(
        classify(Evidence::Receipt(&a), Evidence::Proposal(&foreign_proposal)),
        Verdict::Rejected
    ));
}

#[test]
fn v7_real_token_producer_rejects_wrong_expected_history() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let keys = f.keys();
    let receipt = j.last();
    let correct = model_context(&keys, receipt);
    assert!(verified_model(&keys, f.chain, correct, receipt).is_ok());
    let different_scope =
        Chain::new([99; 16], correct.chain().account(), correct.chain().space()).unwrap();
    for expected in [
        Context::new(different_scope, correct.sequence(), correct.key()).unwrap(),
        Context::new(correct.chain(), correct.sequence() + 1, correct.key()).unwrap(),
        Context::new(
            correct.chain(),
            correct.sequence(),
            keys.keys[&2].public.to_bytes(),
        )
        .unwrap(),
    ] {
        assert!(verified_model(&keys, f.chain, expected, receipt).is_err());
    }
}
