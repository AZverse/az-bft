use super::*;
use crate::tail_evidence::{TailEvidence, TailKnowledge, TailObservation, TipRef};

mod nec;

#[test]
fn tail_recovery_hydrates_nonconsecutive_original_only_with_its_verified_previous_tc() {
    let f = Fixture::new();
    let start = |i| {
        let mut c = f.core(i, GENESIS, 0, &f.set);
        for t in [
            f.report(0, QuorumCert::genesis()),
            f.report(1, f.qc.clone()),
            f.report(2, QuorumCert::genesis()),
        ] {
            c.handle(Event::RemoteTimeout(t), 2);
        }
        assert_eq!(c.round(), Round(5));
        c
    };
    let mut collector = start(3);
    let block = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(5),
        parent_qc: f.qc.clone(),
        payload_hash: Hash([95; 32]),
        author: f.set.leader(Round(5)),
        reconfig: None,
    };
    let author = f.keys.iter().find(|k| k.node_id() == block.author).unwrap();
    let sign = |inner: Proposal| Signed {
        sig: author.sign(Domain::Proposal, &borsh::to_vec(&inner).unwrap()),
        inner,
    };
    let proposal = sign(Proposal {
        block,
        last_round_tc: collector.high_tc.clone(),
    });
    let mut votes = Vec::new();
    let mut attachments = Vec::new();
    for i in 0..3 {
        let mut c = start(i);
        let vote = c
            .handle(Event::Proposal(proposal.clone()), 2)
            .into_iter()
            .find_map(|cmd| match cmd {
                Command::Send(_, ConsensusMessage::Vote(v)) => Some(v),
                _ => None,
            })
            .unwrap();
        votes.push(vote);
        let timeout = c
            .handle(Event::LocalTimeout(Round(5)), 2)
            .into_iter()
            .find_map(|cmd| match cmd {
                Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
                _ => None,
            })
            .unwrap();
        attachments.push(c.local_tail_observation(&timeout).unwrap());
        collector.handle(Event::RemoteTimeout(timeout), 2);
    }
    let tc = collector.high_tc.as_ref().unwrap();
    assert_eq!(tc.round, Round(5));
    let side = collector.collect_tail_evidence(tc, &attachments).unwrap();
    assert!(collector.authentic_reported_proposal(tc, &side, &proposal, &votes[0]));
    let mut altered = proposal.inner.clone();
    let TimeoutProof::Statements { aggregate, .. } =
        &mut altered.last_round_tc.as_mut().unwrap().agg
    else {
        unreachable!()
    };
    aggregate.agg_sig[0] ^= 1;
    let resigned = sign(altered);
    assert_eq!(resigned.inner.block.id(), proposal.inner.block.id());
    assert!(
        !collector.authentic_reported_proposal(tc, &side, &resigned, &votes[0]),
        "an original author cannot replace the independently checked prior TC"
    );
    let mut no_parent = ConsensusCore::with_signer_restored_scheme(
        0,
        f.set.clone(),
        300,
        Box::new(f.keys[3].clone()),
        None,
        vec![],
        AggScheme::Bls,
    );
    no_parent.enable_bls_timeout_statements(GENESIS);
    assert!(
        no_parent.inspect_tail_evidence(tc, &side).is_none(),
        "cannot assign a QC to an epoch from the same public keys alone"
    );
}

struct Case {
    tc: TimeoutCert,
    signed_timeouts: Vec<Signed<Timeout>>,
    reports: Vec<TailObservation>,
    votes: Vec<(Signed<Proposal>, Signed<Vote>)>,
}

fn run(f: &Fixture, payloads: [Option<u8>; 3]) -> Case {
    let mut collector = f.core(3, GENESIS, 0, &f.set);
    let mut reports = Vec::new();
    let mut votes = Vec::new();
    let mut signed_timeouts = Vec::new();
    for (i, payload) in payloads.iter().enumerate() {
        let mut voter = f.core(i, GENESIS, 0, &f.set);
        if let Some(p) = *payload {
            let mut block = f.parent.clone();
            block.payload_hash = Hash([p; 32]);
            let author = f.keys.iter().find(|k| k.node_id() == block.author).unwrap();
            let proposal = Proposal {
                block,
                last_round_tc: None,
            };
            let signed = Signed {
                sig: author.sign(Domain::Proposal, &borsh::to_vec(&proposal).unwrap()),
                inner: proposal,
            };
            let vote = voter
                .handle(Event::Proposal(signed.clone()), 1)
                .into_iter()
                .find_map(|cmd| match cmd {
                    Command::Send(_, ConsensusMessage::Vote(v)) => Some(v),
                    _ => None,
                })
                .expect("real original round vote");
            assert_eq!(vote.inner.block_id, signed.inner.block.id());
            assert_eq!(vote.inner.voter, f.keys[i].node_id());
            assert_eq!(
                vote.sig,
                f.keys[i].sign_bls_vote(&vote_digest(&vote.inner.block_id, Round(1)).0)
            );
            votes.push((signed, vote));
        }
        let report = voter
            .handle(Event::LocalTimeout(Round(1)), 1)
            .into_iter()
            .find_map(|c| match c {
                Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
                _ => None,
            })
            .expect("local timeout");
        assert!(collector.authentic_timeout(&report.inner, &report.sig));
        assert_eq!(report.inner.high_qc, QuorumCert::genesis());
        reports.push(
            voter
                .local_tail_observation(&report)
                .expect("after real timeout"),
        );
        signed_timeouts.push(report.clone());
        collector.handle(Event::RemoteTimeout(report), 1);
    }
    let tc = collector.high_tc.clone().expect("3-of-4 TC");
    assert!(collector.accepts_timeout_cert(&tc));
    Case {
        tc,
        signed_timeouts,
        reports,
        votes,
    }
}

#[test]
fn tail_recovery_timeout_distinguishes_quorum_endorsement_from_no_endorsement() {
    let f = Fixture::new();
    let peer = f.core(3, GENESIS, 0, &f.set);
    let a = run(&f, [Some(11); 3]);
    let b = run(&f, [None; 3]);
    assert_eq!(
        a.signed_timeouts, b.signed_timeouts,
        "the old timeout alone cannot distinguish"
    );
    assert_eq!(a.tc, b.tc);
    let with = peer.collect_tail_evidence(&a.tc, &a.reports).unwrap();
    let without = peer.collect_tail_evidence(&b.tc, &b.reports).unwrap();
    assert_ne!(
        borsh::to_vec(&with).unwrap(),
        borsh::to_vec(&without).unwrap()
    );
    assert_eq!(
        peer.inspect_tail_evidence(&b.tc, &without),
        Some(TailKnowledge::NoPositiveAboveQc)
    );
    assert_eq!(
        peer.inspect_tail_evidence(&a.tc, &with),
        Some(TailKnowledge::Fetch(TipRef {
            view: Round(1),
            id: f.parent.id()
        }))
    );
    assert!(a
        .votes
        .iter()
        .all(|(p, v)| peer.authentic_reported_proposal(&a.tc, &with, p, v)));
    assert!(!peer.authentic_reported_proposal(&b.tc, &without, &a.votes[0].0, &a.votes[0].1));
    assert!(
        peer.local_tail_observation(&a.signed_timeouts[0]).is_none(),
        "not the local voter/timer"
    );
}

#[test]
fn tail_recovery_binds_reporters_and_rejects_ambiguous_tip_or_invalid_hydration() {
    let f = Fixture::new();
    let peer = f.core(3, GENESIS, 0, &f.set);
    let c = run(&f, [Some(11), None, Some(11)]);
    let proof = peer.collect_tail_evidence(&c.tc, &c.reports).unwrap();
    let mut reversed = c.reports.clone();
    reversed.reverse();
    assert_eq!(peer.collect_tail_evidence(&c.tc, &reversed).unwrap(), proof);
    let (p, v) = &c.votes[0];
    assert!(peer.authentic_reported_proposal(&c.tc, &proof, p, v));
    let mut missing = proof.clone();
    missing.tips.clear();
    assert!(peer.inspect_tail_evidence(&c.tc, &missing).is_none());
    let wrong_slots = TailEvidence {
        tips: {
            let mut t = proof.tips.clone();
            let a = t.iter().position(Option::is_none).unwrap();
            let b = t.iter().position(Option::is_some).unwrap();
            t.swap(a, b);
            t
        },
        ..proof.clone()
    };
    assert!(peer.inspect_tail_evidence(&c.tc, &wrong_slots).is_none());
    let mut bad = c.reports.clone();
    bad[1] = bad[0].clone();
    assert!(peer.collect_tail_evidence(&c.tc, &bad).is_none());
    assert!(peer.collect_tail_evidence(&c.tc, &c.reports[..2]).is_none());
    let prior = f.core(3, GENESIS, 1, &f.set);
    assert!(prior.inspect_tail_evidence(&c.tc, &proof).is_none());
    let foreign = f.core(3, Hash([92; 32]), 0, &f.set);
    assert!(foreign.inspect_tail_evidence(&c.tc, &proof).is_none());
    let mut changed = f.set.members().to_vec();
    changed[0].stake += 1;
    assert!(f
        .core(3, GENESIS, 0, &ValidatorSet::new_members(changed))
        .inspect_tail_evidence(&c.tc, &proof)
        .is_none());
    let mut unsigned = p.clone();
    unsigned.sig.clear();
    assert!(!peer.authentic_reported_proposal(&c.tc, &proof, &unsigned, v));
    let mut wrong_vote = v.clone();
    wrong_vote.sig.clear();
    assert!(!peer.authentic_reported_proposal(&c.tc, &proof, p, &wrong_vote));
    wrong_vote.sig = f.keys[3].sign_bls_vote(&vote_digest(&v.inner.block_id, v.inner.round).0);
    assert!(
        !peer.authentic_reported_proposal(&c.tc, &proof, p, &wrong_vote),
        "the vote must be from its exact reporter"
    );
    let mut relabelled = p.clone();
    relabelled.inner.block.round = Round(2);
    assert!(!peer.authentic_reported_proposal(&c.tc, &proof, &relabelled, v));
    let mut wrong_qc = c.tc.clone();
    wrong_qc.high_qc = f.qc.clone();
    assert!(peer.inspect_tail_evidence(&wrong_qc, &proof).is_none());
    let split = run(&f, [Some(11), Some(22), None]);
    let conflicting = peer
        .collect_tail_evidence(&split.tc, &split.reports)
        .unwrap();
    assert_eq!(
        peer.inspect_tail_evidence(&split.tc, &conflicting),
        Some(TailKnowledge::ConflictingAtHighestView(Round(1)))
    );
    assert!(!peer.authentic_reported_proposal(
        &split.tc,
        &conflicting,
        &split.votes[0].0,
        &split.votes[0].1
    ));
}

#[test]
fn tail_recovery_timeout_fence_proves_only_the_observed_interval_not_a_historical_negative() {
    use crate::{endorsement::VoteKnowledge, SafetySnapshot};
    use azbft_safety::SafetyRules;
    let f = Fixture::new();
    let mut held = f.parent.clone();
    let voter = f.keys[0].node_id();
    let mut fence = SafetyRules::default();
    held.round = Round(2);
    assert!(fence.make_vote(&held, voter).is_some());
    let before = fence.last_voted_round;
    fence.mark_timeout(Round(5));
    assert_eq!((before, fence.last_voted_round), (Round(2), Round(5)));
    for r in 2..=5 {
        held.round = Round(r);
        assert!(fence.make_vote(&held, voter).is_none());
    }
    held.round = Round(6);
    assert!(
        fence.make_vote(&held, voter).is_some(),
        "closing a range does not close future views"
    );
    let (p, v) = run(&f, [Some(11); 3]).votes.remove(0);
    let mut snapshots = Vec::new();
    for did_vote in [true, false] {
        let mut c = f.core(0, GENESIS, 0, &f.set);
        if did_vote {
            assert!(c.handle(Event::Proposal(p.clone()), 1).iter().any(
                |cmd| matches!(cmd,Command::Send(_,ConsensusMessage::Vote(voted)) if voted==&v)
            ));
        }
        c.handle(Event::LocalTimeout(Round(1)), 1);
        let snap = c.safety_snapshot();
        assert_eq!(snap.last_voted_round, Round(1));
        snapshots.push(borsh::to_vec(&snap).unwrap());
    }
    assert_eq!(
        snapshots[0], snapshots[1],
        "old watermark bytes lose the distinction"
    );
    let legacy: SafetySnapshot = borsh::from_slice(&snapshots[0]).unwrap();
    let mut cold = ConsensusCore::with_signer_restored_scheme(
        0,
        f.set.clone(),
        300,
        Box::new(f.keys[0].clone()),
        Some((legacy.last_voted_round, legacy.preferred_round)),
        vec![],
        AggScheme::Bls,
    );
    cold.enable_bls_timeout_statements(GENESIS);
    cold.restore_endorsements(&legacy);
    assert_eq!(cold.local_vote_at(0, Round(1)), VoteKnowledge::Unknown);
    assert!(!cold
        .handle(Event::Proposal(p), 1)
        .iter()
        .any(|cmd| matches!(cmd, Command::Send(_, ConsensusMessage::Vote(_)))));
}
