//! Proposal validity (P1–P4), the vote rule (V1–V5), the no-endorsement rule,
//! the certifying-round commit rule and its certificates, one at a time.

use super::*;

/// A wall clock at which a fresh round-3 block of the fixture is on time.
const NOW: LogicalTime = 25_000;

/// B1 (round 1, on genesis) certified by QC1; B2 (round 2, on QC1), voted but
/// not certified; a TC for round 2 whose highest extension is the tip B2.
struct Fixture {
    kps: Vec<Kp>,
    vset: ValidatorSet,
    b1: Block,
    qc1: QuorumCert,
    b2: Block,
    tip2: Tip,
    tc2: TimeoutCert,
}

fn block(vset: &ValidatorSet, round: u64, height: u64, parent_qc: QuorumCert, tag: &[u8]) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height * 10_000,
        epoch: 0,
        round: Round(round),
        parent_qc,
        payload_hash: blake3_id(&tag.to_vec()),
        author: vset.leader(Round(round)),
        reconfig: None,
    }
}

fn tip_of(kps: &[Kp], block: Block, fresh: Option<FreshCert>) -> Tip {
    let author_sig = kp_of(kps, block.author).sign(
        Domain::Tip,
        &tip_signing_bytes(&CHAIN, block.epoch, &block.id()),
    );
    Tip {
        block,
        author_sig,
        fresh: fresh.map(Box::new),
    }
}

/// A TC for `round` from the first three validators, validator `i`
/// reporting `reports[i]`.
fn tc_of(kps: &[Kp], vset: &ValidatorSet, round: u64, reports: &[HighExtend]) -> TimeoutCert {
    let entries: Vec<(NodeId, TimeoutInfo, Vec<u8>)> = kps
        .iter()
        .zip(reports)
        .map(|(k, he)| {
            let rank = he.rank();
            let info = TimeoutInfo {
                epoch: 0,
                round: Round(round),
                high_qc_round: rank.qc_round(),
                high_tip_round: rank.tip_round(),
            };
            (
                k.node_id(),
                info,
                k.sign(Domain::Timeout, &timeout_digest(&CHAIN, &info).0),
            )
        })
        .collect();
    let high_extend = reports.iter().max_by_key(|he| he.rank()).unwrap().clone();
    aggregate_timeout_cert(vset, 0, Round(round), &entries, high_extend).expect("tc")
}

fn fixture() -> Fixture {
    let (kps, vset) = validators();
    let b1 = block(&vset, 1, 1, QuorumCert::genesis(), b"b1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let b2 = block(&vset, 2, 2, qc1.clone(), b"b2");
    let tip2 = tip_of(&kps, b2.clone(), None);
    let tc2 = tc_of(
        &kps,
        &vset,
        2,
        &[
            HighExtend::Tip(Box::new(tip2.clone())),
            HighExtend::Tip(Box::new(tip2.clone())),
            HighExtend::Qc(qc1.clone()),
        ],
    );
    assert_eq!(tc2.high_tip().map(Tip::id), Some(b2.id()));
    Fixture {
        kps,
        vset,
        b1,
        qc1,
        b2,
        tip2,
        tc2,
    }
}

impl Fixture {
    /// A replica (not the leader of round 3) holding B1 and B2 in round 2.
    fn replica(&self) -> ConsensusCore {
        let me = (0..4)
            .find(|i| {
                let id = self.kps[*i].node_id();
                id != self.vset.leader(Round(3)) && id != self.vset.leader(Round(4))
            })
            .unwrap();
        self.replica_as(me)
    }

    fn replica_as(&self, me: usize) -> ConsensusCore {
        let mut core = core_as(&self.vset, me);
        core.restore_uncommitted_block(&self.b1).unwrap();
        core.restore_uncommitted_block(&self.b2).unwrap();
        let mut out = Vec::new();
        assert!(core.process_qc(&self.qc1, &mut out));
        assert_eq!(core.round(), Round(2));
        core
    }

    fn leader(&self, round: u64) -> &Kp {
        kp_of(&self.kps, self.vset.leader(Round(round)))
    }

    /// A proposal for `round` re-proposing `tip` under `tc`, signed by `signer`.
    fn reproposal(&self, round: u64, tip: &Tip, tc: &TimeoutCert, signer: &Kp) -> Signed<Proposal> {
        let prop = Proposal {
            epoch: 0,
            round: Round(round),
            tip: tip.clone(),
            last_round_tc: Some(Box::new(tc.clone())),
        };
        let sig = signer.sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
        Signed { inner: prop, sig }
    }

    /// A fresh round-3 block on `parent_qc` with `fresh`, under `tc`.
    fn fresh3(
        &self,
        parent_qc: QuorumCert,
        height: u64,
        fresh: Option<FreshCert>,
        tc: Option<TimeoutCert>,
    ) -> (Block, Signed<Proposal>) {
        let b = block(&self.vset, 3, height, parent_qc, b"fresh3");
        let tip = tip_of(&self.kps, b.clone(), fresh);
        let prop = Proposal {
            epoch: 0,
            round: Round(3),
            tip,
            last_round_tc: tc.map(Box::new),
        };
        let sig = self
            .leader(3)
            .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
        (b, Signed { inner: prop, sig })
    }

    fn nec(&self, round: u64, tip_qc_round: u64) -> NoEndorsementCert {
        let msg = NoEndorsement {
            epoch: 0,
            round: Round(round),
            tip_qc_round: Round(tip_qc_round),
        };
        let digest = no_endorsement_digest(&CHAIN, &msg);
        let sigs: Vec<(NodeId, Vec<u8>)> = self
            .kps
            .iter()
            .take(3)
            .map(|k| (k.node_id(), k.sign(Domain::NoEndorsement, &digest.0)))
            .collect();
        NoEndorsementCert {
            msg,
            agg: agg_of(&self.vset, &sigs),
        }
    }

    fn round_recovery(&self, round: u64, tc: &TimeoutCert, signer: &Kp) -> Signed<RoundRecovery> {
        let request = RoundRecovery {
            epoch: 0,
            round: Round(round),
            tc: tc.clone(),
        };
        let sig = signer.sign(
            Domain::RoundRecovery,
            &round_recovery_signing_bytes(&CHAIN, &request),
        );
        Signed {
            inner: request,
            sig,
        }
    }
}

fn vote_round(out: &[Command], block: &Block) -> Option<Round> {
    out.iter().find_map(|c| match c {
        Command::Send(_, ConsensusMessage::Vote(v)) if v.inner.block_id == block.id() => {
            Some(v.inner.round)
        }
        _ => None,
    })
}

fn no_endorsements(out: &[Command]) -> Vec<NoEndorsement> {
    out.iter()
        .filter_map(|c| match c {
            Command::Send(_, ConsensusMessage::NoEndorsement(n)) => Some(n.inner.msg),
            _ => None,
        })
        .collect()
}

// ---- P1–P4 and the re-proposal vote ----

#[test]
fn a_reproposal_of_the_tc_tip_is_voted_in_the_proposal_round() {
    let f = fixture();
    let mut replica = f.replica();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        Some(Round(3)),
        "voted at the proposal round"
    );
    assert_eq!(
        replica.round(),
        Round(3),
        "the TC moved the replica to round 3"
    );
    assert_eq!(replica.high_tip().map(Tip::id), Some(f.b2.id()));
    // The vote goes to this round's proposer and to the next leader.
    let targets = vote_targets(&out);
    assert!(targets.contains(&f.vset.leader(Round(3))));
    // A second delivery is not voted twice (V1).
    let again = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&again, &f.b2), None);
}

#[test]
fn p1_a_reproposal_signed_by_another_member_is_refused() {
    let f = fixture();
    let mut replica = f.replica();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(4))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b2), None);
}

#[test]
fn p2_a_tip_with_a_forged_author_signature_or_above_its_round_is_refused() {
    let f = fixture();
    let mut forged = f.tip2.clone();
    forged.author_sig = f
        .leader(3)
        .sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 0, &f.b2.id()));
    let mut replica = f.replica();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &forged, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b2), None, "forged tip signature");
    // A proposal round below the tip's own round.
    let mut replica = f.replica();
    let prop = Proposal {
        epoch: 0,
        round: Round(1),
        tip: f.tip2.clone(),
        last_round_tc: None,
    };
    let sig = f
        .leader(1)
        .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
    let out = replica.handle(Event::Proposal(Signed { inner: prop, sig }), NOW);
    assert_eq!(vote_round(&out, &f.b2), None, "round below the tip");
}

#[test]
fn p4_a_reproposal_must_be_the_tc_tip_unchanged() {
    let f = fixture();
    // B2 with another payload, properly signed by its author: another block.
    let mut other = f.b2.clone();
    other.payload_hash = blake3_id(&b"other".to_vec());
    let other_tip = tip_of(&f.kps, other.clone(), None);
    let mut replica = f.replica();
    replica.restore_uncommitted_block(&other).unwrap();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &other_tip, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &other), None, "not the TC's tip");
    // A re-proposal under a TC whose highest extension is a QC.
    let qc_tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let mut replica = f.replica();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &qc_tc, f.leader(3))),
        NOW,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        None,
        "a QC-TC justifies fresh blocks only"
    );
    // A re-proposal without any TC.
    let mut replica = f.replica();
    let prop = Proposal {
        epoch: 0,
        round: Round(3),
        tip: f.tip2.clone(),
        last_round_tc: None,
    };
    let sig = f
        .leader(3)
        .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
    let out = replica.handle(Event::Proposal(Signed { inner: prop, sig }), NOW);
    assert_eq!(vote_round(&out, &f.b2), None, "no TC");
}

#[test]
fn p4_a_fresh_block_past_a_tip_needs_an_nec_on_the_tips_parent_qc() {
    let f = fixture();
    // Without any certificate.
    let (b, p) = f.fresh3(f.qc1.clone(), 2, None, Some(f.tc2.clone()));
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None, "no NEC");
    // With an NEC for (3, 1): voted.
    let nec = f.nec(3, 1);
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::Nec(nec)),
        Some(f.tc2.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        Some(Round(3)),
        "NEC on the tip's parent QC"
    );
    // With an NEC for another parent round.
    let (b, p) = f.fresh3(
        QuorumCert::genesis(),
        1,
        Some(FreshCert::Nec(f.nec(3, 0))),
        Some(f.tc2.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None, "not on the tip's parent QC");
    // With an NEC whose tip-QC round does not match its own parent.
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::Nec(f.nec(3, 0))),
        Some(f.tc2.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None, "NEC for another QC round");
    // An NEC without the TC.
    let (b, p) = f.fresh3(f.qc1.clone(), 2, Some(FreshCert::Nec(f.nec(3, 1))), None);
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None, "the TC is required");
}

/// The fresh block must extend the tip's parent QC itself: the same parent
/// block certified in another round (as a re-proposal is) does not qualify,
/// even with an NEC naming that round.
#[test]
fn p4_a_fresh_block_past_a_tip_must_extend_the_tips_parent_qc_round() {
    let f = fixture();
    // A round-4 TC whose highest report is the tip B2, on QC(B1, round 1).
    let tc4 = tc_of(
        &f.kps,
        &f.vset,
        4,
        &[
            HighExtend::Tip(Box::new(f.tip2.clone())),
            HighExtend::Tip(Box::new(f.tip2.clone())),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    assert_eq!(tc4.high_tip().map(Tip::id), Some(f.b2.id()));
    let fresh5 = |parent_qc: QuorumCert, nec_round: u64| {
        let b = block(&f.vset, 5, 2, parent_qc, b"fresh5");
        let tip = tip_of(&f.kps, b.clone(), Some(FreshCert::Nec(f.nec(5, nec_round))));
        let prop = Proposal {
            epoch: 0,
            round: Round(5),
            tip,
            last_round_tc: Some(Box::new(tc4.clone())),
        };
        let sig = f
            .leader(5)
            .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
        (b, Signed { inner: prop, sig })
    };
    let replica = || {
        let me = (0..4)
            .find(|i| f.kps[*i].node_id() != f.vset.leader(Round(5)))
            .unwrap();
        f.replica_as(me)
    };
    // Control: on the tip's parent QC, with its NEC.
    let (b, p) = fresh5(f.qc1.clone(), 1);
    let out = replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        Some(Round(5)),
        "on the tip's parent QC"
    );
    // B1 certified again in round 3, with an NEC for that round.
    let (b, p) = fresh5(qc_over(f.b1.id(), Round(3), &f.kps), 3);
    let out = replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        None,
        "the tip's parent block under another QC round"
    );
}

#[test]
fn p4_a_fresh_block_after_a_qc_tc_needs_its_no_tip_certificate() {
    let f = fixture();
    let qc_tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(QuorumCert::genesis()),
        ],
    );
    let no_tip = qc_tc.to_no_tip().unwrap();
    let (b, p) = f.fresh3(f.qc1.clone(), 2, None, Some(qc_tc.clone()));
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        None,
        "a non-consecutive tip carries its certificate"
    );
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::NoTip(no_tip)),
        Some(qc_tc.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), Some(Round(3)));
    // On another QC than the TC's.
    let (b, p) = f.fresh3(QuorumCert::genesis(), 1, None, Some(qc_tc));
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None);
}

// ---- V1–V5 ----

#[test]
fn v1_a_reproposal_for_a_past_round_is_not_voted() {
    let f = fixture();
    let mut replica = f.replica();
    // The replica already reached round 4.
    let tc3 = tc_of(
        &f.kps,
        &f.vset,
        3,
        &[
            HighExtend::Tip(Box::new(f.tip2.clone())),
            HighExtend::Tip(Box::new(f.tip2.clone())),
            HighExtend::Tip(Box::new(f.tip2.clone())),
        ],
    );
    let mut out = Vec::new();
    replica.process_tc(&tc3, &mut out);
    assert_eq!(replica.round(), Round(4));
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b2), None);
}

#[test]
fn v2_after_a_no_endorsement_only_proposals_naming_that_tip_are_voted() {
    let f = fixture();
    // An equivocated sibling of B2 at round 2 (same rank).
    let mut sibling = f.b2.clone();
    sibling.payload_hash = blake3_id(&b"sibling".to_vec());
    let sibling_tip = tip_of(&f.kps, sibling.clone(), None);
    let tc_sibling = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Tip(Box::new(sibling_tip.clone())),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let ne_replica = || {
        let mut replica = f.replica();
        let mut out = Vec::new();
        replica.process_tc(&f.tc2, &mut out);
        replica.safety.mark_no_endorse(Round(3), f.b2.id());
        replica.restore_uncommitted_block(&sibling).unwrap();
        replica
    };
    let out = ne_replica().handle(
        Event::Proposal(f.reproposal(3, &sibling_tip, &tc_sibling, f.leader(3))),
        NOW,
    );
    assert_eq!(
        vote_round(&out, &sibling),
        None,
        "another tip after a no-endorsement"
    );
    let out = ne_replica().handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        Some(Round(3)),
        "the no-endorsed tip itself"
    );
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::Nec(f.nec(3, 1))),
        Some(f.tc2.clone()),
    );
    let out = ne_replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        Some(Round(3)),
        "a fresh block with its NEC"
    );
}

#[test]
fn v3_a_reproposal_keeps_its_timestamp_without_the_past_drift_bound() {
    let f = fixture();
    let late = f.b2.timestamp_ms + MAX_PAST_DRIFT_MS + 300_000;
    let out = f.replica().handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        late,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        Some(Round(3)),
        "an old re-proposal is voted"
    );
    // A fresh block with the same old timestamp is not.
    let nec = f.nec(3, 1);
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::Nec(nec)),
        Some(f.tc2.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), late);
    assert_eq!(vote_round(&out, &b), None, "a fresh block must be on time");
    // The future bound still holds for a re-proposal.
    let out = f.replica().handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        f.b2.timestamp_ms - MAX_FUTURE_DRIFT_MS - 1,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        None,
        "a re-proposal from the future"
    );
}

#[test]
fn v3_a_skewed_voter_holds_a_reproposal_to_the_future_bound_to_the_millisecond() {
    // After the view change of round 2, B2 is re-proposed with its author's timestamp. A voter
    // whose clock is behind takes it while the timestamp is within 5 s of its clock; a voter far
    // ahead takes it however old it is.
    let f = fixture();
    let reproposal = || f.reproposal(3, &f.tip2, &f.tc2, f.leader(3));
    for (clock, voted) in [
        (f.b2.timestamp_ms - MAX_FUTURE_DRIFT_MS - 1, false),
        (f.b2.timestamp_ms - MAX_FUTURE_DRIFT_MS, true),
        (f.b2.timestamp_ms + MAX_PAST_DRIFT_MS + 1, true),
        (f.b2.timestamp_ms + 24 * 3_600_000, true),
    ] {
        let out = f.replica().handle(Event::Proposal(reproposal()), clock);
        assert_eq!(
            vote_round(&out, &f.b2).is_some(),
            voted,
            "voter clock {clock}"
        );
    }
    // A fresh round-3 block with the same timestamp, by contrast, is held to the past bound.
    let nec = f.nec(3, 1);
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::Nec(nec)),
        Some(f.tc2.clone()),
    );
    assert_eq!(b.timestamp_ms, f.b2.timestamp_ms);
    let out = f.replica().handle(
        Event::Proposal(p.clone()),
        b.timestamp_ms + MAX_PAST_DRIFT_MS,
    );
    assert_eq!(
        vote_round(&out, &b),
        Some(Round(3)),
        "30 s behind is on time"
    );
    let out = f
        .replica()
        .handle(Event::Proposal(p), b.timestamp_ms + MAX_PAST_DRIFT_MS + 1);
    assert_eq!(vote_round(&out, &b), None, "a fresh block past the bound");
}

#[test]
fn v3_a_reproposal_of_a_tip_with_an_unknown_parent_is_not_voted() {
    let f = fixture();
    let mut replica = core_as(&f.vset, 0);
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b2), None);
}

#[test]
fn v4_a_reproposed_tip_must_have_been_authored_by_its_rounds_leader() {
    let f = fixture();
    // A tip of round 2 signed by the round-1 leader: valid statelessly.
    let mut wrong = f.b2.clone();
    wrong.author = f.vset.leader(Round(1));
    let wrong_tip = tip_of(&f.kps, wrong.clone(), None);
    assert!(azbft_crypto::aggregator::verify_tip(&CHAIN, &wrong_tip, &f.vset).is_ok());
    let tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Tip(Box::new(wrong_tip.clone())),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let mut replica = f.replica();
    replica.restore_uncommitted_block(&wrong).unwrap();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &wrong_tip, &tc, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &wrong), None);
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn v5_the_epoch_gate_refuses_an_ordinary_reproposal_past_the_boundary() {
    let f = fixture();
    let next = vset_from(
        f.kps
            .iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let rc = boundary_reconfig(next);
    // The boundary is certified at round 1: round 3 is past its adjacent child.
    let mut gated = f.replica();
    gated.epoch_ending_round = Some(Round(1));
    gated.pending_reconfig = Some(rc.clone());
    let out = gated.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(
        vote_round(&out, &f.b2),
        None,
        "an ordinary block past the boundary"
    );
    // A re-proposal of a block carrying the exact certified transition is voted.
    let mut r2 = f.b2.clone();
    r2.reconfig = Some(rc.clone());
    let r2_tip = tip_of(&f.kps, r2.clone(), None);
    let tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Tip(Box::new(r2_tip.clone())),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let mut gated = f.replica();
    gated.restore_uncommitted_block(&r2).unwrap();
    gated.epoch_ending_round = Some(Round(1));
    gated.pending_reconfig = Some(rc);
    let out = gated.handle(
        Event::Proposal(f.reproposal(3, &r2_tip, &tc, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &r2), Some(Round(3)), "the exact retry");
}

// ---- the no-endorsement rule ----

#[test]
fn a_validator_that_voted_the_tip_sends_no_no_endorsement() {
    let f = fixture();
    let mut voter = f.replica();
    // It voted B2 in round 2.
    let out = voter.handle(
        Event::Proposal(sign_proposal(f.leader(2), &prop_of(f.b2.clone(), None))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b2), Some(Round(2)));
    let out = voter.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    assert!(no_endorsements(&out).is_empty());
    assert_eq!(voter.round(), Round(3), "it still absorbs the TC");
}

#[test]
fn a_validator_that_did_not_vote_the_tip_no_endorses_once_after_persisting() {
    let f = fixture();
    let mut other = f.replica();
    let out = other.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    let nes = no_endorsements(&out);
    assert_eq!(
        nes,
        vec![NoEndorsement {
            epoch: 0,
            round: Round(3),
            tip_qc_round: Round(1),
        }]
    );
    // Persisted first, with the mark.
    let persist_at = out
        .iter()
        .position(|c| matches!(c, Command::Persist(_)))
        .unwrap();
    let send_at = out
        .iter()
        .position(|c| matches!(c, Command::Send(_, ConsensusMessage::NoEndorsement(_))))
        .unwrap();
    assert!(persist_at < send_at);
    let snapshot = persist_snapshot(&out).unwrap();
    assert_eq!(
        snapshot.no_endorse,
        Some(azbft_safety::NoEndorseMark {
            round: Round(3),
            tip_id: f.b2.id()
        })
    );
    // It goes to the leader of round 3.
    assert!(out.iter().any(|c| matches!(c,
        Command::Send(to, ConsensusMessage::NoEndorsement(_)) if *to == f.vset.leader(Round(3)))));
    // Once per round.
    let again = other.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    assert!(no_endorsements(&again).is_empty());
    // Not re-issued after a restart from the persisted mark.
    let me = (0..4).find(|i| f.kps[*i].node_id() == other.me()).unwrap();
    let mut restarted = core_restored(&f.vset, me, Some(snapshot.clone()));
    restarted.restore_uncommitted_block(&f.b1).unwrap();
    restarted.restore_uncommitted_block(&f.b2).unwrap();
    restarted
        .restore_safety_certificates(&snapshot.high_qc, snapshot.high_qc_block.as_ref(), None)
        .unwrap();
    let out = restarted.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    assert!(no_endorsements(&out).is_empty());
}

#[test]
fn no_no_endorsement_after_timing_out_the_round_or_for_a_non_leader() {
    let f = fixture();
    let mut other = f.replica();
    let mut out = Vec::new();
    other.process_tc(&f.tc2, &mut out);
    let _ = other.handle(Event::LocalTimeout(Round(3)), NOW);
    let out = other.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    assert!(no_endorsements(&out).is_empty(), "after a timeout");
    let out = f.replica().handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(4))),
        NOW,
    );
    assert!(no_endorsements(&out).is_empty(), "not the round's leader");
}

/// A validator whose tip has the tip's rank but is another block (an
/// equivocated sibling, or a tip signed by a member that did not lead the
/// round) does not no-endorse it: that tip must not displace its own.
#[test]
fn a_validator_holding_another_tip_of_the_same_rank_does_not_no_endorse() {
    let f = fixture();
    let mut fake = f.b2.clone();
    fake.author = f.vset.leader(Round(1));
    let fake_tip = tip_of(&f.kps, fake, None);
    let tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Tip(Box::new(fake_tip)),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let mut voter = f.replica();
    let _ = voter.handle(
        Event::Proposal(sign_proposal(f.leader(2), &prop_of(f.b2.clone(), None))),
        NOW,
    );
    assert_eq!(voter.high_tip().map(Tip::id), Some(f.b2.id()));
    let out = voter.handle(
        Event::RoundRecovery(f.round_recovery(3, &tc, f.leader(3))),
        NOW,
    );
    assert!(no_endorsements(&out).is_empty());
    // A validator that voted nothing of that rank does.
    let out = f.replica().handle(
        Event::RoundRecovery(f.round_recovery(3, &tc, f.leader(3))),
        NOW,
    );
    assert_eq!(no_endorsements(&out).len(), 1);
}

// ---- the leader ----

#[test]
fn the_leader_reproposes_a_tip_it_holds_and_records_the_round() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = f.replica_as(me);
    let mut out = Vec::new();
    leader.process_tc(&f.tc2, &mut out);
    let proposal = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Proposal(p)) => Some(p.inner.clone()),
            _ => None,
        })
        .expect("a re-proposal");
    assert!(proposal.is_reproposal());
    assert_eq!(proposal.tip, f.tip2);
    assert_eq!(proposal.last_round_tc.as_deref(), Some(&f.tc2));
    assert_eq!(leader.safety.last_proposed_round, Round(3));
    assert!(!out
        .iter()
        .any(|c| matches!(c, Command::CreatePayload { .. })));
    // It does not propose again in that round.
    let mut again = Vec::new();
    leader.propose_in_round(Round(3), &mut again);
    assert!(again.is_empty());
}

#[test]
fn a_verified_retry_replaces_an_unsettled_no_endorsement_once() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = core_as(&f.vset, me);
    leader.restore_uncommitted_block(&f.b1).unwrap();
    let mut out = Vec::new();
    assert!(leader.process_qc(&f.qc1, &mut out));
    leader.process_tc(&f.tc2, &mut out);

    let msg = NoEndorsement {
        epoch: 0,
        round: Round(3),
        tip_qc_round: Round(1),
    };
    let key = (msg.round, msg);
    let vote = |k: &Kp| {
        Event::NoEndorsement(Signed {
            inner: NoEndorsementVote {
                msg,
                sender: k.node_id(),
            },
            sig: k.sign(
                Domain::NoEndorsement,
                &no_endorsement_digest(&CHAIN, &msg).0,
            ),
        })
    };
    // Pre-seed an unsettled entry; the sender's valid retry must still count.
    leader.no_endorsements.insert(
        key,
        vec![crate::state::CollectedSig {
            signer: f.kps[0].node_id(),
            sig: vec![],
            verified: false,
        }],
    );
    // An unrelated signature must not mark the entry verified.
    let mut unrelated = vote(&f.kps[0]);
    if let Event::NoEndorsement(ne) = &mut unrelated {
        ne.sig = f.kps[0].sign(
            Domain::Vote,
            &vote_digest(&CHAIN, 0, &f.b1.id(), Round(1)).0,
        );
    }
    leader.handle(unrelated, NOW);
    assert!(!leader.no_endorsements[&key][0].verified);
    assert!(leader.no_endorsements[&key][0].sig.is_empty());
    for _ in 0..2 {
        leader.handle(vote(&f.kps[0]), NOW);
        let entries = &leader.no_endorsements[&key];
        assert_eq!(entries.len(), 1);
        assert!(entries[0].verified);
    }
    leader.handle(vote(&f.kps[1]), NOW);
    assert!(leader.nec.is_none());
    let out = leader.handle(vote(&f.kps[2]), NOW);
    assert!(out
        .iter()
        .any(|c| matches!(c, Command::CreatePayload { .. })));
    assert_eq!(leader.nec.as_ref().unwrap().msg, msg);
}

#[test]
fn a_leader_without_the_tips_payload_asks_for_no_endorsements_then_proposes_with_the_nec() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = core_as(&f.vset, me);
    leader.restore_uncommitted_block(&f.b1).unwrap();
    let mut out = Vec::new();
    assert!(leader.process_qc(&f.qc1, &mut out));
    let mut out = Vec::new();
    leader.process_tc(&f.tc2, &mut out);
    let recoveries = out
        .iter()
        .filter(|c| matches!(c, Command::Broadcast(ConsensusMessage::RoundRecovery(_))))
        .count();
    assert_eq!(recoveries, 1);
    assert!(!out
        .iter()
        .any(|c| matches!(c, Command::Broadcast(ConsensusMessage::Proposal(_)))));
    // Three no-endorsements form the NEC; the leader then asks for a payload
    // on the tip's parent QC and proposes with the NEC.
    let mut created = None;
    for k in f.kps.iter().take(3) {
        let msg = NoEndorsement {
            epoch: 0,
            round: Round(3),
            tip_qc_round: Round(1),
        };
        let ne = Signed {
            inner: NoEndorsementVote {
                msg,
                sender: k.node_id(),
            },
            sig: k.sign(
                Domain::NoEndorsement,
                &no_endorsement_digest(&CHAIN, &msg).0,
            ),
        };
        let out = leader.handle(Event::NoEndorsement(ne), NOW);
        created = created.or(out.into_iter().find_map(|c| match c {
            Command::CreatePayload { round, parent } => Some((round, parent)),
            _ => None,
        }));
    }
    let (round, parent) = created.expect("a payload request after the NEC");
    assert_eq!((round, &parent), (Round(3), &f.qc1));
    let context = leader.proposal_build_context(round, &parent, NOW).unwrap();
    let out = leader.handle(
        Event::PayloadReady {
            context,
            payload: b"fresh".to_vec(),
        },
        NOW,
    );
    let proposal = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Proposal(p)) => Some(p.inner.clone()),
            _ => None,
        })
        .expect("a fresh proposal");
    assert!(
        matches!(proposal.tip.fresh.as_deref(), Some(FreshCert::Nec(n)) if n.msg.round == Round(3))
    );
    assert_eq!(proposal.last_round_tc.as_deref(), Some(&f.tc2));
    // It verifies at a replica that never voted B2.
    let out = f.replica().handle(
        Event::Proposal(Signed {
            sig: f
                .leader(3)
                .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &proposal)),
            inner: proposal.clone(),
        }),
        NOW,
    );
    assert_eq!(vote_round(&out, &proposal.tip.block), Some(Round(3)));
}

#[test]
fn a_leader_that_receives_the_tips_payload_reproposes_it() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = core_as(&f.vset, me);
    leader.restore_uncommitted_block(&f.b1).unwrap();
    let mut out = Vec::new();
    assert!(leader.process_qc(&f.qc1, &mut out));
    let mut out = Vec::new();
    leader.process_tc(&f.tc2, &mut out);
    assert!(out
        .iter()
        .any(|c| matches!(c, Command::Broadcast(ConsensusMessage::RoundRecovery(_)))));
    let out = leader.handle(Event::PayloadAvailable(f.b2.id()), NOW);
    assert!(out.iter().any(|c| matches!(c,
        Command::Broadcast(ConsensusMessage::Proposal(p)) if p.inner.tip == f.tip2)));
}

/// A tip stamped beyond the future bound of the leader's clock
/// (its author's clock was ahead) is refused by every voter whose clock agrees
/// with the leader's. Re-proposing it wastes the round and every later round
/// whose certificate still names it, until wall-clock time reaches it; the
/// leader asks for no-endorsements instead and proposes a fresh block.
#[test]
fn a_leader_does_not_repropose_a_tip_beyond_its_future_bound() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let early = f.b2.timestamp_ms - MAX_FUTURE_DRIFT_MS - 1;
    let mut leader = core_as(&f.vset, me);
    leader.restore_uncommitted_block(&f.b1).unwrap();
    let mut out = Vec::new();
    assert!(leader.process_qc(&f.qc1, &mut out));
    let mut out = Vec::new();
    leader.process_tc(&f.tc2, &mut out);
    assert!(out
        .iter()
        .any(|c| matches!(c, Command::Broadcast(ConsensusMessage::RoundRecovery(_)))));
    // The tip's payload arrives while the tip is still beyond the bound.
    let out = leader.handle(Event::PayloadAvailable(f.b2.id()), early);
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Broadcast(ConsensusMessage::Proposal(_)))),
        "re-proposed a tip every voter at this clock refuses"
    );
    let refused = f.replica().handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        early,
    );
    assert_eq!(vote_round(&refused, &f.b2), None);
    // The no-endorsements of validators that did not vote the tip let it
    // propose a fresh block in the same round.
    let mut created = None;
    for k in f.kps.iter().take(3) {
        let msg = NoEndorsement {
            epoch: 0,
            round: Round(3),
            tip_qc_round: Round(1),
        };
        let ne = Signed {
            inner: NoEndorsementVote {
                msg,
                sender: k.node_id(),
            },
            sig: k.sign(
                Domain::NoEndorsement,
                &no_endorsement_digest(&CHAIN, &msg).0,
            ),
        };
        let out = leader.handle(Event::NoEndorsement(ne), early);
        created = created.or(out.into_iter().find_map(|c| match c {
            Command::CreatePayload { round, parent } => Some((round, parent)),
            _ => None,
        }));
    }
    let (round, parent) = created.expect("a payload request after the NEC");
    let context = leader
        .proposal_build_context(round, &parent, early)
        .unwrap();
    let out = leader.handle(
        Event::PayloadReady {
            context,
            payload: b"fresh".to_vec(),
        },
        early,
    );
    let proposal = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Proposal(p)) => Some(p.inner.clone()),
            _ => None,
        })
        .expect("a fresh proposal");
    assert!(matches!(
        proposal.tip.fresh.as_deref(),
        Some(FreshCert::Nec(_))
    ));
    let out = f.replica().handle(
        Event::Proposal(Signed {
            sig: f
                .leader(3)
                .sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &proposal)),
            inner: proposal.clone(),
        }),
        early,
    );
    assert_eq!(vote_round(&out, &proposal.tip.block), Some(Round(3)));
}

#[test]
fn a_leader_reproposes_a_tip_at_its_future_bound() {
    let f = fixture();
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = core_as(&f.vset, me);
    leader.restore_uncommitted_block(&f.b1).unwrap();
    let mut out = Vec::new();
    assert!(leader.process_qc(&f.qc1, &mut out));
    let mut out = Vec::new();
    leader.process_tc(&f.tc2, &mut out);
    let out = leader.handle(
        Event::PayloadAvailable(f.b2.id()),
        f.b2.timestamp_ms - MAX_FUTURE_DRIFT_MS,
    );
    assert!(out.iter().any(|c| matches!(c,
        Command::Broadcast(ConsensusMessage::Proposal(p)) if p.inner.tip == f.tip2)));
}

// ---- commit on certifying rounds, certificates, ECC ----

#[test]
fn a_reproposed_block_is_committed_by_a_fresh_child_in_the_next_round() {
    let f = fixture();
    let qc3 = qc_over(f.b2.id(), Round(3), &f.kps);
    let b4 = block(&f.vset, 4, 3, qc3.clone(), b"b4");
    let qc4 = qc_over(b4.id(), Round(4), &f.kps);
    let mut core = f.replica();
    core.tree_insert_for_test(b4.clone());
    let mut out = Vec::new();
    assert!(core.process_qc(&qc3, &mut out));
    assert!(
        !out.iter().any(|c| matches!(c, Command::Commit(_))),
        "QC3 commits nothing"
    );
    let mut out = Vec::new();
    assert!(core.process_qc(&qc4, &mut out));
    let committed: Vec<&CommittedBlock> = out
        .iter()
        .filter_map(|c| match c {
            Command::Commit(cb) => Some(cb.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(
        committed.iter().map(|cb| cb.block.id()).collect::<Vec<_>>(),
        vec![f.b1.id(), f.b2.id()]
    );
    let tail = committed.last().unwrap();
    assert!(tail.two_chain);
    assert_eq!(tail.cert.child, b4);
    assert!(crate::verify_commit_cert(&CHAIN, &tail.cert, &f.vset));
    // A QC of a later round over B4 (B4 re-proposed) would not commit.
    let mut late = f.replica();
    late.tree_insert_for_test(b4.clone());
    let mut out = Vec::new();
    assert!(late.process_qc(&qc_over(b4.id(), Round(5), &f.kps), &mut out));
    assert!(!out.iter().any(|c| matches!(c, Command::Commit(_))));
}

#[test]
fn two_chain_certificates_follow_certifying_rounds() {
    let f = fixture();
    let qc3 = qc_over(f.b2.id(), Round(3), &f.kps);
    let b4 = block(&f.vset, 4, 3, qc3.clone(), b"b4");
    let qc4 = qc_over(b4.id(), Round(4), &f.kps);
    let ok = crate::verify_two_chain_commit(&CHAIN, &f.b2, &b4, &qc4, &f.vset);
    assert!(ok, "child.parent_qc.round above the block's round");
    // The certifying rounds must be consecutive.
    let b5 = block(&f.vset, 5, 3, qc3.clone(), b"b5");
    let qc5 = qc_over(b5.id(), Round(5), &f.kps);
    assert!(!crate::verify_two_chain_commit(
        &CHAIN, &f.b2, &b5, &qc5, &f.vset
    ));
    // The commit QC must certify the child in its own round.
    let qc4_late = qc_over(b4.id(), Round(6), &f.kps);
    assert!(!crate::verify_two_chain_commit(
        &CHAIN, &f.b2, &b4, &qc4_late, &f.vset
    ));
    // The parent QC may not be below the block's own round.
    let mut low = f.b2.clone();
    low.round = Round(5);
    let b6 = block(&f.vset, 6, 3, qc_over(low.id(), Round(5), &f.kps), b"b6");
    let mut b6_low = b6.clone();
    b6_low.parent_qc = qc_over(low.id(), Round(4), &f.kps);
    b6_low.round = Round(5);
    let qc_b6_low = qc_over(b6_low.id(), Round(5), &f.kps);
    assert!(!crate::verify_two_chain_commit(
        &CHAIN, &low, &b6_low, &qc_b6_low, &f.vset
    ));
    // The adjacent fresh shape still verifies.
    let qc2 = qc_over(f.b2.id(), Round(2), &f.kps);
    let b3 = block(&f.vset, 3, 3, qc2, b"b3");
    let qc3b = qc_over(b3.id(), Round(3), &f.kps);
    assert!(crate::verify_two_chain_commit(
        &CHAIN, &f.b2, &b3, &qc3b, &f.vset
    ));
}

#[test]
fn an_epoch_change_through_a_reproposed_reconfiguration_verifies() {
    let f = fixture();
    let next = vset_from(
        f.kps
            .iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut r2 = f.b2.clone();
    r2.reconfig = Some(if cfg!(feature = "operator-reconfig") {
        boundary_reconfig(next)
    } else {
        super::execution_reconfig(next)
    });
    // Proposed in round 2, re-proposed and certified in round 3.
    let qc3 = qc_over(r2.id(), Round(3), &f.kps);
    let child = block(&f.vset, 4, 3, qc3.clone(), b"child");
    let qc4 = qc_over(child.id(), Round(4), &f.kps);
    let ecc = EpochChangeCert {
        reconfig_block: r2.clone(),
        child_block: child.clone(),
        commit_qc: qc4.clone(),
    };
    assert!(crate::verify_epoch_change_cert(&CHAIN, &ecc, &f.vset, 0));
    // In the core the boundary is the certifying round.
    let mut core = f.replica();
    core.restore_uncommitted_block(&r2).unwrap();
    let mut out = Vec::new();
    assert!(core.process_qc(&qc3, &mut out));
    assert_eq!(core.epoch_ending_round, Some(Round(3)));
    assert!(
        core.epoch_gate_allows(Round(4), &child),
        "the adjacent child"
    );
    assert!(!core.epoch_gate_allows(Round(5), &child));
    core.tree_insert_for_test(child.clone());
    let mut out = Vec::new();
    assert!(core.process_qc(&qc4, &mut out));
    assert!(out.iter().any(|c| matches!(c,
        Command::Commit(cb) if cb.two_chain && cb.block.id() == r2.id())));
}

// ---- persistence ordering ----

#[test]
fn every_outbound_vote_timeout_and_proposal_follows_a_record_carrying_its_state() {
    let f = fixture();
    // A re-proposal vote.
    let mut replica = f.replica();
    let out = replica.handle(
        Event::Proposal(f.reproposal(3, &f.tip2, &f.tc2, f.leader(3))),
        NOW,
    );
    assert!(matches!(out.first(), Some(Command::Persist(s))
        if s.last_voted_round == Round(3) && s.high_tip.as_ref().map(Tip::id) == Some(f.b2.id())));
    // Its timeout of round 3 reports that tip with a tip vote, after a record.
    let out = replica.handle(Event::LocalTimeout(Round(3)), NOW);
    assert!(matches!(out.first(), Some(Command::Persist(_))) || persist_snapshot(&out).is_none());
    let timeout = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t.inner.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(timeout.info.rank(), f.tip2.rank());
    assert!(
        timeout.tip_vote.is_some(),
        "its round-3 vote was for this tip"
    );
    // A leader's re-proposal.
    let me = (0..4)
        .find(|i| f.kps[*i].node_id() == f.vset.leader(Round(3)))
        .unwrap();
    let mut leader = f.replica_as(me);
    let out = leader.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    let proposal_at = out
        .iter()
        .position(|c| matches!(c, Command::Broadcast(ConsensusMessage::Proposal(_))))
        .expect("the leader re-proposes on absorbing the TC");
    assert!(matches!(&out[0], Command::Persist(s) if s.last_proposed_round == Round(3)));
    assert!(proposal_at > 0);
}

#[test]
fn a_timeout_after_a_vote_for_another_block_carries_no_tip_vote_for_the_old_tip() {
    let f = fixture();
    let mut replica = f.replica();
    // It voted B2 in round 2; it times out round 2: the tip vote is that vote.
    let _ = replica.handle(
        Event::Proposal(sign_proposal(f.leader(2), &prop_of(f.b2.clone(), None))),
        NOW,
    );
    let out = replica.handle(Event::LocalTimeout(Round(2)), NOW);
    let t = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t.inner.clone()),
            _ => None,
        })
        .unwrap();
    assert!(t.tip_vote.is_some());
    // After a no-endorsement in round 3, its round-3 timeout carries none.
    let mut other = f.replica();
    let _ = other.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    other.high_tip = Some(f.tip2.clone());
    let out = other.handle(Event::LocalTimeout(Round(3)), NOW);
    let t = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t.inner.clone()),
            _ => None,
        })
        .unwrap();
    assert!(t.tip_vote.is_none());
}

/// A TC relabelled with a lower tip than its signers reported does not justify
/// re-proposing that tip.
#[test]
fn p4_a_tc_relabelled_with_a_lower_tip_justifies_nothing() {
    let f = fixture();
    let tip1 = tip_of(&f.kps, f.b1.clone(), None);
    let mut relabelled = f.tc2.clone();
    relabelled.high_extend = HighExtend::Tip(Box::new(tip1.clone()));
    let out = f.replica().handle(
        Event::Proposal(f.reproposal(3, &tip1, &relabelled, f.leader(3))),
        NOW,
    );
    assert_eq!(vote_round(&out, &f.b1), None);
}

/// A fresh block's own justification must be the one its attached TC calls
/// for: a no-tip certificate from another TC of the same round does not stand
/// in for an NEC past the attached TC's tip, nor justify another parent than
/// the attached TC's QC.
#[test]
fn p4_a_fresh_blocks_justification_must_match_its_attached_tc() {
    let f = fixture();
    let qc_tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
            HighExtend::Qc(f.qc1.clone()),
        ],
    );
    let (b, p) = f.fresh3(
        f.qc1.clone(),
        2,
        Some(FreshCert::NoTip(qc_tc.to_no_tip().unwrap())),
        Some(f.tc2.clone()),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(
        vote_round(&out, &b),
        None,
        "a no-tip certificate past a tip-TC"
    );
    let genesis_tc = tc_of(
        &f.kps,
        &f.vset,
        2,
        &[
            HighExtend::Qc(QuorumCert::genesis()),
            HighExtend::Qc(QuorumCert::genesis()),
            HighExtend::Qc(QuorumCert::genesis()),
        ],
    );
    let (b, p) = f.fresh3(
        QuorumCert::genesis(),
        1,
        Some(FreshCert::NoTip(genesis_tc.to_no_tip().unwrap())),
        Some(qc_tc),
    );
    let out = f.replica().handle(Event::Proposal(p), NOW);
    assert_eq!(vote_round(&out, &b), None, "below the attached TC's QC");
}

/// A timeout signing a higher rank than the extension it carries is not
/// collected: it could otherwise make the highest signed rank one no collected
/// extension has, and no TC could ever form.
#[test]
fn a_timeout_overstating_its_rank_cannot_block_the_tc() {
    let f = fixture();
    let mut collector = core_as(&f.vset, 0);
    collector.advance_round(Round(3), RoundExit::Certified, &mut Vec::new());
    // The first timeout claims QC1 but carries the genesis QC.
    let mut overstated = timeout_msg(0, Round(3), QuorumCert::genesis(), f.kps[1].node_id());
    overstated.info.high_qc_round = Round(1);
    let _ = collector.handle(
        Event::RemoteTimeout(sign_timeout(&f.kps[1], &overstated)),
        NOW,
    );
    for k in [&f.kps[0], &f.kps[2], &f.kps[3]] {
        let t = timeout_msg(0, Round(3), QuorumCert::genesis(), k.node_id());
        let _ = collector.handle(Event::RemoteTimeout(sign_timeout(k, &t)), NOW);
    }
    assert_eq!(
        collector.round(),
        Round(4),
        "the honest timeouts form the TC"
    );
}

/// Between two tips of equal rank, a TC former takes the one whose author led
/// its round, even when the other has the smaller id.
#[test]
fn a_tc_former_prefers_a_tip_whose_author_led_its_round() {
    let f = fixture();
    let mut n = 0u32;
    let fake = loop {
        let mut fake = f.b2.clone();
        fake.author = f.vset.leader(Round(1));
        fake.payload_hash = blake3_id(&n.to_le_bytes().to_vec());
        if fake.id() < f.b2.id() {
            break tip_of(&f.kps, fake, None);
        }
        n += 1;
    };
    let mut collector = f.replica();
    let mut out = Vec::new();
    collector.advance_round(Round(3), RoundExit::Certified, &mut out);
    let reports = [
        (0, HighExtend::Tip(Box::new(fake.clone()))),
        (1, HighExtend::Tip(Box::new(f.tip2.clone()))),
        (2, HighExtend::Qc(f.qc1.clone())),
    ];
    for (i, he) in reports {
        let rank = he.rank();
        let t = Timeout {
            info: TimeoutInfo {
                epoch: 0,
                round: Round(3),
                high_qc_round: rank.qc_round(),
                high_tip_round: rank.tip_round(),
            },
            high_extend: he,
            tip_vote: None,
            sender: f.kps[i].node_id(),
        };
        let _ = collector.handle(Event::RemoteTimeout(sign_timeout(&f.kps[i], &t)), NOW);
    }
    let tc = collector.high_tc.clone().expect("TC3");
    assert_eq!(tc.round, Round(3));
    assert_eq!(tc.high_tip().map(Tip::id), Some(f.b2.id()));
}

/// A tip this validator voted for but would refuse at the requested round
/// (the epoch-ending gate) is no-endorsed, so the boundary can move on.
#[test]
fn a_voted_tip_past_the_epoch_boundary_is_no_endorsed() {
    let f = fixture();
    let next = vset_from(
        f.kps
            .iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut voter = f.replica();
    let _ = voter.handle(
        Event::Proposal(sign_proposal(f.leader(2), &prop_of(f.b2.clone(), None))),
        NOW,
    );
    assert_eq!(voter.high_tip().map(Tip::id), Some(f.b2.id()));
    voter.epoch_ending_round = Some(Round(1));
    voter.pending_reconfig = Some(boundary_reconfig(next));
    let out = voter.handle(
        Event::RoundRecovery(f.round_recovery(3, &f.tc2, f.leader(3))),
        NOW,
    );
    assert_eq!(no_endorsements(&out).len(), 1);
}

/// Pending admission of a re-proposal whose parent this node lacks. Under a
/// skip-absent schedule the round's leader cannot be computed without the
/// parent: the outer signature is not checked then (the tip and the timeout
/// certificate verify, so only a real tip can be replayed; the signature is
/// checked when the proposal is delivered again after its parent connects).
/// Without the timeout certificate justifying its round it is refused; when
/// the leader is computable, a junk outer signature is refused.
#[test]
fn pending_reproposal_admission_needs_its_tc_and_a_computable_leaders_signature() {
    let f = fixture();
    let stranger = kp_of(&f.kps, f.vset.leader(Round(3)));
    let other = f
        .kps
        .iter()
        .find(|k| k.node_id() != stranger.node_id())
        .unwrap();
    let fresh_core = |mode: LeaderSchedule| {
        let me = (0..4).find(|i| f.kps[*i].node_id() != f.b2.author).unwrap();
        let mut core = core_as(&f.vset, me);
        core.set_leader_mode(mode);
        core
    };
    let state = |core: &ConsensusCore| core.block_state(&f.b2.id());
    // No timeout certificate: the round is not justified.
    let mut core = fresh_core(LeaderSchedule::RoundRobinSkipAbsent);
    let mut no_tc = f.reproposal(3, &f.tip2, &f.tc2, stranger);
    no_tc.inner.last_round_tc = None;
    no_tc.sig = stranger.sign(
        Domain::Proposal,
        &proposal_signing_bytes(&CHAIN, &no_tc.inner),
    );
    core.handle(Event::Proposal(no_tc), NOW);
    assert_eq!(state(&core), None, "a re-proposal without its TC");
    // Leader not computable: a junk outer signature is not what decides.
    let mut core = fresh_core(LeaderSchedule::RoundRobinSkipAbsent);
    let mut junk = f.reproposal(3, &f.tip2, &f.tc2, other);
    junk.sig = vec![0u8; junk.sig.len()];
    core.handle(Event::Proposal(junk.clone()), NOW);
    assert_eq!(
        state(&core),
        Some(crate::blocktree::BlockState::Pending),
        "admitted on its tip and TC"
    );
    // Leader computable: the outer signature must be the leader's.
    let mut core = fresh_core(LeaderSchedule::RoundRobin);
    core.handle(Event::Proposal(junk), NOW);
    assert_eq!(state(&core), None, "junk signature, computable leader");
    let mut core = fresh_core(LeaderSchedule::RoundRobin);
    let signed = f.reproposal(3, &f.tip2, &f.tc2, f.leader(3));
    core.handle(Event::Proposal(signed), NOW);
    assert_eq!(state(&core), Some(crate::blocktree::BlockState::Pending));
}
