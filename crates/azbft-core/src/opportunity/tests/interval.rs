use super::*;
use crate::opportunity::interval::{Scan, Slice};
use std::num::NonZeroU16;

const END: u64 = 2053;
struct Jump {
    net: Network,
    core: ConsensusCore,
    one: OpportunityFold,
    parent: Block,
    proof: CommitCert,
    timeout: TimeoutCert,
}
fn jump() -> Jump {
    let net = Network::new();
    let (mut core, zero) = net.zero();
    let mut peers: Vec<_> = (0..net.keys.len())
        .map(|i| net.core(i, 0, &net.set, core.chain_anchor))
        .collect();
    let first = net.block(&mut core, 1, QuorumCert::genesis(), None);
    let q = net.voted_qc(&mut peers, &first, None);
    let one = zero
        .advance(&core, zero.cursor(), Witness::Quorum(&q))
        .unwrap();
    // Only the terminal timeout is formed -- no TC for rounds 2..2051 exists in this fixture.
    let timeout = net.timeout(&mut core, END - 1, &first, &q);
    let block = net.block(&mut core, END, q, None);
    let q_target = net.voted_qc(&mut peers, &block, Some(timeout.clone()));
    let child = net.block(&mut core, END + 1, q_target, None);
    let commit_qc = net.voted_qc(&mut peers, &child, None);
    let proof = CommitCert {
        block,
        child,
        commit_qc,
    };
    assert!(crate::verify_commit_cert(&proof, &net.set));
    Jump {
        net,
        core,
        one,
        parent: first,
        proof,
        timeout,
    }
}
impl Jump {
    fn start(&self) -> Scan {
        Scan::start(
            &self.one,
            &self.core,
            self.one.cursor(),
            self.proof.block.id(),
            &self.proof,
            Some(&self.timeout),
        )
        .expect("valid directly committed jump")
    }
}

#[test]
fn a_timeout_linkage_requires_the_same_branch_and_an_exact_terminal_commit() {
    use crate::opportunity::interval::OrdinaryFinalityPath;

    let j = jump();
    let target = j.parent;
    let linkage = CommitCert {
        block: target.clone(),
        child: j.proof.block.clone(),
        commit_qc: j.proof.child.parent_qc.clone(),
    };
    assert!(!crate::verify_commit_cert(&linkage, &j.net.set));
    let pair = [linkage.clone(), j.proof.clone()];
    let proves = |rows: &[CommitCert]| {
        OrdinaryFinalityPath::verify(rows, &j.net.set, &target, 2)
            .is_ok_and(|proof| proof.is_for(&target, &j.net.set))
    };
    assert!(proves(&pair));
    let zero = OpportunityFold::recorded_genesis(GENESIS, ChainAnchorV2::default(), &j.net.set).unwrap();
    let ancestry = OrdinaryFinalityPath::verify(&pair, &j.net.set, &target, 2).unwrap();
    let scanned = finish(Scan::start_recorded_ancestor(
        &zero, &j.net.set, zero.cursor(), target.id(), None, &pair[0], None, &ancestry,
    ).unwrap(), 1);
    assert_eq!(scanned.cursor(), j.one.cursor());
    assert!(Scan::start_recorded(
        &zero, &j.net.set, zero.cursor(), target.id(), None, &pair[0], None,
    ).is_err());
    assert!(!proves(&pair[..1]), "a QC is not a terminal two-chain");
    assert!(OrdinaryFinalityPath::verify(&pair, &j.net.set, &target, 1).is_err());
    assert!(OrdinaryFinalityPath::verify(&pair, &j.net.set, &j.proof.block, 2).is_err());
    assert!(OrdinaryFinalityPath::verify(&pair, &ValidatorSet::new(vec![]), &target, 2).is_err());

    let mut other_branch = j.proof.clone();
    other_branch.block.payload_hash.0[0] ^= 1;
    assert!(!proves(&[linkage.clone(), other_branch]));
    let mut wrong_intermediate_qc = linkage.clone();
    wrong_intermediate_qc.commit_qc = j.proof.commit_qc.clone();
    assert!(!proves(&[wrong_intermediate_qc, j.proof.clone()]));
    let mut unsigned_terminal = j.proof.clone();
    unsigned_terminal.commit_qc = QuorumCert::genesis();
    assert!(!proves(&[linkage, unsigned_terminal]));
}

#[test]
fn cold_terminal_timeout_is_bound_to_the_exact_certified_history() {
    use crate::opportunity::interval::verify_recorded_terminal_timeout;

    let j = jump();
    let verify = |genesis, parent: Option<&Block>, tc: &TimeoutCert| {
        verify_recorded_terminal_timeout(
            genesis,
            ChainAnchorV2::default(),
            &j.net.set,
            parent,
            &j.proof,
            tc,
        )
    };
    assert!(verify(GENESIS, Some(&j.parent), &j.timeout));
    assert!(!verify(Hash([0xfe; 32]), Some(&j.parent), &j.timeout));
    assert!(!verify(GENESIS, None, &j.timeout));

    let mut other_parent = j.parent.clone();
    other_parent.payload_hash.0[0] ^= 1;
    assert!(!verify(GENESIS, Some(&other_parent), &j.timeout));

    let mut bad = j.timeout.clone();
    bad.round = Round(END - 2);
    assert!(!verify(GENESIS, Some(&j.parent), &bad));
    let mut bad = j.timeout.clone();
    let TimeoutProof::Statements { aggregate, .. } = &mut bad.agg else {
        unreachable!()
    };
    aggregate.agg_sig[0] ^= 1;
    assert!(!verify(GENESIS, Some(&j.parent), &bad));
}

#[test]
fn historical_scan_matches_live_across_a_certified_round_gap() {
    let j = jump();
    let cold = |previous, witness| {
        Scan::start_recorded(
            &j.one, &j.net.set, j.one.cursor(), j.proof.block.id(),
            previous, &j.proof, witness,
        )
    };
    let historic = finish(cold(Some(&j.parent), Some(&j.timeout)).unwrap(), 99);
    let live = finish(j.start(), 1024);
    assert_eq!(historic.anchor(), live.anchor());
    assert_eq!(historic.counts(), live.counts());
    assert_eq!(historic.cursor(), live.cursor());
    assert!(matches!(cold(Some(&j.parent), None), Err(Rejected::Proof)));
    assert!(matches!(cold(None, Some(&j.timeout)), Err(Rejected::Branch)));
}

#[test]
fn authentic_jump_uses_three_bounded_slices_and_counts_nominal_slots_not_observed_timeouts() {
    let j = jump();
    let initial = j.start();
    assert_eq!(initial.processed_through(), Round(1));
    let huge = NonZeroU16::MAX;
    let Slice::Pending(a) = initial.work(huge).unwrap() else {
        panic!("published after 1024/2052 slots")
    };
    assert_eq!(a.processed_through(), Round(1025));
    let Slice::Pending(b) = a.work(huge).unwrap() else {
        panic!("published after 2048/2052 slots")
    };
    assert_eq!(b.processed_through(), Round(2049));
    let Slice::Complete(done) = b.work(huge).unwrap() else {
        panic!("last four slots missing")
    };
    let expected = j
        .net
        .set
        .members()
        .iter()
        .map(|m| {
            (
                m.node_id,
                (1..=END)
                    .filter(|r| j.net.set.leader_weighted(Round(*r)) == m.node_id)
                    .count() as u64,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(done.counts(), expected);
    assert_eq!(done.through(), Round(END));
    assert_eq!(
        done.anchor(),
        (
            j.proof.block.id(),
            ChainAnchorV2::from_block(&j.proof.block)
        )
    );
}

fn finish(mut scan: Scan, budget: u16) -> crate::opportunity::interval::NominalPrefix {
    // The precise ceiling is asserted by the main test; guard this helper against stalls.
    for _ in 0..=END + 2 {
        match scan.work(NonZeroU16::new(budget).unwrap()).unwrap() {
            Slice::Pending(next) => scan = next,
            Slice::Complete(done) => return done,
        }
    }
    panic!("scan never completed")
}

#[test]
fn exact_target_prior_cursor_and_authenticated_finality_and_terminal_timeout_are_required() {
    let j = jump();
    let target = j.proof.block.id();
    let base = j.one.cursor();
    let check = |source, end, cc: &CommitCert, t: Option<&TimeoutCert>| {
        Scan::start(&j.one, &j.core, source, end, cc, t)
    };
    assert!(matches!(
        check(base, Hash([3; 32]), &j.proof, Some(&j.timeout)),
        Err(Rejected::Branch)
    ));
    assert!(matches!(
        check(Hash([4; 32]), target, &j.proof, Some(&j.timeout)),
        Err(Rejected::Predecessor)
    ));
    assert!(matches!(
        check(base, target, &j.proof, None),
        Err(Rejected::Proof)
    ));
    let mut corrupted = j.timeout.clone();
    let TimeoutProof::Statements { aggregate, .. } = &mut corrupted.agg else {
        unreachable!()
    };
    aggregate.agg_sig[0] ^= 1;
    assert!(matches!(
        check(base, target, &j.proof, Some(&corrupted)),
        Err(Rejected::Proof)
    ));
    let mut bad = j.proof.clone();
    let AggSig::Bls(bls) = &mut bad.commit_qc.agg else {
        unreachable!()
    };
    bls.agg_sig[0] ^= 1;
    assert!(matches!(
        check(base, target, &bad, Some(&j.timeout)),
        Err(Rejected::Proof)
    ));
    let mut other = j.proof.clone();
    other.child.epoch += 1;
    assert!(matches!(
        check(base, target, &other, Some(&j.timeout)),
        Err(Rejected::Context)
    ));
    let mut relabeled = j.proof.clone();
    relabeled.commit_qc.round = Round(END + 2);
    assert!(matches!(
        check(base, target, &relabeled, Some(&j.timeout)),
        Err(Rejected::Proof)
    ));
    let mut stale = j.timeout.clone();
    stale.round = Round(END - 2);
    assert!(matches!(
        check(base, target, &j.proof, Some(&stale)),
        Err(Rejected::Proof)
    ));
}

#[test]
fn restart_discards_partial_progress_until_source_and_target_history_are_revalidated() {
    let j = jump();
    let id = j.proof.block.id();
    let prev = &j.proof.block.parent_qc;
    let parent = j.core.tree.get(&prev.block_id).unwrap().clone();
    let Slice::Pending(s) = j.start().work(NonZeroU16::new(31).unwrap()).unwrap() else {
        unreachable!()
    };
    assert_eq!(s.processed_through(), Round(32));
    drop(s);
    let (mut cold, zero) = j.net.zero();
    assert_eq!(
        zero.advance(&cold, zero.cursor(), Witness::Quorum(prev)),
        Err(Rejected::Proof)
    );
    cold.tree.insert(parent.clone());
    let cold_base = zero
        .advance(&cold, zero.cursor(), Witness::Quorum(prev))
        .unwrap();
    assert!(matches!(
        Scan::start(
            &cold_base,
            &cold,
            cold_base.cursor(),
            id,
            &j.proof,
            Some(&j.timeout)
        ),
        Err(Rejected::Proof)
    ));
    cold.tree.insert(j.proof.block.clone());
    let new_scan = Scan::start(
        &cold_base,
        &cold,
        cold_base.cursor(),
        id,
        &j.proof,
        Some(&j.timeout),
    )
    .unwrap();
    assert_eq!(
        new_scan.processed_through(),
        Round(1),
        "old local progress 32 is not a checkpoint"
    );
    let cold_done = finish(new_scan, 47);
    let warm_done = finish(j.start(), 919);
    assert_eq!(cold_done.cursor(), warm_done.cursor());
    assert_eq!(cold_done.counts(), warm_done.counts());
    assert_eq!(cold_done.domain(), cold_base.domain());
    assert_eq!(cold_done.source_cursor(), cold_base.cursor());
    let t2 = j.net.timeout(&mut cold, 2, &parent, prev);
    let timed = cold_base
        .advance(&cold, cold_base.cursor(), Witness::Timeout(&t2))
        .unwrap();
    assert!(
        matches!(
            Scan::start(
                &timed,
                &cold,
                timed.cursor(),
                id,
                &j.proof,
                Some(&j.timeout)
            ),
            Err(Rejected::Branch)
        ),
        "even real timeout progress is not the immutable preceding height"
    );
}

#[test]
fn a_completed_nominal_prefix_only_advances_to_its_next_immutable_height() {
    let mut j = jump();
    let first = finish(j.start(), 512);
    let target = j.proof.child.clone();
    let witness = j
        .net
        .block(&mut j.core, END + 2, j.proof.commit_qc.clone(), None);
    let cc = CommitCert {
        block: target.clone(),
        commit_qc: j.net.cert(&witness, &j.net.keys),
        child: witness,
    };
    assert!(matches!(
        first.start_next(
            &j.core,
            first.cursor(),
            j.proof.block.id(),
            &j.proof,
            Some(&j.timeout)
        ),
        Err(Rejected::Branch)
    ));
    assert!(matches!(
        first.start_next(&j.core, first.cursor(), target.id(), &cc, Some(&j.timeout)),
        Err(Rejected::Proof)
    ));
    let next = first
        .start_next(&j.core, first.cursor(), target.id(), &cc, None)
        .unwrap();
    let done = finish(next, 1);
    assert_eq!(done.through(), Round(END + 1));
    assert_eq!(done.anchor().0, target.id());
    assert_eq!(done.source_cursor(), first.cursor());
    let owner = j.net.set.leader_weighted(Round(END + 1));
    for ((id, prev), (next_id, now)) in first.counts().iter().zip(done.counts()) {
        assert_eq!(id, next_id);
        assert_eq!(now - prev, u64::from(*id == owner));
    }
}
