use super::*;
use crate::command::Command;
use crate::command::SafetySnapshot;
use crate::state::{ConsensusCore, Signer, SigningBlocked};
use azbft_crypto::aggregator::verify_timeout_cert;
use azbft_crypto::test_keys::TestValidator;

/// The genesis hash every test core binds into its signatures.
const CHAIN: Hash = Hash([0xa5; 32]);

/// A test identity: the secp256k1 identity key and the BLS vote key of one
/// seed. `sign` follows the protocol's key roles: votes and timeouts use the
/// BLS vote key, everything else (proposals, operator authorizations) the
/// secp256k1 key.
#[derive(Clone)]
struct Kp(TestValidator);
impl Kp {
    fn from_seed(seed: u64) -> Self {
        Kp(TestValidator::from_seed(seed))
    }
    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }
    fn pubkey_bytes(&self) -> Vec<u8> {
        self.0.secp.pubkey_bytes()
    }
    fn sign(&self, d: Domain, msg: &[u8]) -> Vec<u8> {
        match d {
            Domain::Vote | Domain::Timeout | Domain::NoEndorsement => self.0.sign_bls(d, msg),
            _ => self.0.secp.sign(d, msg),
        }
    }
    fn member(&self, stake: u64) -> Member {
        self.0.member(stake)
    }
}

/// A `Signer` over one test identity. Signing stays deterministic, so the core
/// remains a pure transition.
struct TestSigner(Kp);
impl Signer for TestSigner {
    fn sign(&self, d: Domain, msg: &[u8]) -> Vec<u8> {
        self.0 .0.secp.sign(d, msg)
    }
    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }
    fn sign_bls(&self, d: Domain, msg: &[u8]) -> Vec<u8> {
        self.0 .0.sign_bls(d, msg)
    }
    fn bls_public_key(&self) -> Vec<u8> {
        self.0 .0.bls.public().to_bytes().to_vec()
    }
}

/// A validator set built from `(node_id, secp pubkey, stake)` tuples of test
/// identities (seeds 1..=16), each given its BLS key and proof of possession.
fn vset_from(members: Vec<(NodeId, Vec<u8>, u64)>) -> ValidatorSet {
    ValidatorSet::new_members(
        members
            .into_iter()
            .map(|(id, _, stake)| {
                (1..=16u64)
                    .map(Kp::from_seed)
                    .find(|k| k.node_id() == id)
                    .expect("a test identity")
                    .member(stake)
            })
            .collect(),
    )
}

/// The validator set of [`validators`], built once.
fn default_vset() -> ValidatorSet {
    static VSET: std::sync::OnceLock<ValidatorSet> = std::sync::OnceLock::new();
    VSET.get_or_init(|| validators().1).clone()
}

/// 4 validators (seeds 1..=4), each stake 1 -> quorum = 3.
fn validators() -> (Vec<Kp>, ValidatorSet) {
    let kps: Vec<Kp> = (1..=4u64).map(Kp::from_seed).collect();
    let members = kps
        .iter()
        .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
        .collect();
    (kps, vset_from(members))
}

/// Index into `kps` of the keypair whose node_id == `id`. (The validator
/// set sorts by NodeId, so leader(round) is *not* seed order — resolve the
/// real keypair this way.)
fn kp_of(kps: &[Kp], id: NodeId) -> &Kp {
    kps.iter().find(|k| k.node_id() == id).expect("known node")
}

/// Build a core whose identity is the validator at `me_idx` (validators are
/// seeded `1..=4`, so seed `1 + me_idx` reproduces that validator's key).
fn core_as(vset: &ValidatorSet, me_idx: usize) -> ConsensusCore {
    let signer = TestSigner(Kp::from_seed(1 + me_idx as u64));
    let operator_pk = Kp::from_seed(999_999).pubkey_bytes();
    let core =
        ConsensusCore::with_signer(CHAIN, 0, vset.clone(), 100, Box::new(signer), operator_pk);
    // Operator-mode tests run with the `operator-reconfig` feature; without it
    // this is the production core.
    #[cfg(feature = "operator-reconfig")]
    let core = core.with_reconfig_authority(ReconfigAuthority::Operator);
    core
}

/// The epoch-0 vote digest on the test chain.
fn vd(block_id: &Hash, round: Round) -> Hash {
    vote_digest(&CHAIN, 0, block_id, round)
}

/// An unsigned timeout of `sender` for `round` reporting `high_qc`.
fn timeout_msg(epoch: u64, round: Round, high_qc: QuorumCert, sender: NodeId) -> Timeout {
    Timeout {
        info: TimeoutInfo {
            epoch,
            round,
            high_qc_round: high_qc.round,
            high_tip_round: Round(0),
        },
        high_extend: HighExtend::Qc(high_qc),
        tip_vote: None,
        sender,
    }
}

/// A fresh proposal of `block` at its own round, its tip not yet signed (see
/// [`sign_proposal`]).
fn prop_of(block: Block, last_round_tc: Option<TimeoutCert>) -> Proposal {
    Proposal::fresh(block, Vec::new(), None, last_round_tc)
}

/// A timeout certificate for `(epoch, round)` signed by the first `take`
/// identities of `kps`, each reporting `high_qc`.
fn tc_from(
    kps: &[Kp],
    vset: &ValidatorSet,
    epoch: u64,
    round: Round,
    high_qc: &QuorumCert,
    take: usize,
) -> TimeoutCert {
    let entries: Vec<(NodeId, TimeoutInfo, Vec<u8>)> = kps
        .iter()
        .take(take)
        .map(|k| {
            let t = timeout_msg(epoch, round, high_qc.clone(), k.node_id());
            (
                k.node_id(),
                t.info,
                k.sign(Domain::Timeout, &timeout_digest(&CHAIN, &t.info).0),
            )
        })
        .collect();
    aggregate_timeout_cert(
        vset,
        epoch,
        round,
        &entries,
        HighExtend::Qc(high_qc.clone()),
    )
    .expect("tc")
}

/// Aggregate `(signer, sig)` pairs over `vset` into a QC aggregate.
fn agg_of(vset: &ValidatorSet, sigs: &[(NodeId, Vec<u8>)]) -> BlsAgg {
    aggregate(vset, sigs).expect("aggregate")
}

fn handle_payload_ready(
    core: &mut ConsensusCore,
    round: Round,
    payload: Vec<u8>,
    now: LogicalTime,
) -> Vec<Command> {
    let parent = core.high_qc().clone();
    let context = core
        .proposal_build_context(round, &parent, now)
        .expect("leader has a current proposal context");
    core.handle(Event::PayloadReady { context, payload }, now)
}

/// `ConsensusCore::leader` dispatches on the configured mode — default
/// RoundRobin equals `vset.leader`; after `set_leader_mode(StakeWeighted)` it equals
/// `vset.leader_weighted` AND diverges from round-robin for at least one round
/// (a positive control proving the mode actually switched the algorithm).
#[test]
fn core_leader_dispatches_on_mode() {
    let (_kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    for r in 0..10u64 {
        assert_eq!(
            core.leader(Round(r)),
            vset.leader(Round(r)),
            "default = round-robin"
        );
    }
    core.set_leader_mode(LeaderSchedule::StakeWeighted);
    assert_eq!(core.leader_mode(), LeaderSchedule::StakeWeighted);
    let mut diverges = false;
    for r in 0..30u64 {
        assert_eq!(
            core.leader(Round(r)),
            vset.leader_weighted(Round(r)),
            "StakeWeighted routes to leader_weighted"
        );
        if core.leader(Round(r)) != vset.leader(Round(r)) {
            diverges = true;
        }
    }
    assert!(
        diverges,
        "StakeWeighted must diverge from round-robin for some round"
    );
}

/// The duration of the `SetTimer` armed for `round`, if the batch armed one.
fn armed_timer(out: &[Command], round: Round) -> Option<u64> {
    out.iter().find_map(|command| match command {
        Command::SetTimer(r, duration) if *r == round => Some(*duration),
        _ => None,
    })
}

/// Drive `round` to a timeout certificate: the local timer fires, then a
/// quorum of peer timeouts for the same round forms the TC that carries us
/// into `round + 1`. Returns the commands emitted when entering that round.
fn time_out_round(core: &mut ConsensusCore, kps: &[Kp], round: Round) -> Vec<Command> {
    core.handle(Event::LocalTimeout(round), 0);
    let mut out = Vec::new();
    for kp in kps.iter().take(3) {
        let timeout = timeout_msg(0, round, QuorumCert::genesis(), kp.node_id());
        out = core.handle(Event::RemoteTimeout(sign_timeout(kp, &timeout)), 0);
    }
    assert_eq!(
        core.round(),
        Round(round.0 + 1),
        "a quorum of timeouts for {round:?} advances one round"
    );
    out
}

// ---- Pacemaker backoff across consecutive timed-out rounds ----

/// A round carried out by a TC produced no block, so leaving it is not
/// progress and must not clear the backoff. The timer therefore keeps
/// doubling for as long as rounds keep expiring, which is the only way a
/// chain whose rounds all expire before a proposal can be voted recovers:
/// the timer has to grow past however long the round actually needs.
///
/// Resetting on every advance capped the backoff at a single doubling,
/// because a stuck chain leaves every round by TC.
#[test]
fn consecutive_timed_out_rounds_keep_doubling_the_timer() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    core.start();

    let mut armed = Vec::new();
    for round in 1..=8u64 {
        let out = time_out_round(&mut core, &kps, Round(round));
        armed.push(armed_timer(&out, Round(round + 1)).expect("entering a round arms its timer"));
    }
    assert_eq!(
        armed,
        vec![100, 200, 400, 800, 1600, 3200, 6400, 6400],
        "base 100 holds for the first timed-out round, then doubles once per further \
             consecutive one, up to the cap"
    );
}

/// blockchain#191: a leader whose rounds keep expiring without its proposal
/// is absent; once it has let three of its rounds expire, entering its round
/// arms a quarter of the timer the other leaders' rounds get at the same
/// backoff.
#[test]
fn an_absent_leaders_round_gets_a_shorter_timer() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    core.start();
    let me = core.me();
    let mut silent: std::collections::BTreeMap<NodeId, u32> = Default::default();
    let mut checked = 0;
    for round in 1..=20u64 {
        // This node never counts its own expired rounds.
        if vset.leader(Round(round)) != me {
            *silent.entry(vset.leader(Round(round))).or_default() += 1;
        }
        // The re-armed timer fires again before the TC forms: the leader is
        // still counted once for the round.
        core.handle(Event::LocalTimeout(Round(round)), 0);
        let out = time_out_round(&mut core, &kps, Round(round));
        let next = Round(round + 1);
        let armed = armed_timer(&out, next).expect("entering a round arms its timer");
        if round >= 7 {
            // The backoff has reached its cap (6400 at base 100).
            let absent = silent.get(&vset.leader(next)).copied().unwrap_or(0) >= 3;
            assert_eq!(armed, if absent { 1600 } else { 6400 }, "round {}", next.0);
            checked += usize::from(absent);
        }
    }
    assert!(
        checked >= 4,
        "absent leaders' rounds were armed short {checked} times"
    );
}

/// A node whose own rounds expire (its proposal was late, e.g.
/// a slow payload) is not an absent leader to itself. Its rounds keep the full
/// backed-off timer however many of them expire; the other leaders' rounds
/// are still shortened once those leaders are absent.
#[test]
fn a_nodes_own_expired_rounds_never_shorten_its_timer() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    core.start();
    let me = core.me();
    let mut own_rounds = 0;
    for round in 1..=24u64 {
        // The re-armed timer fires again before the TC forms.
        core.handle(Event::LocalTimeout(Round(round)), 0);
        let out = time_out_round(&mut core, &kps, Round(round));
        let next = Round(round + 1);
        let armed = armed_timer(&out, next).expect("entering a round arms its timer");
        if vset.leader(next) == me && round >= 7 {
            // The backoff has reached its cap (6400 at base 100); this node has
            // let well over ABSENT_LEADER_ROUNDS of its own rounds expire.
            assert_eq!(armed, 6400, "own round {} keeps the full timer", next.0);
            own_rounds += 1;
        }
    }
    assert!(own_rounds >= 3, "checked {own_rounds} own rounds");
    assert!(!core.pacemaker.is_absent(&me));
    let other = vset
        .members()
        .iter()
        .map(|m| m.node_id)
        .find(|id| *id != me)
        .unwrap();
    assert!(
        core.pacemaker.is_absent(&other),
        "other leaders still count"
    );
}

/// The counterpart: a QC is progress, so the backoff returns to base even
/// after the previous round expired.
#[test]
fn a_certified_round_resets_the_backoff() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);
    core.start();

    // Round 1 expires, so the backoff is one doubling deep.
    core.handle(Event::LocalTimeout(Round(1)), 0);

    // A quorum of votes for the round-1 block certifies it and advances us.
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let mut out = Vec::new();
    for kp in kps.iter().take(3) {
        let vote = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kp.node_id(),
        };
        out = core.handle(Event::Vote(sign_vote(kp, &vote)), 0);
    }
    assert_eq!(
        core.round(),
        Round(2),
        "a QC for round 1 advances to round 2"
    );
    assert_eq!(
        armed_timer(&out, Round(2)),
        Some(100),
        "a certified advance returns the timer to base"
    );
}

/// A round-1 block extending genesis, authored by `leader`.
fn block_round1(leader: NodeId, payload: &[u8]) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&payload.to_vec()),
        author: leader,
        reconfig: None,
    }
}

/// Sign a proposal as its author (Domain::Proposal over borsh(proposal)).
/// Sign a proposal as `author`. A fresh proposal's unsigned tip is signed by
/// `author` too, and a fresh block justified by a TC whose highest extension is
/// a QC gets that TC as its no-tip certificate.
fn sign_proposal(author: &Kp, prop: &Proposal) -> Signed<Proposal> {
    let mut prop = prop.clone();
    let block = prop.tip.block.clone();
    if prop.tip.author_sig.is_empty() {
        prop.tip.author_sig = author.sign(
            Domain::Tip,
            &tip_signing_bytes(&CHAIN, block.epoch, &block.id()),
        );
    }
    if prop.tip.fresh.is_none() && block.round.0 != block.parent_qc.round.0 + 1 {
        prop.tip.fresh = prop
            .last_round_tc
            .as_deref()
            .and_then(TimeoutCert::to_no_tip)
            .map(|cert| Box::new(FreshCert::NoTip(cert)));
    }
    let sig = author.sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
    Signed { inner: prop, sig }
}

/// Sign a vote as its voter (Domain::Vote over vote_digest(block_id, round)).
fn sign_vote(voter: &Kp, vote: &Vote) -> Signed<Vote> {
    let sig = voter.sign(Domain::Vote, &vd(&vote.block_id, vote.round).0);
    Signed {
        inner: vote.clone(),
        sig,
    }
}

/// Sign a timeout as its sender (Domain::Timeout over timeout_digest(epoch, round)).
fn sign_timeout(sender: &Kp, t: &Timeout) -> Signed<Timeout> {
    let sig = sender.sign(Domain::Timeout, &timeout_digest(&CHAIN, &t.info).0);
    Signed {
        inner: t.clone(),
        sig,
    }
}

// ---- Proposal path: proposal path -> rule-1 vote to next leader ----

#[test]
fn proposal_makes_replica_vote_to_next_leader_and_sets_timer() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let leader2 = vset.leader(Round(2));

    // `me` must be a replica, i.e. NOT the round-1 leader.
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != leader1)
        .expect("a non-leader exists");
    let mut core = core_as(&vset, me_idx);
    assert_ne!(core.me(), leader1, "test node should be a replica");

    // Leader proposes a round-1 block extending genesis.
    let b = block_round1(leader1, b"payload-1");
    let prop = prop_of(b.clone(), None);
    let signed = sign_proposal(kp_of(&kps, leader1), &prop);

    let out = core.handle(Event::Proposal(signed), 0);

    // Expect: a Vote Send to leader(2), and a SetTimer for round 1.
    let sent_vote = out.iter().any(|c| {
        matches!(c,
            Command::Send(to, ConsensusMessage::Vote(sv))
                if *to == leader2 && sv.inner.block_id == b.id() && sv.inner.round == Round(1)
        )
    });
    assert!(sent_vote, "expected Vote sent to leader(2); got {out:?}");

    let armed = out
        .iter()
        .any(|c| matches!(c, Command::SetTimer(r, _) if *r == Round(1)));
    assert!(armed, "expected SetTimer(Round(1), _); got {out:?}");
}

/// CRITICAL (qc-round-auth): a proposal whose parent_qc does not verify — here
/// a VALID QC relabelled to a higher round — must NOT be voted. Before the fix
/// `make_vote`'s lock check trusted the unverified `parent_qc.round`, so a
/// Byzantine leader could inflate it to bypass the lock and admit conflicting
/// commits; now `vote_digest` binds the round into the vote signature, the
/// relabel fails verification in `process_qc`, and `on_proposal` gates the
/// vote. A correctly-labelled parent_qc is voted as the positive control.
#[test]
fn round_relabelled_parent_qc_is_not_voted() {
    let (kps, vset) = validators();
    // A block id + a VALID QC certifying it AT ROUND 5 (votes sign
    // vote_digest(x_id, 5)).
    let x = block_round1(vset.leader(Round(1)), b"x");
    let x_id = x.id();
    let valid_qc = qc_over(x_id, Round(5), &kps);

    // Control: correctly-labelled parent_qc (round 5) -> child at round 6 IS voted.
    let l6 = vset.leader(Round(6));
    let me6 = kps.iter().position(|k| k.node_id() != l6).unwrap();
    let mut core6 = core_as(&vset, me6);
    core6.tree.insert(x.clone());
    let b6 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(6),
        parent_qc: valid_qc.clone(),
        payload_hash: blake3_id(&b"p".to_vec()),
        author: l6,
        reconfig: None,
    };
    let out6 = core6.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, l6), &prop_of(b6, None))),
        0,
    );
    assert!(
        out6.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "control: a correctly-labelled parent_qc must be voted; got {out6:?}"
    );

    // Attack: SAME aggregate, round relabelled 5 -> 100. Verification uses
    // vote_digest(x_id, 100), which the signers never signed -> fails.
    let l101 = vset.leader(Round(101));
    let me101 = kps.iter().position(|k| k.node_id() != l101).unwrap();
    let mut core101 = core_as(&vset, me101);
    core101.tree.insert(x);
    let relabelled = QuorumCert {
        block_id: x_id,
        round: Round(100),
        agg: valid_qc.agg.clone(),
    };
    let b101 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(101),
        parent_qc: relabelled,
        payload_hash: blake3_id(&b"p".to_vec()),
        author: l101,
        reconfig: None,
    };
    let out101 = core101.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, l101), &prop_of(b101, None))),
        0,
    );
    assert!(
        !out101
            .iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "SECURITY: a round-relabelled (unverifiable) parent_qc must NOT be voted; got {out101:?}"
    );
}

/// HIGH (round-proof): a proposal whose round is NOT consecutive with its
/// parent_qc must carry a VALID TC for round-1; otherwise the round jump is
/// unjustified and the proposal is not voted. With a valid TC the jump is
/// voted as the positive control.
#[test]
fn nonconsecutive_round_needs_valid_tc() {
    let (kps, vset) = validators();
    let x = block_round1(vset.leader(Round(1)), b"x");
    let x_id = x.id();
    let pqc = qc_over(x_id, Round(3), &kps); // a valid QC at round 3

    // A valid TC for round 9: quorum of Domain::Timeout sigs over blake3(9).
    let tc_round = Round(9);
    let tc_sigs_take = 3;
    let valid_tc = tc_from(&kps, &vset, 0, tc_round, &pqc.clone(), tc_sigs_take);

    // Non-consecutive proposal: parent_qc at round 3, block at round 10.
    let l10 = vset.leader(Round(10));
    let me10 = kps.iter().position(|k| k.node_id() != l10).unwrap();
    let b10 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(10),
        parent_qc: pqc.clone(),
        payload_hash: blake3_id(&b"p".to_vec()),
        author: l10,
        reconfig: None,
    };

    // (1) No TC -> unjustified round jump -> no vote.
    let mut core1 = core_as(&vset, me10);
    core1.tree.insert(x.clone());
    let out1 = core1.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, l10), &prop_of(b10.clone(), None))),
        0,
    );
    assert!(
        !out1
            .iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "non-consecutive round without a TC must NOT be voted; got {out1:?}"
    );

    // (2) Positive control: a valid TC for round 9 justifies a vote.
    let mut core2 = core_as(&vset, me10);
    core2.tree.insert(x.clone());
    let out2 = core2.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, l10),
            &prop_of(b10, Some(valid_tc.clone())),
        )),
        0,
    );
    assert!(
        out2.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "non-consecutive round WITH a valid TC must be voted; got {out2:?}"
    );

    // (3) The same valid timeout aggregate cannot justify extending a QC
    // other than the TC's own high-QC. Before the parent-binding guard this
    // was voted and could finalize a sibling after a view change.
    let mut mismatched_tc = valid_tc.clone();
    mismatched_tc.high_extend = HighExtend::Qc(QuorumCert::genesis());
    let mut core3 = core_as(&vset, me10);
    core3.tree.insert(x);
    let out3 = core3.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, l10),
            &prop_of(
                Block {
                    header_version: BLOCK_HEADER_VERSION_V2,
                    height: 2,
                    timestamp_ms: 2,
                    epoch: 0,
                    round: Round(10),
                    parent_qc: pqc,
                    payload_hash: blake3_id(&b"mismatched-parent".to_vec()),
                    author: l10,
                    reconfig: None,
                },
                Some(mismatched_tc),
            ),
        )),
        0,
    );
    assert!(
        !out3
            .iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "a timeout proposal not extending tc.high_qc must NOT be voted; got {out3:?}"
    );
}

/// Positive control for the round-proof check: a non-consecutive proposal carrying a TC whose
/// aggregate does NOT verify (here sub-quorum, 2 of 3) must NOT be voted —
/// proving the verify_agg(TC) branch is load-bearing.
#[test]
fn nonconsecutive_round_with_subquorum_tc_is_not_voted() {
    let (kps, vset) = validators();
    let x_id = block_round1(vset.leader(Round(1)), b"x").id();
    let pqc = qc_over(x_id, Round(3), &kps);
    let tc_round = Round(9);
    // Only 2 timeout sigs — below quorum (3) — so verify_agg fails.
    let tc_sigs_take = 2;
    let bad_tc = tc_from(&kps, &vset, 0, tc_round, &pqc.clone(), tc_sigs_take);
    let l10 = vset.leader(Round(10));
    let me10 = kps.iter().position(|k| k.node_id() != l10).unwrap();
    let b10 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(10),
        parent_qc: pqc,
        payload_hash: blake3_id(&b"p".to_vec()),
        author: l10,
        reconfig: None,
    };
    let mut core = core_as(&vset, me10);
    let out = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, l10), &prop_of(b10, Some(bad_tc)))),
        0,
    );
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "a sub-quorum (unverifiable) TC must NOT justify the round; got {out:?}"
    );
}

/// Cross-epoch TC replay: a TC whose timeouts were signed in epoch 0 must NOT
/// verify in epoch 1 (timeout_digest binds the epoch; an epoch roll resets the
/// round counter). The same TC re-signed for epoch 1 is accepted as the positive control.
#[test]
fn cross_epoch_tc_replay_is_rejected() {
    let (kps, vset) = validators();
    let mut x = block_round1(vset.leader(Round(1)), b"x");
    x.epoch = 1;
    let x_id = x.id();
    let pqc = qc_over_in(1, x_id, Round(3), &kps);
    let l10 = vset.leader(Round(10));
    let me10 = kps.iter().position(|k| k.node_id() != l10).unwrap();
    // A core running in EPOCH 1 (as a replica).
    let core_epoch1 = |me_idx: usize| {
        let signer = TestSigner(Kp::from_seed(1 + me_idx as u64));
        let operator_pk = Kp::from_seed(999_999).pubkey_bytes();
        ConsensusCore::with_signer(CHAIN, 1, vset.clone(), 100, Box::new(signer), operator_pk)
    };
    let block_epoch1 = || Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 1,
        round: Round(10),
        parent_qc: pqc.clone(),
        payload_hash: blake3_id(&b"p".to_vec()),
        author: l10,
        reconfig: None,
    };
    let tc_for_epoch = |e: u64| tc_from(&kps, &vset, e, Round(9), &pqc, 3);

    // Replay an epoch-0 TC in epoch 1 -> rejected (no vote).
    let mut core = core_epoch1(me10);
    core.tree.insert(x.clone());
    let out = core.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, l10),
            &prop_of(block_epoch1(), Some(tc_for_epoch(0))),
        )),
        0,
    );
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "an epoch-0 TC replayed in epoch 1 must NOT be voted; got {out:?}"
    );

    // Positive control: a correctly epoch-1-signed TC IS voted.
    let mut core2 = core_epoch1(me10);
    core2.tree.insert(x);
    let out2 = core2.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, l10),
            &prop_of(block_epoch1(), Some(tc_for_epoch(1))),
        )),
        0,
    );
    assert!(
        out2.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "an epoch-1 TC in epoch 1 must be voted; got {out2:?}"
    );
}

#[test]
fn proposal_with_bad_author_sig_is_ignored() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let b = block_round1(leader1, b"payload-1");
    let prop = prop_of(b, None);
    // Signed by the WRONG key (a non-leader), so author verification fails.
    let wrong = kp_of(&kps, vset.leader(Round(2)));
    let signed = sign_proposal(wrong, &prop);

    let out = core.handle(Event::Proposal(signed), 0);
    assert!(
        out.is_empty(),
        "bad-author proposal must produce nothing; got {out:?}"
    );
}

// ---- Vote aggregation: vote aggregation -> QC -> rule-2 -> advance round ----

#[test]
fn quorum_of_votes_forms_qc_and_advances_round() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    // Collector is leader(2).
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);
    assert_eq!(core.me(), leader2);

    // The block being certified must be known to the collector.
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());

    // Feed 3 (= quorum) valid votes for b1 from 3 distinct validators.
    let mut last_round = core.round();
    for k in kps.iter().take(3) {
        let vote = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: k.node_id(),
        };
        let _ = core.handle(Event::Vote(sign_vote(k, &vote)), 0);
        last_round = core.round();
    }

    assert_eq!(core.high_qc().round, Round(1), "QC should be for round 1");
    assert_eq!(core.high_qc().block_id, b1.id(), "QC should certify b1");
    assert_eq!(last_round, Round(2), "core should have advanced to round 2");
}

#[test]
fn two_votes_below_quorum_do_not_advance() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());

    for k in kps.iter().take(2) {
        let vote = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: k.node_id(),
        };
        let _ = core.handle(Event::Vote(sign_vote(k, &vote)), 0);
    }
    assert_eq!(
        core.round(),
        Round(1),
        "two votes (< quorum) must not advance"
    );
    assert_eq!(core.high_qc().round, Round(0), "no QC should have formed");
}

// ---- Leader proposal path: leader proposal path ----

#[test]
fn leader_start_requests_payload_then_payload_ready_broadcasts_proposal() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut core = core_as(&vset, me_idx);
    assert_eq!(core.me(), leader1);

    // start(): leader -> CreatePayload{round:1}.
    let out = core.start();
    let asked = out
        .iter()
        .any(|c| matches!(c, Command::CreatePayload { round, .. } if *round == Round(1)));
    assert!(
        asked,
        "leader start should request a payload for round 1; got {out:?}"
    );

    // PayloadReady -> Broadcast(Proposal) for round 1, authored by me.
    let out = handle_payload_ready(&mut core, Round(1), b"payload-1".to_vec(), 0);
    let broadcast = out.iter().any(|c| {
        matches!(c,
            Command::Broadcast(ConsensusMessage::Proposal(sp))
                if sp.inner.tip.block.round == Round(1) && sp.inner.tip.block.author == leader1
        )
    });
    assert!(
        broadcast,
        "expected Broadcast(Proposal) for round 1; got {out:?}"
    );
}

#[test]
fn payload_ready_for_non_leader_is_ignored() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    // me is a replica for round 1.
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let out = core.handle(
        Event::PayloadReady {
            context: crate::command::ProposalBuildContext {
                epoch: 0,
                round: Round(1),
                parent: QuorumCert::genesis(),
                height: 1,
                timestamp_ms: 1,
                proposer: leader1,
            },
            payload: b"x".to_vec(),
        },
        0,
    );
    assert!(out.is_empty(), "non-leader must not propose; got {out:?}");
}

// ---- Timeout path: timeout -> TC -> advance round ----

#[test]
fn quorum_of_timeouts_forms_tc_and_advances_round() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    // 3 valid round-1 timeouts, each carrying the genesis high_qc.
    for k in kps.iter().take(3) {
        let t = timeout_msg(0, Round(1), QuorumCert::genesis(), k.node_id());
        let _ = core.handle(Event::RemoteTimeout(sign_timeout(k, &t)), 0);
    }
    assert_eq!(
        core.round(),
        Round(2),
        "quorum of timeouts should advance to round 2"
    );
}

/// A restart split the other way round: one validator holds the TC of a round
/// it has left, two others lost the timeouts they had collected for it and keep
/// timing it out; the fourth is down. The two lagging validators' timeouts are
/// answered with the leader's timeout for their round, they form the TC and
/// join it.
/// A stuck node answers a stale timeout only within STALE_ANSWER_WINDOW rounds of its
/// own: a faulty validator cannot make it sign one answer for every past round.
#[test]
fn a_stale_timeout_far_behind_is_not_answered() {
    let (_kps, vset) = validators();
    let mut ahead = core_as(&vset, 3);
    ahead.advance_round(Round(30), RoundExit::Certified, &mut Vec::new());
    let _ = ahead.handle(Event::LocalTimeout(Round(30)), 0);
    for (behind, answered) in [
        (30 - STALE_ANSWER_WINDOW, true),
        (30 - STALE_ANSWER_WINDOW - 1, false),
        (1, false),
    ] {
        let mut peer = core_as(&vset, 1);
        peer.advance_round(Round(behind), RoundExit::Certified, &mut Vec::new());
        let timeout = peer
            .handle(Event::LocalTimeout(Round(behind)), 0)
            .into_iter()
            .find_map(|command| match command {
                Command::Broadcast(ConsensusMessage::Timeout(timeout)) => Some(timeout),
                _ => None,
            })
            .expect("local timeout is broadcast");
        let sent = ahead
            .handle(Event::RemoteTimeout(timeout), 0)
            .iter()
            .any(|command| matches!(command, Command::Send(..)));
        assert_eq!(sent, answered, "a timeout for round {behind}");
    }
}

#[test]
fn validators_behind_a_round_another_left_catch_up_on_its_answer() {
    let (_kps, vset) = validators();
    let round = Round(20);
    let mut cores: Vec<_> = (0..4).map(|index| core_as(&vset, index)).collect();
    for core in &mut cores {
        core.advance_round(round, RoundExit::Certified, &mut Vec::new());
    }
    let timeout_of = |core: &mut ConsensusCore| {
        core.handle(Event::LocalTimeout(round), 0)
            .into_iter()
            .find_map(|command| match command {
                Command::Broadcast(ConsensusMessage::Timeout(timeout)) => Some(timeout),
                _ => None,
            })
            .expect("local timeout is broadcast")
    };
    let before: Vec<_> = (0..4).map(|index| timeout_of(&mut cores[index])).collect();
    // Validator 3 collects 0, 1 and 2: it forms the TC and moves on. Then the
    // others restart (they lose what they had collected) and validator 0 is down.
    for timeout in &before[0..3] {
        let _ = cores[3].handle(Event::RemoteTimeout(timeout.clone()), 0);
    }
    assert_eq!(cores[3].round(), Round(21));
    for index in [1, 2] {
        cores[index] = core_as(&vset, index);
        cores[index].advance_round(round, RoundExit::Certified, &mut Vec::new());
    }
    let again = [timeout_of(&mut cores[1]), timeout_of(&mut cores[2])];
    // 1 and 2 hear their own and each other's (the driver loops a broadcast back);
    // that is two of the three a TC needs.
    for index in [1, 2] {
        for timeout in &again {
            let _ = cores[index].handle(Event::RemoteTimeout(timeout.clone()), 0);
        }
    }
    assert_eq!((cores[1].round(), cores[2].round()), (round, round));
    // While validator 3 has not timed out round 21 it answers nothing.
    assert!(!cores[3]
        .handle(Event::RemoteTimeout(again[0].clone()), 0)
        .iter()
        .any(|command| matches!(command, Command::Send(..))));
    // Stuck in round 21 too, it answers each of them directly.
    let _ = cores[3].handle(Event::LocalTimeout(Round(21)), 0);
    for (index, timeout) in [(1usize, &again[0]), (2usize, &again[1])] {
        let commands = cores[3].handle(Event::RemoteTimeout(timeout.clone()), 0);
        let answer = commands
            .into_iter()
            .find_map(|command| match command {
                Command::Send(to, ConsensusMessage::Timeout(answer)) => {
                    assert_eq!(to, cores[index].me);
                    Some(answer)
                }
                _ => None,
            })
            .expect("the stale timeout is answered");
        assert_eq!(answer.inner.info.round, round);
        let _ = cores[index].handle(Event::RemoteTimeout(answer), 0);
        assert_eq!(
            cores[index].round(),
            Round(21),
            "validator {index} caught up"
        );
    }
    assert_eq!(
        cores[3].round(),
        Round(21),
        "answering does not move the leader"
    );
    // A timeout for the current round is not answered.
    let current = cores[1].handle(Event::LocalTimeout(Round(21)), 0);
    let current = current
        .into_iter()
        .find_map(|command| match command {
            Command::Broadcast(ConsensusMessage::Timeout(timeout)) => Some(timeout),
            _ => None,
        })
        .unwrap();
    assert!(!cores[3]
        .handle(Event::RemoteTimeout(current), 0)
        .iter()
        .any(|command| matches!(command, Command::Send(..))));
}

#[test]
fn split_restart_rounds_converge_after_f_plus_one_future_timeouts() {
    let (_kps, vset) = validators();
    let lower_round = Round(1_012);
    let higher_round = Round(1_013);
    let converged_round = Round(1_014);
    let mut cores: Vec<_> = (0..4).map(|index| core_as(&vset, index)).collect();

    // Model a restart split: validators 0/2 recovered one
    // round behind validators 1/3, and every validator timed out its local
    // restored round without forming a 3-of-4 TC.
    let mut initial_timeouts = Vec::new();
    for (index, core) in cores.iter_mut().enumerate() {
        let round = if index % 2 == 0 {
            lower_round
        } else {
            higher_round
        };
        core.advance_round(round, RoundExit::Certified, &mut Vec::new());
        let commands = core.handle(Event::LocalTimeout(round), 0);
        let timeout = commands
            .into_iter()
            .find_map(|command| match command {
                Command::Broadcast(ConsensusMessage::Timeout(timeout)) => Some(timeout),
                _ => None,
            })
            .expect("local timeout is broadcast");
        initial_timeouts.push(timeout);
    }

    // The lower round has only two signatures, so it cannot form a TC.
    for timeout in [initial_timeouts[0].clone(), initial_timeouts[2].clone()] {
        for core in &mut cores {
            let _ = core.handle(Event::RemoteTimeout(timeout.clone()), 0);
        }
    }
    assert_eq!(cores[0].round(), lower_round);
    assert_eq!(cores[2].round(), lower_round);
    assert_eq!(cores[1].round(), higher_round);
    assert_eq!(cores[3].round(), higher_round);

    // One future timeout is not enough to make any validator echo it.
    for core in &mut cores {
        let commands = core.handle(Event::RemoteTimeout(initial_timeouts[1].clone()), 0);
        assert!(
            !commands.iter().any(|command| matches!(
                command,
                Command::Broadcast(ConsensusMessage::Timeout(timeout))
                    if timeout.inner.info.round == higher_round
            )),
            "one future timeout must not pull a validator into its round: {commands:?}"
        );
    }

    // The second future timeout reaches weighted f+1 (=2 of 4). Only the
    // lower-round validators need to echo it, and their durable timeout
    // watermark must precede the broadcast.
    let mut echoes = Vec::new();
    for (index, core) in cores.iter_mut().enumerate() {
        let commands = core.handle(Event::RemoteTimeout(initial_timeouts[3].clone()), 0);
        let echo_index = commands.iter().position(|command| {
            matches!(
                command,
                Command::Broadcast(ConsensusMessage::Timeout(timeout))
                    if timeout.inner.info.round == higher_round
                        && timeout.inner.sender == core.me()
            )
        });
        if index % 2 == 0 {
            let echo_index =
                echo_index.expect("f+1 future timeouts must trigger a local timeout echo");
            let persist_index = commands
                .iter()
                .position(|command| {
                    matches!(
                        command,
                        Command::Persist(snapshot)
                            if snapshot.last_voted_round == higher_round
                    )
                })
                .expect("future timeout echo advances the durable vote watermark");
            assert!(
                persist_index < echo_index,
                "future timeout watermark must be durable before echo: {commands:?}"
            );
            let Command::Broadcast(ConsensusMessage::Timeout(echo)) = &commands[echo_index] else {
                unreachable!("echo index is a timeout broadcast")
            };
            echoes.push(echo.clone());
        } else {
            assert!(
                echo_index.is_none(),
                "a validator that already timed out the higher round must not echo twice"
            );
        }
    }
    assert_eq!(echoes.len(), 2);

    // Either echoed timeout is the third signature at the higher round.
    // Delivering the real core output forms the TC and converges all four
    // restored validators on the next round.
    for echo in echoes {
        for core in &mut cores {
            let _ = core.handle(Event::RemoteTimeout(echo.clone()), 0);
        }
    }
    for core in &cores {
        assert_eq!(
            core.round(),
            converged_round,
            "the split restart views must converge after the f+1 echo"
        );
    }
}

#[test]
fn local_timeout_for_current_round_broadcasts_timeout() {
    let (_kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    // core starts in round 1; a LocalTimeout(1) should broadcast a Timeout.
    let out = core.handle(Event::LocalTimeout(Round(1)), 0);
    let bcast = out.iter().any(
            |c| matches!(c, Command::Broadcast(ConsensusMessage::Timeout(st)) if st.inner.info.round == Round(1)),
        );
    assert!(
        bcast,
        "expected Broadcast(Timeout) for round 1; got {out:?}"
    );

    // New contract: the core re-arms its own round timer with backed-off
    // duration, so hosts only deliver timers — they never re-arm.
    let cmds = &out;
    let round = Round(1);
    assert!(
        cmds.iter()
            .any(|c| matches!(c, Command::SetTimer(r2, _) if *r2 == round)),
        "local timeout must re-arm the round timer: {cmds:?}"
    );

    // A stale timer for a round we are not in is ignored.
    let out = core.handle(Event::LocalTimeout(Round(99)), 0);
    assert!(
        out.is_empty(),
        "stale LocalTimeout must be ignored; got {out:?}"
    );
}

#[test]
fn local_timeout_blocks_a_same_round_vote() {
    let (kps, vset) = validators();
    let leader = vset.leader(Round(1));
    let me_idx = kps
        .iter()
        .position(|key| key.node_id() != leader)
        .expect("non-leader validator");
    let mut core = core_as(&vset, me_idx);

    let _ = core.handle(Event::LocalTimeout(Round(1)), 0);
    let proposal = prop_of(block_round1(leader, b"late-round-1"), None);
    let out = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader), &proposal)),
        0,
    );

    assert!(
        !out.iter()
            .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))),
        "a validator that timed out round 1 must not vote in round 1: {out:?}"
    );
}

#[test]
fn local_timeout_persists_the_vote_watermark_before_broadcast() {
    let (_kps, vset) = validators();
    let mut core = core_as(&vset, 0);

    let out = core.handle(Event::LocalTimeout(Round(1)), 0);
    let persist_index = out
        .iter()
        .position(|command| {
            matches!(
                command,
                Command::Persist(snapshot) if snapshot.last_voted_round == Round(1)
            )
        })
        .expect("timeout advances and persists the vote watermark");
    let timeout_index = out
        .iter()
        .position(|command| matches!(command, Command::Broadcast(ConsensusMessage::Timeout(_))))
        .expect("timeout is broadcast");

    assert!(
        persist_index < timeout_index,
        "the timeout watermark must be durable before its broadcast: {out:?}"
    );
}

// ---- (epoch-boundary safety): cross-epoch inbound guard ----

#[test]
fn proposal_from_wrong_epoch_is_dropped() {
    let (kps, vset) = validators();
    // any node as "me"; it will receive a round-1 proposal tagged epoch=1
    let mut core = core_as(&vset, 0);
    let leader = vset.leader(Round(1));
    let li = kps.iter().position(|k| k.node_id() == leader).unwrap();
    let mut b = block_round1(leader, b"x");
    b.epoch = 1; // wrong epoch (core is epoch 0)
    let prop = prop_of(b, None);
    let sig = kps[li].sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
    let cmds = core.handle(Event::Proposal(Signed { inner: prop, sig }), 0);
    assert!(
        cmds.is_empty(),
        "a proposal from the wrong epoch must be dropped (no Commands)"
    );
}

// ---- (epoch-boundary safety): epoch-ending vote guard (anti-fork) ----

#[test]
fn epoch_ending_rejects_ordinary_blocks_past_plus_one() {
    let (kps, vset) = validators();
    // Pick a node and drive it to a state where it WOULD vote for a round-3
    // proposal, then assert the epoch-ending guard suppresses the vote.
    let mut core = core_as(&vset, 0);
    // Simulate "a reconfig block was certified at round 1". The locked
    // value is deliberately present, proving an ordinary proposal cannot
    // exploit the retry exception.
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    core.pending_reconfig = Some(Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    });
    core.epoch_ending_round = Some(Round(1));

    // Build a round-3 proposal the core would otherwise act on: author it as
    // the real round-3 leader so the author/leader checks pass, and the only
    // thing standing between it and a Vote is the epoch-ending cap.
    let leader3 = vset.leader(Round(3));
    let l3i = kps.iter().position(|k| k.node_id() == leader3).unwrap();
    let mut b3 = block_round1(leader3, b"x");
    b3.round = Round(3);
    // Give it a valid TC for round 2 so it PASSES the round-proof (a
    // non-consecutive round needs a TC); otherwise the round-proof gate — not
    // the epoch-ending cap under test — would suppress the vote, making this
    // test vacuous.
    let tc2_sigs_take = 3;
    let tc2 = tc_from(
        &kps,
        &vset,
        0,
        Round(2),
        &QuorumCert::genesis(),
        tc2_sigs_take,
    );
    let prop = prop_of(b3, Some(tc2));
    let sig = kps[l3i].sign(Domain::Proposal, &proposal_signing_bytes(&CHAIN, &prop));
    let cmds = core.handle(Event::Proposal(Signed { inner: prop, sig }), 0);
    assert!(
        !cmds
            .iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "after a reconfig block at R0=1, an ordinary round-3 proposal must NOT be voted"
    );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn epoch_ending_votes_for_the_exact_locked_retry_after_timeout() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let locked = Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    };
    core.pending_reconfig = Some(locked.clone());
    core.epoch_ending_round = Some(Round(1));

    let leader3 = vset.leader(Round(3));
    let tc2_sigs_take = 3;
    let proposal = prop_of(
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 0,
            round: Round(3),
            parent_qc: QuorumCert::genesis(),
            payload_hash: blake3_id(&b"locked-retry".to_vec()),
            author: leader3,
            reconfig: Some(locked),
        },
        Some(tc_from(
            &kps,
            &vset,
            0,
            Round(2),
            &QuorumCert::genesis(),
            tc2_sigs_take,
        )),
    );
    let commands = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader3), &proposal)),
        0,
    );
    assert!(
            commands
                .iter()
                .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))),
            "the exact locked transition must remain live after the adjacent round timed out: {commands:?}"
        );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn timed_out_boundary_retry_produces_an_existing_wire_epoch_change_cert() {
    let (kps, vset) = validators();
    let me_idx = kps
        .iter()
        .position(|key| key.node_id() != vset.leader(Round(1)))
        .expect("a replica exists");
    let mut core = core_as(&vset, me_idx);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|key| (key.node_id(), key.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let locked = Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    };

    // R1: the first transition attempt obtains a QC.
    let first = make_reconfig_proposal(&kps, &vset, locked.clone(), b"first-boundary");
    let first_block = first.inner.tip.block.clone();
    let first_delivery = core.handle(Event::Proposal(first), 1);
    assert!(first_delivery
        .iter()
        .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))));
    let first_qc = qc_over(first_block.id(), Round(1), &kps);
    let mut first_qc_commands = Vec::new();
    assert!(core.process_qc(&first_qc, &mut first_qc_commands));
    assert_eq!(core.epoch_ending_round, Some(Round(1)));
    assert_eq!(core.pending_reconfig.as_ref(), Some(&locked));

    // R2 times out. R3 is justified by TC(R2), extends QC(R1), and carries
    // the exact same locked transition rather than an ordinary old-epoch block.
    let _ = core.handle(Event::LocalTimeout(Round(2)), 2);
    let timeout_signatures_take = 3;
    let retry = prop_of(
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 2,
            timestamp_ms: 2,
            epoch: 0,
            round: Round(3),
            parent_qc: first_qc.clone(),
            payload_hash: blake3_id(&b"retry-boundary".to_vec()),
            author: vset.leader(Round(3)),
            reconfig: Some(locked.clone()),
        },
        Some(tc_from(
            &kps,
            &vset,
            0,
            Round(2),
            &first_qc,
            timeout_signatures_take,
        )),
    );
    let retry_block = retry.tip.block.clone();
    let retry_delivery = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, retry.tip.block.author), &retry)),
        2,
    );
    assert!(retry_delivery
        .iter()
        .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))));
    let retry_qc = qc_over(retry_block.id(), Round(3), &kps);
    let mut retry_qc_commands = Vec::new();
    assert!(core.process_qc(&retry_qc, &mut retry_qc_commands));
    assert_eq!(core.epoch_ending_round, Some(Round(3)));

    // R4 is the adjacent commit vehicle for the retry. QC(R4) commits R3
    // through the unchanged two-chain rule. The original R1 transition is
    // an ancestor in the same commit batch, while R3 supplies an exact ECC.
    let child = prop_of(
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 3,
            timestamp_ms: 3,
            epoch: 0,
            round: Round(4),
            parent_qc: retry_qc,
            payload_hash: blake3_id(&b"retry-child".to_vec()),
            author: vset.leader(Round(4)),
            reconfig: Some(locked),
        },
        None,
    );
    let child_block = child.tip.block.clone();
    let child_delivery = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, child.tip.block.author), &child)),
        3,
    );
    assert!(child_delivery
        .iter()
        .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))));

    let commands = core.handle(
        Event::SyncApply {
            blocks: Vec::new(),
            commit_qc: qc_over(child_block.id(), Round(4), &kps),
        },
        3,
    );
    let inert = commands.iter().find_map(|command| match command {
        Command::Commit(committed) if committed.block.id() == first_block.id() => {
            Some(committed.two_chain)
        }
        _ => None,
    });
    assert_eq!(
        inert,
        Some(false),
        "the timed-out first attempt may become durable, but it is not the active boundary"
    );
    let exact = commands.iter().find_map(|command| match command {
        Command::Commit(committed)
            if committed.two_chain && committed.block.id() == retry_block.id() =>
        {
            Some(&committed.cert)
        }
        _ => None,
    });
    let exact = exact.expect("the retry must be the exact two-chain commit tail");
    let ecc = EpochChangeCert {
        reconfig_block: exact.block.clone(),
        child_block: exact.child.clone(),
        commit_qc: exact.commit_qc.clone(),
    };
    assert!(crate::verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
    assert!(
        commands.iter().all(|command| !matches!(
            command,
            Command::Send(_, _) | Command::Broadcast(_) | Command::CreatePayload { .. }
        )),
        "a batch that commits the transition must not publish old-epoch work: {commands:?}"
    );
}

#[test]
fn high_qc_block_is_the_certified_block() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    for k in kps.iter().take(3) {
        let vote = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: k.node_id(),
        };
        let _ = core.handle(Event::Vote(sign_vote(k, &vote)), 0);
    }
    assert_eq!(core.high_qc().block_id, b1.id());
    assert_eq!(
        core.high_qc_block().expect("certified block in tree").id(),
        b1.id()
    );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn first_proposal_carries_staged_reconfig() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut core = core_as(&vset, me_idx); // me = leader(1)
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let op = Kp::from_seed(999_999);
    let sig = op.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
    );
    let _ = core.handle(Event::RequestReconfig(next.clone(), sig), 0); // stage
    let _ = core.start();
    let out = handle_payload_ready(&mut core, Round(1), b"p".to_vec(), 0);
    let carried = out.iter().any(|c| {
        matches!(c,
            Command::Broadcast(ConsensusMessage::Proposal(sp))
                if sp.inner.tip.block.reconfig.as_ref().map(|r| &r.next_set) == Some(&next))
    });
    assert!(
        carried,
        "the first proposal must carry the staged reconfiguration; got {out:?}"
    );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn uncertified_reconfig_proposal_keeps_pending_request_retryable() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() == leader1)
        .expect("round-1 leader belongs to the validator set");
    let mut core = core_as(&vset, me_idx);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let signature = operator.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
    );
    let _ = core.handle(Event::RequestReconfig(next.clone(), signature.clone()), 0);
    let _ = core.start();

    let first = handle_payload_ready(&mut core, Round(1), b"first-attempt".to_vec(), 0);
    let first_proposal = first
        .iter()
        .find_map(|command| match command {
            Command::Broadcast(ConsensusMessage::Proposal(proposal))
                if proposal.inner.tip.block.reconfig.is_some() =>
            {
                Some(proposal.clone())
            }
            _ => None,
        })
        .expect("the first proposal carries the staged reconfiguration");

    assert!(
        core.pending_reconfig.is_some(),
        "building an uncertified proposal must retain the operator request"
    );
    let delivered = core.handle(Event::Proposal(first_proposal), 0);
    assert!(
        delivered
            .iter()
            .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))),
        "the legal reconfiguration proposal must reach the vote path: {delivered:?}"
    );
    assert_eq!(
        core.epoch_ending_round, None,
        "seeing a legal proposal without its QC must not close the epoch"
    );
    assert!(
        core.pending_reconfig.is_some(),
        "an unconfirmed proposal must leave the request available for retry"
    );

    // One proposal per round: a second payload for round 1 is not proposed,
    // and the request stays staged for the next round this node leads.
    let retry = handle_payload_ready(&mut core, Round(1), b"retry-attempt".to_vec(), 0);
    assert!(
        !retry
            .iter()
            .any(|command| matches!(command, Command::Broadcast(ConsensusMessage::Proposal(_)))),
        "a leader proposes once per round: {retry:?}"
    );
    assert_eq!(
        core.pending_reconfig
            .as_ref()
            .map(|reconfig| &reconfig.next_set),
        Some(&next),
        "the retained request must be available to a later proposal"
    );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn only_certified_reconfig_sets_ending_guard_and_clears_pending() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let signature = operator.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
    );
    let reconfig = Reconfig {
        next_set: next.clone(),
        evidence: Vec::new(),
        operator_sig: Some(signature.clone()),
        jail: None,
    };
    let proposal = make_reconfig_proposal(&kps, &vset, reconfig, b"certify-me");
    let reconfig_block = proposal.inner.tip.block.clone();

    let _ = core.handle(Event::RequestReconfig(next, signature), 0);
    let delivered = core.handle(Event::Proposal(proposal), 0);
    assert!(
        delivered
            .iter()
            .any(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_)))),
        "the authorized proposal must be accepted before certification: {delivered:?}"
    );
    assert_eq!(
        core.epoch_ending_round, None,
        "proposal acceptance alone must not close the epoch"
    );

    let unknown_qc = qc_over(blake3_id(&b"unknown-block".to_vec()), Round(1), &kps);
    let mut qc_out = Vec::new();
    assert!(core.process_qc(&unknown_qc, &mut qc_out));
    assert_eq!(
        core.epoch_ending_round, None,
        "a verified QC without a known reconfiguration block must not close the epoch"
    );
    assert!(
        core.pending_reconfig.is_some(),
        "a QC for an unknown block must not consume the pending request"
    );

    let certified_qc = qc_over(reconfig_block.id(), reconfig_block.round, &kps);
    assert!(core.process_qc(&certified_qc, &mut qc_out));
    assert_eq!(core.epoch_ending_round, Some(reconfig_block.round));
    assert_eq!(
        core.pending_reconfig.as_ref(),
        reconfig_block.reconfig.as_ref(),
        "certifying the transition must retain its exact value as the retry lock"
    );
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn leader_reemits_locked_reconfig_once_epoch_is_ending() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut core = core_as(&vset, me_idx);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let op = Kp::from_seed(999_999);
    let sig = op.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
    );
    let _ = core.handle(Event::RequestReconfig(next, sig), 0);
    core.epoch_ending_round = Some(Round(1));
    let _ = core.start();
    let out = handle_payload_ready(&mut core, Round(1), b"p".to_vec(), 0);
    let carried = out.iter().any(|c| {
        matches!(c,
            Command::Broadcast(ConsensusMessage::Proposal(sp)) if sp.inner.tip.block.reconfig.is_some())
    });
    assert!(
        carried,
        "an ending epoch must re-emit the locked reconfiguration until it commits; got {out:?}"
    );
}

// ---- Block sync application: SyncApply ----

/// A QC of the first three of `kps` over an epoch-`epoch` block.
fn qc_over_in(epoch: u64, block_id: Hash, round: Round, kps: &[Kp]) -> QuorumCert {
    let sigs: Vec<(NodeId, Vec<u8>)> = kps
        .iter()
        .take(3)
        .map(|k| {
            (
                k.node_id(),
                k.sign(
                    Domain::Vote,
                    &vote_digest(&CHAIN, epoch, &block_id, round).0,
                ),
            )
        })
        .collect();
    QuorumCert {
        block_id,
        round,
        agg: agg_of(&default_vset(), &sigs),
    }
}

fn qc_over(block_id: Hash, round: Round, kps: &[Kp]) -> QuorumCert {
    let sigs: Vec<(NodeId, Vec<u8>)> = kps
        .iter()
        .take(3)
        .map(|k| (k.node_id(), k.sign(Domain::Vote, &vd(&block_id, round).0)))
        .collect();
    QuorumCert {
        block_id,
        round,
        agg: agg_of(&default_vset(), &sigs),
    }
}

#[test]
fn sync_apply_ingests_and_commits_tip() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"s1".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"s2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let qc_b2 = qc_over(b2.id(), Round(2), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![b1.clone(), b2.clone()],
            commit_qc: qc_b2,
        },
        0,
    );
    assert!(
        out.iter()
            .any(|c| matches!(c, Command::Commit(cb) if cb.block.id() == b1.id())),
        "SyncApply must commit b1 through the two-chain rule; got {out:?}"
    );
    assert_eq!(core.high_qc().block_id, b2.id());
}

/// Every `Command::Commit` carries a linked commit certificate
/// assembled from the triggering QC inside `process_qc` — never
/// reconstructed from `high_qc` after the fact. Drives a 3-block commit and
/// checks each cert links (`child.parent_qc` certifies `block`, `commit_qc`
/// certifies `child`), that only the batch tail is a real 2-chain that
/// `verify_commit_cert` accepts, and — the anti-regression anchor — that the
/// tail's `commit_qc` is the *triggering* QC (round 4), NOT the higher,
/// stale `high_qc` (round 40) still pinned on the core. A future refactor
/// that rebuilds the cert from core state would put the round-40 QC in
/// `commit_qc` and fail the final assertion.
#[test]
fn commit_commands_carry_linked_certs() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);

    // (1) Pin high_qc to a stale, HIGHER-round QC over a block absent from
    //     the tree: it verifies (round != 0, valid agg) but commits nothing.
    let unknown = blake3_id(&b"unknown-r40".to_vec());
    let qc_x = qc_over(unknown, Round(40), &kps);
    let mut scratch = Vec::new();
    core.process_qc(&qc_x, &mut scratch);
    assert_eq!(
        core.high_qc().round,
        Round(40),
        "setup: high_qc pinned at 40"
    );

    // (2) Four adjacent-round blocks b1←b2←b3←b4 (rounds 1..=4).
    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"e1".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"e2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let b3 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(b2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"e3".to_vec()),
        author: vset.leader(Round(3)),
        reconfig: None,
    };
    let b4 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 4,
        epoch: 0,
        round: Round(4),
        parent_qc: qc_over(b3.id(), Round(3), &kps),
        payload_hash: blake3_id(&b"e4".to_vec()),
        author: vset.leader(Round(4)),
        reconfig: None,
    };
    let commit_qc = qc_over(b4.id(), Round(4), &kps);

    // (3) SyncApply ingests b1..=b4 then process_qc(commit_qc).
    //     update_on_qc(b4) targets b3 (adjacent parent); tree.commit(b3)
    //     yields [b1,b2,b3] since nothing was committed yet ⇒ 3-block batch.
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![b1.clone(), b2.clone(), b3.clone(), b4.clone()],
            commit_qc: commit_qc.clone(),
        },
        0,
    );

    let committed: Vec<_> = out
        .iter()
        .filter_map(|c| match c {
            Command::Commit(cb) => Some(cb),
            _ => None,
        })
        .collect();
    assert_eq!(
        committed.iter().map(|cb| cb.block.id()).collect::<Vec<_>>(),
        vec![b1.id(), b2.id(), b3.id()],
        "3-block commit chain, ancestors-first; got {out:?}"
    );

    // Every cert links structurally: `commit_qc` certifies `child`,
    // `child.parent_qc` certifies `block`, and `cert.block` is the committed
    // block.
    for cb in &committed {
        assert_eq!(cb.cert.block.id(), cb.block.id(), "cert.block == committed");
        assert_eq!(
            cb.cert.commit_qc.block_id,
            cb.cert.child.id(),
            "commit_qc certifies child"
        );
        assert_eq!(
            cb.cert.child.parent_qc.block_id,
            cb.cert.block.id(),
            "child.parent_qc certifies block"
        );
    }

    // Only the batch tail is a real (adjacent-round) 2-chain.
    assert!(
        !committed[0].two_chain && !committed[1].two_chain,
        "middle blocks carry linkage-level certs, not 2-chain"
    );
    let tail = committed[2];
    assert!(tail.two_chain, "batch tail is a real 2-chain");
    assert!(
        crate::verify_commit_cert(&CHAIN, &tail.cert, &vset),
        "tail cert must verify as a 2-chain commit"
    );

    // Anti-regression: the tail cert's commit_qc is the *triggering* QC
    // (round 4), NOT the stale high_qc (round 40) — which is unchanged.
    assert_eq!(
        tail.cert.commit_qc, commit_qc,
        "tail commit_qc == triggering QC"
    );
    assert_eq!(tail.cert.commit_qc.round, Round(4));
    assert_ne!(tail.cert.commit_qc, qc_x, "must NOT be the stale high_qc");
    assert_eq!(
        core.high_qc().round,
        Round(40),
        "high_qc still stale — commit did not read it"
    );
}

#[test]
fn sync_apply_rejects_wrong_epoch_blocks() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0); // epoch 0
    let mut b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 1,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"w1".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    let _ = &mut b1;
    let qc = qc_over(b1.id(), Round(1), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![b1],
            commit_qc: qc,
        },
        0,
    );
    assert!(
        out.is_empty(),
        "wrong-epoch SyncApply must be rejected (no commit); got {out:?}"
    );
}

// ---- Crash safety: SafetySnapshot + Command::Persist prepend + restore ----

/// Build a core with the given identity, optionally restoring safety state.
/// `me_idx` selects the validator (seeds `1..=4`, so seed `1 + me_idx`).
fn core_restored(
    vset: &ValidatorSet,
    me_idx: usize,
    restored: Option<SafetySnapshot>,
) -> ConsensusCore {
    let signer = TestSigner(Kp::from_seed(1 + me_idx as u64));
    let operator_pk = Kp::from_seed(999_999).pubkey_bytes();
    ConsensusCore::with_signer_restored(
        CHAIN,
        0,
        vset.clone(),
        100,
        Box::new(signer),
        restored.as_ref(),
        operator_pk,
    )
}

/// A restored snapshot with `last_voted_round` and a high QC of round
/// `qc_round` (an unverified stand-in: only its rank is read at
/// construction; its certificate is restored separately).
fn watermarks(last_voted_round: Round, qc_round: Round) -> SafetySnapshot {
    SafetySnapshot {
        last_voted_round,
        high_qc: QuorumCert {
            block_id: Hash([0xee; 32]),
            round: qc_round,
            agg: BlsAgg::empty(),
        },
        ..SafetySnapshot::genesis(0)
    }
}
#[test]
fn durable_tip_restores_tree_high_qc_and_start_round() {
    let (kps, vset) = validators();
    let b4 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 4,
        epoch: 0,
        round: Round(4),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"restart-b4".to_vec()),
        author: vset.leader(Round(4)),
        reconfig: None,
    };
    let b5 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 5,
        timestamp_ms: 5,
        epoch: 0,
        round: Round(5),
        parent_qc: qc_over(b4.id(), Round(4), &kps),
        payload_hash: blake3_id(&b"restart-b5".to_vec()),
        author: vset.leader(Round(5)),
        reconfig: None,
    };
    let commit_qc = qc_over(b5.id(), Round(5), &kps);
    let cert = CommitCert {
        block: b4.clone(),
        child: b5.clone(),
        commit_qc: commit_qc.clone(),
    };
    let start_round = Round(7);
    let me = vset.leader(start_round);
    let me_idx = kps.iter().position(|kp| kp.node_id() == me).unwrap();
    let mut core = core_restored(&vset, me_idx, Some(watermarks(Round(6), Round(4))))
        .with_chain_anchor(ChainAnchorV2::from_block(&b4));

    core.restore_committed_tip(&cert)
        .expect("valid durable tip");

    assert_eq!(core.round(), start_round);
    assert_eq!(core.high_qc(), &commit_qc);
    assert!(core.contains_block(&b4.id()));
    assert!(core.contains_block(&b5.id()));
    assert_eq!(core.high_qc_block(), Some(b5));
    let commands = core.start();
    assert!(commands
        .iter()
        .any(|command| matches!(command, Command::SetTimer(round, _) if *round == start_round)));
    // Round 7 does not follow QC5 and no TC for round 6 is held, so no
    // proposal of round 7 could be justified: the leader does not ask for one.
    assert!(!commands
        .iter()
        .any(|command| matches!(command, Command::CreatePayload { .. })));
    // Once a TC for round 6 reporting QC5 is held, it does.
    let mut core = core_restored(&vset, me_idx, Some(watermarks(Round(5), Round(4))))
        .with_chain_anchor(ChainAnchorV2::from_block(&b4));
    core.restore_committed_tip(&cert)
        .expect("valid durable tip");
    assert_eq!(core.round(), Round(6));
    let tc6 = tc_from(&kps, &vset, 0, Round(6), &commit_qc, 3);
    let mut out = Vec::new();
    core.process_tc(&tc6, &mut out);
    assert_eq!(core.round(), start_round);
    assert!(out.iter().any(|command| matches!(
        command,
        Command::CreatePayload { round, parent }
            if *round == start_round && parent == &commit_qc
    )));
}

#[test]
fn durable_tip_rejects_an_invalid_certificate_without_mutating_core() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"restart-invalid-b1");
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"restart-invalid-b2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let mut bad_qc = qc_over(b2.id(), Round(2), &kps);
    bad_qc.block_id = blake3_id(&b"not-b2".to_vec());
    let cert = CommitCert {
        block: b1.clone(),
        child: b2,
        commit_qc: bad_qc,
    };
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(3), Round(1))))
        .with_chain_anchor(ChainAnchorV2::from_block(&b1));

    assert!(core.restore_committed_tip(&cert).is_err());
    assert_eq!(core.round(), Round(1));
    assert_eq!(core.high_qc(), &QuorumCert::genesis());
    assert!(!core.contains_block(&b1.id()));
}

/// Extract the `SafetySnapshot` from a `Command::Persist` in a batch (if any).
fn persist_snapshot(cmds: &[Command]) -> Option<SafetySnapshot> {
    cmds.iter().find_map(|c| match c {
        Command::Persist(snap) => Some((**snap).clone()),
        _ => None,
    })
}

fn has_vote(cmds: &[Command]) -> bool {
    cmds.iter()
        .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_))))
}

/// When a `handle()` call changes the safety state, `Command::Persist(snap)`
/// is prepended (index 0) with the new snapshot, and the dependent Vote is
/// sequenced after it. A subsequent event that changes nothing emits no
/// Persist.
#[test]
fn prepend_persist_iff_safety_changed() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    // `me` is a replica (not the round-1 leader), so it votes on the proposal.
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != leader1)
        .expect("a non-leader exists");
    let mut core = core_restored(&vset, me_idx, None);

    let b = block_round1(leader1, b"payload-1");
    let prop = prop_of(b.clone(), None);
    let signed = sign_proposal(kp_of(&kps, leader1), &prop);

    let out = core.handle(Event::Proposal(signed), 0);

    // Voting set last_voted_round = R(1) -> safety changed -> Persist prepended.
    match &out[0] {
        Command::Persist(snap) => {
            assert_eq!(
                snap.last_voted_round,
                Round(1),
                "prepended snapshot must record the round just voted"
            );
            assert_eq!(snap.epoch, 0);
            assert_eq!(
                snap.high_tip.as_ref().map(Tip::id),
                Some(b.id()),
                "the record carries the tip the vote made this node's high tip"
            );
        }
        other => panic!("cmds[0] must be Command::Persist; got {other:?}"),
    }
    // The Vote must appear *after* the prepended Persist.
    let persist_at = 0usize;
    let vote_at = out
        .iter()
        .position(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_))))
        .expect("a Vote must be emitted");
    assert!(
        vote_at > persist_at,
        "Vote must be sequenced after the Persist; got {out:?}"
    );
    // Exactly one Persist, and it is at the front.
    assert_eq!(
        out.iter()
            .filter(|c| matches!(c, Command::Persist(_)))
            .count(),
        1
    );

    // A second event that does NOT change safety state -> no Persist.
    // Re-feeding the same round-1 proposal: make_vote returns None (round
    // <= last_voted_round), so neither last_voted nor preferred move.
    let signed_again = sign_proposal(kp_of(&kps, leader1), &prop);
    let out2 = core.handle(Event::Proposal(signed_again), 0);
    assert!(
        persist_snapshot(&out2).is_none(),
        "no safety change must emit no Persist; got {out2:?}"
    );
    assert!(
        !has_vote(&out2),
        "the re-fed proposal must not be voted again; got {out2:?}"
    );
}

/// Command scheduling: a proposal may both commit its certified grandparent and make
/// this replica vote for the proposal itself. The safety snapshot must be
/// durable first, but the vote and its timer do not depend on the local
/// append of that already-certified ancestor.
///
/// This is deliberately an ordering assertion, not just a presence check:
/// the earlier command ordering emitted Commit before Send(Vote), so this
/// test is the red proof for the latency-critical contract being changed.
#[test]
fn persist_then_vote_precedes_coemitted_commit() {
    let (kps, vset) = validators();
    let leader3 = vset.leader(Round(3));
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != leader3)
        .expect("a non-leader replica exists");
    let mut core = core_restored(&vset, me_idx, None);

    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"persist-order-b1".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"persist-order-b2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let b3 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(b2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"persist-order-b3".to_vec()),
        author: leader3,
        reconfig: None,
    };
    core.tree_insert_for_test(b1.clone());
    core.tree_insert_for_test(b2);

    let proposal = prop_of(b3, None);
    let out = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader3), &proposal)),
        0,
    );

    assert!(matches!(out.first(), Some(Command::Persist(_))), "{out:?}");
    let vote_at = out
        .iter()
        .position(|command| matches!(command, Command::Send(_, ConsensusMessage::Vote(_))))
        .expect("proposal must emit a vote");
    let commit_at = out
            .iter()
            .position(|command| {
                matches!(command, Command::Commit(committed) if committed.block.id() == b1.id())
            })
            .expect("proposal parent QC must commit b1");
    let timer_positions: Vec<usize> = out
        .iter()
        .enumerate()
        .filter_map(|(index, command)| matches!(command, Command::SetTimer(_, _)).then_some(index))
        .collect();

    assert!(
        timer_positions.iter().all(|index| *index < vote_at),
        "vote timers must be armed before outbound vote; got {out:?}"
    );
    assert!(
        vote_at < commit_at,
        "durable safety must precede Vote, but ancestor Commit must not delay Vote; got {out:?}"
    );
}

/// A1 — cross-crash no-double-vote: a core restored with `last_voted_round =
/// R` refuses to vote for a proposal at round R (rule ① monotone). Contrast:
/// a fresh core (`with_signer`, no restore) DOES vote for it — proving the
/// restored watermark is what blocks the re-vote.
#[test]
fn no_double_vote_after_restore() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != leader1)
        .expect("a non-leader exists");

    let b = block_round1(leader1, b"payload-1");
    let prop = prop_of(b.clone(), None);

    // Core 1 votes for Proposal@R(1); capture the persisted snapshot.
    let mut core1 = core_restored(&vset, me_idx, None);
    let out1 = core1.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader1), &prop)),
        0,
    );
    let snap = persist_snapshot(&out1).expect("voting must persist a snapshot");
    assert_eq!(snap.last_voted_round, Round(1));

    // Core 2 restored from that snapshot: same identity, last_voted = R(1).
    let mut core2 = core_restored(&vset, me_idx, Some(snap.clone()));
    core2
        .restore_safety_certificates(&snap.high_qc, None, snap.high_tip.as_ref())
        .expect("restored certificates");
    let out2 = core2.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader1), &prop)),
        0,
    );
    assert!(
        !has_vote(&out2),
        "restored core (last_voted=R) must NOT re-vote for Proposal@R; got {out2:?}"
    );
    // It also emits no Persist (no safety change happened).
    assert!(persist_snapshot(&out2).is_none());

    // Contrast: a FRESH core (no restore) DOES vote for the same proposal,
    // proving that restoration — not some other guard — is what blocked it.
    let mut fresh = core_restored(&vset, me_idx, None);
    let out_fresh = fresh.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader1), &prop)),
        0,
    );
    assert!(
        has_vote(&out_fresh),
        "a fresh (un-restored) core MUST vote for Proposal@R; got {out_fresh:?}"
    );
}

/// Cross-crash rank: a core that persisted a high QC, restored from that
/// snapshot, signs nothing until the certificate is restored, and then reports
/// at least that rank in its timeouts.
#[test]
fn a_restored_core_reports_at_least_its_persisted_rank() {
    let (kps, vset) = validators();
    let me_idx = 0usize;
    let mut core = core_restored(&vset, me_idx, None);
    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"l1".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"l2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let qc_b2 = qc_over(b2.id(), Round(2), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![b1.clone(), b2.clone()],
            commit_qc: qc_b2.clone(),
        },
        0,
    );
    let snap = persist_snapshot(&out).expect("a new high QC is persisted");
    assert_eq!(snap.high_qc, qc_b2);
    assert_eq!(snap.high_qc_block, Some(b2.clone()));
    assert_eq!(snap.rank(), Rank::Qc(Round(2)));

    // Restored from the snapshot but without its certificates: nothing signed.
    let mut restored = core_restored(&vset, me_idx, Some(snap.clone()));
    assert!(restored.certificates_missing());
    let round = restored.round();
    let out = restored.handle(Event::LocalTimeout(round), 0);
    assert!(!out.iter().any(|c| matches!(
        c,
        Command::Broadcast(_) | Command::Send(..) | Command::Persist(_)
    )));

    // With them restored, its timeout reports QC2.
    let mut restored = core_restored(&vset, me_idx, Some(snap.clone()));
    restored
        .restore_safety_certificates(&snap.high_qc, snap.high_qc_block.as_ref(), None)
        .expect("certificates");
    assert!(!restored.certificates_missing());
    let round = restored.round();
    assert_eq!(round, Round(3));
    let out = restored.handle(Event::LocalTimeout(round), 0);
    let reported = out.iter().find_map(|c| match c {
        Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t.inner.info.rank()),
        _ => None,
    });
    assert_eq!(reported, Some(Rank::Qc(Round(2))));
}

// ---- equivocation detection: equivocation detection in on_vote ----

/// Helper: extract an EquivocationProof from a command batch (if any).
fn find_equivocation(cmds: &[Command]) -> Option<azbft_types::evidence::EquivocationProof> {
    cmds.iter().find_map(|c| match c {
        Command::Equivocation(p) => Some(p.clone()),
        _ => None,
    })
}

/// Basic equivocation detection — one voter, two conflicting block_ids,
/// same (epoch, round). The proof must be emitted and must verify.
#[test]
fn equivocation_detected_emits_proof() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    // Collector is the round-2 leader.
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    // Pick any validator (not the collector itself) as the equivocator.
    let equivocator_kp = kps.iter().find(|k| k.node_id() != leader2).unwrap();
    let equivocator = equivocator_kp.node_id();

    let block_a = blake3_id(&b"block-a".to_vec());
    let block_b = blake3_id(&b"block-b".to_vec());
    // Ensure they are genuinely different (blake3 of distinct inputs — they are).
    assert_ne!(block_a, block_b);

    // Vote 1: vote for block_a.
    let vote_a = Vote {
        epoch: 0,
        block_id: block_a,
        round: Round(1),
        voter: equivocator,
    };
    let sv_a = sign_vote(equivocator_kp, &vote_a);
    let out1 = core.handle(Event::Vote(sv_a), 0);
    // First vote: no equivocation yet.
    assert!(
        find_equivocation(&out1).is_none(),
        "first vote must not emit equivocation; got {out1:?}"
    );

    // Vote 2: same voter, same round, DIFFERENT block_id → equivocation.
    let vote_b = Vote {
        epoch: 0,
        block_id: block_b,
        round: Round(1),
        voter: equivocator,
    };
    let sv_b = sign_vote(equivocator_kp, &vote_b);
    let out2 = core.handle(Event::Vote(sv_b), 0);
    let proof =
        find_equivocation(&out2).expect("second conflicting vote must emit Command::Equivocation");
    assert!(
        crate::evidence::verify_equivocation_proof(&CHAIN, &proof, &vset),
        "emitted proof must verify against the validator set"
    );
}

/// Adversarial-order test — form the QC first, then feed the
/// equivocator's (late) vote. Proves that the verify-hoist is necessary:
/// under the old ordering the late vote would be skipped by `qc_formed`
/// early-return and the equivocation would be silently missed.
#[test]
fn equivocation_detected_under_adversarial_order() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    // Build block X at round 1.
    let block_x = blake3_id(&b"block-x".to_vec());
    let block_y = blake3_id(&b"block-y".to_vec());
    assert_ne!(block_x, block_y);

    // Choose the equivocator as any validator not among the first-three (i.e.
    // outside the quorum that will form the QC for block X). We need at least
    // 4 validators (3 for quorum + 1 equivocator); our fixture has exactly 4.
    // The quorum voters are kps[0..3]; take a non-leader-2 from them for the
    // equivocator. Actually pick kps[3] as the equivocator and kps[0..3] for
    // the QC (kps[3] is one of the quorum members but we'll also use it to
    // equivocate — that's fine, it just makes the QC include its vote for X,
    // and the equivocation proof will carry its conflicting vote for Y).
    //
    // Simpler: use the first 3 validators (by index) to form the QC for X,
    // then feed the 4th validator's vote for X (first) and Y (second).
    // With 4 validators at stake=1 each and quorum=3, the QC forms after 3.
    let equivocator_kp = kps.iter().find(|k| k.node_id() != leader2).unwrap();
    let equivocator = equivocator_kp.node_id();

    // Use the OTHER 3 validators (not the equivocator) to form the QC for X.
    // We insert b1_actual into the tree so process_qc can commit against it.
    let b1_actual = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"payload-x".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: None,
    };
    core.tree_insert_for_test(b1_actual.clone());
    let block_x_id = b1_actual.id();
    let block_y_id = {
        // A genuinely different hash.
        let h = blake3_id(&b"block-y-distinct".to_vec());
        // Make sure it's different from block_x_id.
        if h == block_x_id {
            blake3_id(&b"block-y-alt".to_vec())
        } else {
            h
        }
    };

    // Feed votes for X from the 3 validators that are NOT the equivocator,
    // until the QC forms (quorum = 3, all stakes = 1).
    let non_equivocators: Vec<&Kp> = kps
        .iter()
        .filter(|k| k.node_id() != equivocator)
        .take(3)
        .collect();
    for kp in &non_equivocators {
        let v = Vote {
            epoch: 0,
            block_id: block_x_id,
            round: Round(1),
            voter: kp.node_id(),
        };
        let sv = sign_vote(kp, &v);
        let _out = core.handle(Event::Vote(sv), 0);
    }
    // QC for block_x should have formed and advanced the round.
    assert!(
        core.high_qc().block_id == block_x_id,
        "QC for block_x must have formed"
    );
    assert!(
        core.qc_formed.contains_key(&(Round(1), block_x_id)),
        "qc_formed must be set for (round=1, block_x)"
    );

    // A late first vote must still enter equivocation tracking after the QC
    // for its block has formed.
    let ev_x = Vote {
        epoch: 0,
        block_id: block_x_id,
        round: Round(1),
        voter: equivocator,
    };
    let sv_x = sign_vote(equivocator_kp, &ev_x);
    let out_x = core.handle(Event::Vote(sv_x), 0);
    assert!(
        find_equivocation(&out_x).is_none(),
        "first (late) vote for X must not yet trigger equivocation; got {out_x:?}"
    );

    // A conflicting second vote now yields an equivocation proof.
    let ev_y = Vote {
        epoch: 0,
        block_id: block_y_id,
        round: Round(1),
        voter: equivocator,
    };
    let sv_y = sign_vote(equivocator_kp, &ev_y);
    let out_y = core.handle(Event::Vote(sv_y), 0);
    let proof = find_equivocation(&out_y).expect(
        "late conflicting vote must still trigger Command::Equivocation even after qc_formed",
    );
    assert!(
        crate::evidence::verify_equivocation_proof(&CHAIN, &proof, &vset),
        "late-detected proof must verify"
    );
}

/// Honest validators (each voter votes at most once per round) must
/// never trigger equivocation detection.
#[test]
fn honest_votes_never_equivocate() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    let block_id = blake3_id(&b"honest-block".to_vec());

    // Each validator votes exactly once for the same block.
    let mut all_cmds: Vec<Command> = Vec::new();
    for kp in &kps {
        let v = Vote {
            epoch: 0,
            block_id,
            round: Round(1),
            voter: kp.node_id(),
        };
        let mut out = core.handle(Event::Vote(sign_vote(kp, &v)), 0);
        all_cmds.append(&mut out);
    }
    assert!(
            all_cmds.iter().all(|c| !matches!(c, Command::Equivocation(_))),
            "honest pattern (one vote per voter per round) must never emit Equivocation; got {all_cmds:?}"
        );
}

/// Feeding the identical vote twice (same voter, same block_id, same
/// sig) must NOT produce an equivocation proof (it's a duplicate, not a
/// double-sign).
#[test]
fn duplicate_same_vote_no_proof() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);

    let voter_kp = kps.iter().find(|k| k.node_id() != leader2).unwrap();
    let block_id = blake3_id(&b"dup-block".to_vec());
    let v = Vote {
        epoch: 0,
        block_id,
        round: Round(1),
        voter: voter_kp.node_id(),
    };
    let sv = sign_vote(voter_kp, &v);

    // Feed the SAME signed vote twice.
    let out1 = core.handle(Event::Vote(sv.clone()), 0);
    let out2 = core.handle(Event::Vote(sv), 0);
    assert!(
        find_equivocation(&out1).is_none(),
        "first delivery of a vote must not emit Equivocation; got {out1:?}"
    );
    assert!(
        find_equivocation(&out2).is_none(),
        "duplicate (same vote, same block_id) must NOT emit Equivocation; got {out2:?}"
    );
}

// ---- evidence authorization: on_proposal evidence gate ----

/// Build a valid EquivocationProof for `equivocator_kp` against `vset`,
/// using synthetic block hashes (not real blocks). This proves the equivocator
/// double-signed without needing a full block DAG.
fn make_equivocation_proof(equivocator_kp: &Kp) -> EquivocationProof {
    use azbft_types::evidence::EquivocationProof;
    use azbft_types::{blake3_id, Vote};

    let id_a = blake3_id(&b"eq-block-a".to_vec());
    let id_b = blake3_id(&b"eq-block-b".to_vec());
    // Ensure canonical order required by EquivocationProof::new.
    let (id_a, id_b) = if id_a <= id_b {
        (id_a, id_b)
    } else {
        (id_b, id_a)
    };
    let voter = equivocator_kp.node_id();
    let vote_a = Signed {
        inner: Vote {
            epoch: 0,
            block_id: id_a,
            round: Round(1),
            voter,
        },
        sig: equivocator_kp.sign(Domain::Vote, &vd(&id_a, Round(1)).0),
    };
    let vote_b = Signed {
        inner: Vote {
            epoch: 0,
            block_id: id_b,
            round: Round(1),
            voter,
        },
        sig: equivocator_kp.sign(Domain::Vote, &vd(&id_b, Round(1)).0),
    };
    EquivocationProof::new(vote_a, vote_b)
}

/// Evidence-based removal: A proposal whose reconfig carries FORGED/IRRELEVANT evidence
/// must be rejected by the on_proposal gate — the node must NOT emit a Vote.
///
/// The block is authored and signed by the real round leader so it passes the
/// author-signature check; the gate (`verify_removal_justified`) is what
/// rejects it.
#[test]
fn forged_evidence_removal_not_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    // `me` must be a replica (not the round-1 leader) so it votes on the proposal.
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    // Choose any validator as the purported equivocator.
    let equivocator_kp = kps.iter().find(|k| k.node_id() != leader1).unwrap();

    // Build a FORGED proof: valid sigs but the voter is NOT removed by the
    // reconfig (next_set keeps the equivocator in — so evidence is irrelevant).
    // `verify_removal_justified` catches: voter still in next_set → false.
    let proof = make_equivocation_proof(equivocator_kp);
    // next_set keeps ALL validators (equivocator NOT removed) → evidence irrelevant.
    let forged_rc = Reconfig {
        next_set: vset.clone(), // equivocator NOT removed → evidence irrelevant
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };

    let b = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"forged-payload".to_vec()),
        author: leader1,
        reconfig: Some(forged_rc),
    };
    let prop = prop_of(b, None);
    // Sign with the real leader key so the author-signature check passes.
    let signed = sign_proposal(kp_of(&kps, leader1), &prop);
    let out = core.handle(Event::Proposal(signed), 0);

    // The gate must have rejected: no Vote in output.
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "forged-evidence removal proposal must NOT produce a Vote; got {out:?}"
    );
}

/// Evidence-based removal: A proposal whose reconfig carries VALID, RELEVANT evidence
/// (the equivocator is removed by the reconfig) MUST be voted on. This is
/// the control case proving the gate doesn't over-reject.
#[cfg(feature = "operator-reconfig")]
#[test]
fn valid_evidence_removal_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    // `me` must be a replica (not the round-1 leader).
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    // Use one of the non-leader validators as the equivocator.
    let equivocator_kp = kps.iter().find(|k| k.node_id() != leader1).unwrap();
    let equivocator = equivocator_kp.node_id();

    // Build a VALID proof for the equivocator.
    let proof = make_equivocation_proof(equivocator_kp);

    // next_set removes the equivocator → evidence IS relevant.
    let next_set = vset.without(&equivocator);
    let valid_rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };

    let b = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"valid-removal-payload".to_vec()),
        author: leader1,
        reconfig: Some(valid_rc),
    };
    let prop = prop_of(b, None);
    // Sign with the real leader key so the author-signature check passes.
    let signed = sign_proposal(kp_of(&kps, leader1), &prop);
    let out = core.handle(Event::Proposal(signed), 0);

    // The gate must pass: a Vote must be emitted.
    assert!(
        out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "valid evidence-justified removal proposal MUST produce a Vote; got {out:?}"
    );
}

/// Consumed-evidence replay protection: a reconfig reusing an ALREADY-CONSUMED equivocation act must
/// NOT be voted (the double-slash gate). As a positive control, the identical
/// proof shape IS voted when NOT pre-consumed — that is `valid_evidence_removal_voted`
/// above, so the ONLY difference here is the pre-seeded consumed ledger.
#[test]
fn consumed_evidence_reuse_removal_not_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);
    let equivocator_kp = kps.iter().find(|k| k.node_id() != leader1).unwrap();
    let equivocator = equivocator_kp.node_id();
    let proof = make_equivocation_proof(equivocator_kp);
    // Pre-consume this exact act (as if an earlier reconfig already punished it).
    let v = proof.vote_a.inner.clone();
    let mut consumed = std::collections::BTreeSet::new();
    consumed.insert((v.voter, v.epoch, v.round.0));
    core.restore_consumed(consumed);
    // A second, otherwise-valid removal reusing the SAME proof → must be rejected.
    let rc = Reconfig {
        next_set: vset.without(&equivocator),
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let signed = make_reconfig_proposal(&kps, &vset, rc, b"reuse-consumed");
    let out = core.handle(Event::Proposal(signed), 0);
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "reused (already-consumed) evidence must NOT produce a Vote; got {out:?}"
    );
}

/// Consumed-evidence replay protection: committing a reconfig block records its carried evidence as
/// consumed (the commit-apply record). Drives a real `SyncApply` commit (same
/// shape as `commit_commands_carry_linked_certs`) so the `process_qc`
/// commit-apply path runs. Positive control: the key is absent before, present after.
#[cfg(feature = "operator-reconfig")]
#[test]
fn committed_reconfig_records_consumed_evidence() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let equivocator_kp = &kps[1];
    let equivocator = equivocator_kp.node_id();
    let proof = make_equivocation_proof(equivocator_kp);
    let key = {
        let v = &proof.vote_a.inner;
        (v.voter, v.epoch, v.round.0)
    };
    assert!(
        !core.consumed_evidence().contains(&key),
        "not consumed before the commit"
    );
    // b1 carries a removal reconfig justified by the proof; its adjacent
    // child b2 makes b1 the exact two-chain commit target.
    let rc = Reconfig {
        next_set: vset.without(&equivocator),
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"reconfig-with-evidence".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: Some(rc),
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"reconfig-descendant-two".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let commit_qc = qc_over(b2.id(), Round(2), &kps);
    let _ = core.handle(
        Event::SyncApply {
            blocks: vec![b1, b2],
            commit_qc,
        },
        0,
    );
    assert!(
        core.consumed_evidence().contains(&key),
        "committing the reconfig must record its evidence as consumed"
    );
}

// ---- Operator-signature gate adversarial tests ----

/// Helper: build a proposal block with the given reconfig, signed by the
/// real round-1 leader (so the author-signature check always passes). The
/// discriminator is entirely the reconfig authorization gate.
fn make_reconfig_proposal(
    kps: &[Kp],
    vset: &ValidatorSet,
    rc: Reconfig,
    payload: &[u8],
) -> Signed<Proposal> {
    let leader1 = vset.leader(Round(1));
    let b = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&payload.to_vec()),
        author: leader1,
        reconfig: Some(rc),
    };
    let prop = prop_of(b, None);
    sign_proposal(kp_of(kps, leader1), &prop)
}

fn voted(out: &[Command]) -> bool {
    out.iter()
        .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_))))
}

/// The current set minus its first member plus a newcomer (seed 5).
fn execution_next_set(kps: &[Kp]) -> ValidatorSet {
    let newcomer = Kp::from_seed(5);
    vset_from(
        kps.iter()
            .skip(1)
            .chain(std::iter::once(&newcomer))
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    )
}

fn execution_reconfig(next_set: ValidatorSet) -> Reconfig {
    Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    }
}

/// A follower of the round-1 leader, with execution owning the set from `from`.
fn execution_follower(kps: &[Kp], vset: &ValidatorSet, from: Option<u64>) -> ConsensusCore {
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(vset, me_idx);
    if let Some(from) = from {
        core.set_execution_reconfig_from(from);
    }
    core
}

/// From the handover height an unsigned reconfiguration that admits a new
/// member, and that the host staged, is voted; before it, or without a
/// handover, the same block is not.
#[cfg(feature = "operator-reconfig")]
#[test]
fn execution_owns_the_set_from_the_handover_height() {
    let (kps, vset) = validators();
    let proposal = || {
        make_reconfig_proposal(
            &kps,
            &vset,
            execution_reconfig(execution_next_set(&kps)),
            b"execution",
        )
    };

    let staged = Event::RequestExecutionReconfig(execution_next_set(&kps));
    let mut owned = execution_follower(&kps, &vset, Some(1));
    let _ = owned.handle(staged.clone(), 0);
    let out = owned.handle(Event::Proposal(proposal()), 0);
    assert!(voted(&out), "block 1 at the handover height: {out:?}");

    for from in [None, Some(2)] {
        let mut before = execution_follower(&kps, &vset, from);
        let _ = before.handle(staged.clone(), 0);
        let out = before.handle(Event::Proposal(proposal()), 0);
        assert!(!voted(&out), "handover {from:?}: {out:?}");
    }
}

/// Once execution owns the set, an operator signature no longer authorizes
/// anything, and neither do evidence or jail terms.
#[cfg(feature = "operator-reconfig")]
#[test]
fn execution_reconfig_carries_nothing_but_the_set() {
    let (kps, vset) = validators();
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let signed = Reconfig {
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        ..execution_reconfig(next.clone())
    };
    // The control: before the handover the operator path still works.
    let mut legacy = execution_follower(&kps, &vset, Some(2));
    let out = legacy.handle(
        Event::Proposal(make_reconfig_proposal(&kps, &vset, signed.clone(), b"op")),
        0,
    );
    assert!(
        voted(&out),
        "operator reconfig before the handover: {out:?}"
    );

    let jailed = Reconfig {
        jail: Some(JailRecord {
            offender: kps[3].node_id(),
            until_epoch: 1,
        }),
        ..execution_reconfig(next.clone())
    };
    let empty = execution_reconfig(vset_from(Vec::new()));
    for (name, rc) in [("operator", signed), ("jail", jailed), ("empty", empty)] {
        let mut owned = execution_follower(&kps, &vset, Some(1));
        let out = owned.handle(
            Event::Proposal(make_reconfig_proposal(&kps, &vset, rc, name.as_bytes())),
            0,
        );
        assert!(!voted(&out), "{name}: {out:?}");
    }
}

/// Proofs of possession are still required of every BLS key a set brings in.
#[test]
fn execution_reconfig_still_needs_proofs_of_possession() {
    let (kps, vset) = validators();
    let mut members = execution_next_set(&kps).members().to_vec();
    members[0].bls_pubkey = vec![1; 48];
    members[0].bls_pop = vec![2; 96];
    let rc = execution_reconfig(ValidatorSet::new_members(members));
    let mut owned = execution_follower(&kps, &vset, Some(1));
    // Staged, so only the missing proof of possession can refuse it.
    let _ = owned.handle(Event::RequestExecutionReconfig(rc.next_set.clone()), 0);
    let out = owned.handle(
        Event::Proposal(make_reconfig_proposal(&kps, &vset, rc, b"pop")),
        0,
    );
    assert!(!voted(&out), "{out:?}");
}

/// The host stages execution's set; the leader's next block carries it
/// unsigned. Without a handover height the request is ignored.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_staged_execution_set_rides_on_the_next_proposal() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let next = execution_next_set(&kps);
    let carried = |from: Option<u64>| {
        let mut core = core_as(&vset, me_idx);
        if let Some(from) = from {
            core.set_execution_reconfig_from(from);
        }
        let _ = core.handle(Event::RequestExecutionReconfig(next.clone()), 0);
        let _ = core.start();
        let out = handle_payload_ready(&mut core, Round(1), b"p".to_vec(), 0);
        out.iter().find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Proposal(sp)) => {
                Some(sp.inner.tip.block.reconfig.clone())
            }
            _ => None,
        })
    };
    assert_eq!(
        carried(Some(1)),
        Some(Some(execution_reconfig(next.clone())))
    );
    assert_eq!(carried(None), Some(None));
}

/// From the handover an operator request staged earlier is not proposed;
/// before it, it still is.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_staged_operator_request_is_dropped_from_the_handover() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let operator = Kp::from_seed(999_999);
    let sig = operator.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &vset, 0),
    );
    let carried = |from: u64| {
        let mut core = core_as(&vset, me_idx);
        core.set_execution_reconfig_from(from);
        let _ = core.handle(Event::RequestReconfig(vset.clone(), sig.clone()), 0);
        let _ = core.start();
        let out = handle_payload_ready(&mut core, Round(1), b"p".to_vec(), 0);
        let block = out.iter().find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Proposal(sp)) => {
                Some(sp.inner.tip.block.reconfig.clone())
            }
            _ => None,
        });
        (block, core.pending_reconfig.is_some())
    };
    assert_eq!(carried(1), (Some(None), false));
    let (before, staged) = carried(2);
    assert!(matches!(before, Some(Some(ref rc)) if rc.operator_sig.is_some()));
    assert!(staged);
}

/// An operator transition certified before the handover is retried after
/// it under the rules it was certified under.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_transition_locked_before_the_handover_can_still_end() {
    let (kps, vset) = validators();
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let operator = Kp::from_seed(999_999);
    let signed = Reconfig {
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        ..execution_reconfig(next)
    };
    let mut locked = execution_follower(&kps, &vset, Some(1));
    locked.pending_reconfig = Some(signed.clone());
    locked.epoch_ending_round = Some(Round(0));
    let out = locked.handle(
        Event::Proposal(make_reconfig_proposal(
            &kps,
            &vset,
            signed.clone(),
            b"retry",
        )),
        0,
    );
    assert!(voted(&out), "{out:?}");

    // Its leader still proposes the retry.
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut leader = core_as(&vset, me_idx);
    leader.set_execution_reconfig_from(1);
    leader.pending_reconfig = Some(signed.clone());
    leader.epoch_ending_round = Some(Round(0));
    let _ = leader.start();
    let out = handle_payload_ready(&mut leader, Round(1), b"p".to_vec(), 0);
    let carried = out.iter().find_map(|c| match c {
        Command::Broadcast(ConsensusMessage::Proposal(sp)) => {
            Some(sp.inner.tip.block.reconfig.clone())
        }
        _ => None,
    });
    assert_eq!(carried, Some(Some(signed)));
}

/// A certified execution transition, new members and all, is retried
/// under the execution rules.
#[test]
fn a_locked_execution_transition_is_retried() {
    let (kps, vset) = validators();
    let rc = execution_reconfig(execution_next_set(&kps));
    let mut locked = execution_follower(&kps, &vset, Some(1));
    locked.pending_reconfig = Some(rc.clone());
    locked.epoch_ending_round = Some(Round(0));
    let out = locked.handle(
        Event::Proposal(make_reconfig_proposal(&kps, &vset, rc, b"retry")),
        0,
    );
    assert!(voted(&out), "{out:?}");
}

/// A certified transition is locked: a later execution request cannot replace it.
#[test]
fn a_locked_transition_ignores_execution_requests() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    core.set_execution_reconfig_from(1);
    let locked = execution_reconfig(execution_next_set(&kps));
    core.pending_reconfig = Some(locked.clone());
    core.epoch_ending_round = Some(Round(1));
    let _ = core.handle(Event::RequestExecutionReconfig(vset.clone()), 0);
    assert_eq!(core.pending_reconfig, Some(locked));
}

/// Missing authorization: A reconfig with no operator_sig and no evidence MUST be rejected.
/// (Closes the old operator-authorized path unsigned-reconfig gap.)
#[test]
fn unsigned_reconfig_not_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let next_set = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let signed = make_reconfig_proposal(&kps, &vset, rc, b"unsigned-reconfig");
    let out = core.handle(Event::Proposal(signed), 0);

    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "unsigned reconfig with no evidence MUST NOT produce a Vote; got {out:?}"
    );
}

/// Invalid authorization: A reconfig with a forged/wrong operator_sig MUST be rejected.
#[test]
fn forged_operator_sig_not_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let next_set = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    // Sign over a DIFFERENT next_set (all 4 validators) — binding mismatch.
    let op = Kp::from_seed(999_999);
    let different_set = vset.clone(); // signing bytes over the wrong set
    let bad_sig = op.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &different_set, 0),
    );
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(bad_sig),
        jail: None,
    };
    let signed = make_reconfig_proposal(&kps, &vset, rc, b"forged-sig-reconfig");
    let out = core.handle(Event::Proposal(signed), 0);

    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "forged operator sig MUST NOT produce a Vote; got {out:?}"
    );
}

/// Valid authorization: A reconfig with a VALID operator signature MUST be voted on.
/// (Control case — the gate should not over-reject.)
#[cfg(feature = "operator-reconfig")]
#[test]
fn operator_signed_reconfig_voted() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let next_set = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let op = Kp::from_seed(999_999);
    let sig = op.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next_set, 0),
    );
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let signed = make_reconfig_proposal(&kps, &vset, rc, b"operator-signed-reconfig");
    let out = core.handle(Event::Proposal(signed), 0);

    assert!(
        out.iter()
            .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_)))),
        "operator-signed reconfig MUST produce a Vote; got {out:?}"
    );
}
// ===== epoch-boundary coverage =========================================
// Added after a mutation run found four behaviour changes with no test
// watching them. Each test below fails when the code it covers is reverted.

/// An operator-signed transition to `next_set`, valid for epoch 0 under the
/// operator key `core_as` installs.
fn boundary_reconfig(next_set: ValidatorSet) -> Reconfig {
    let operator = Kp::from_seed(999_999);
    let sig = operator.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &next_set, 0),
    );
    Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    }
}

#[cfg(feature = "operator-reconfig")]
fn sent_a_vote(out: &[Command]) -> bool {
    out.iter()
        .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_))))
}

#[cfg(feature = "operator-reconfig")]
fn emitted_a_commit(out: &[Command]) -> bool {
    out.iter().any(|c| matches!(c, Command::Commit(_)))
}

/// The `process_qc` conflict gate, reached by ordinary proposals.
///
/// A first review of this PR concluded the gate was unreachable — that
/// `on_proposal` always rejects a conflicting block before it can enter the
/// tree. Arrival order says otherwise: the reconfig check runs BEFORE
/// `tree.insert`, which runs BEFORE `process_qc`. So a proposal carrying
/// transition B whose parent QC certifies transition A passes the check
/// while nothing is locked yet, lands in the tree, and only then does the
/// same event lock this node on A. The tree now holds a certified block
/// whose reconfig differs from the lock, which is exactly what the gate is
/// for.
#[cfg(feature = "operator-reconfig")]
#[test]
fn boundary_conflict_gate_is_reached_by_proposal_arrival_order() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let a = boundary_reconfig(vset.without(&kps[0].node_id()));
    let b = boundary_reconfig(vset.without(&kps[1].node_id()));
    assert_ne!(a, b);

    let p1 = make_reconfig_proposal(&kps, &vset, a.clone(), b"conflict-r1");
    let b1 = p1.inner.tip.block.clone();
    let out1 = core.handle(Event::Proposal(p1), 1);
    assert!(sent_a_vote(&out1), "R1 must be voted");
    assert_eq!(core.epoch_ending_round, None, "nothing is locked after R1");

    let blk2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"conflict-r2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: Some(b.clone()),
    };
    let p2 = prop_of(blk2.clone(), None);
    let _ = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, blk2.author), &p2)),
        2,
    );
    assert!(
        core.contains_block(&blk2.id()),
        "the conflicting block reaches the tree — this is the premise"
    );
    assert_eq!(core.epoch_ending_round, Some(Round(1)), "locked on A@R1");
    assert_eq!(core.pending_reconfig.as_ref(), Some(&a));

    // An ordinary block extending QC(conflicting block) now hits the gate.
    let blk3 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(blk2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"conflict-r3".to_vec()),
        author: vset.leader(Round(3)),
        reconfig: None,
    };
    let p3 = prop_of(blk3.clone(), None);
    let out3 = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, blk3.author), &p3)),
        3,
    );
    assert!(
        !sent_a_vote(&out3),
        "the conflicting parent QC must not be voted on"
    );
    assert!(
        !emitted_a_commit(&out3),
        "no commit may ride the conflicting QC"
    );
    assert_eq!(
        core.pending_reconfig.as_ref(),
        Some(&a),
        "the locked transition must survive"
    );
    assert_eq!(
        core.epoch_ending_round,
        Some(Round(1)),
        "the boundary must not move to the conflicting attempt"
    );
    assert_eq!(
        core.high_qc().round,
        Round(1),
        "the conflicting QC must not be adopted"
    );
}

/// The same gate, reached by bulk sync — the path that makes deleting it
/// unsafe. `SyncApply` inserts blocks after header validation only; it has
/// no reconfig gate of its own, so `process_qc`'s is the only thing standing
/// between a synced conflicting transition and this node's lock.
#[cfg(feature = "operator-reconfig")]
#[test]
fn boundary_conflict_gate_is_reached_by_sync_apply() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let a = boundary_reconfig(vset.without(&kps[0].node_id()));
    let b = boundary_reconfig(vset.without(&kps[1].node_id()));

    let p1 = make_reconfig_proposal(&kps, &vset, a.clone(), b"sync-r1");
    let b1 = p1.inner.tip.block.clone();
    let _ = core.handle(Event::Proposal(p1), 1);
    let blk2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"sync-r2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: Some(a.clone()),
    };
    let p2 = prop_of(blk2.clone(), None);
    let _ = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, blk2.author), &p2)),
        2,
    );
    assert_eq!(core.epoch_ending_round, Some(Round(1)), "locked on A@R1");
    assert_eq!(core.pending_reconfig.as_ref(), Some(&a));

    let blk3 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(blk2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"sync-r3".to_vec()),
        author: vset.leader(Round(3)),
        reconfig: Some(b.clone()),
    };
    let commit_qc = qc_over(blk3.id(), Round(3), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![blk3.clone()],
            commit_qc,
        },
        3,
    );
    assert!(
        core.contains_block(&blk3.id()),
        "SyncApply inserts unconditionally — this is the premise"
    );
    assert!(
        !emitted_a_commit(&out),
        "a bulk-synced conflicting transition must not drive a commit"
    );
    assert_eq!(
        core.pending_reconfig.as_ref(),
        Some(&a),
        "the lock must not be replaced by a bulk-synced conflicting transition"
    );
    assert_eq!(
        core.epoch_ending_round,
        Some(Round(1)),
        "the boundary must not move to the synced attempt"
    );
}

/// The retired-epoch output filter, with a batch that carries real output.
///
/// The assertion this PR shipped for the filter checked a batch that had no
/// `Send`/`Broadcast`/`CreatePayload` in it at all, so it passed with or
/// without the filter. Here the boundary two-chain commit lands in the same
/// batch as this node's vote for the committing block, so the filter has
/// something to drop and removing it fails the test.
#[cfg(feature = "operator-reconfig")]
#[test]
fn boundary_commit_batch_drops_a_live_vote() {
    let (kps, vset) = validators();
    // `me` leads none of R1..R3, which keeps the dropped command a Send(Vote)
    // rather than a Broadcast of our own proposal.
    let me = vset.members()[0].node_id;
    assert_ne!(me, vset.leader(Round(1)));
    assert_ne!(me, vset.leader(Round(2)));
    assert_ne!(me, vset.leader(Round(3)));
    let me_idx = kps.iter().position(|k| k.node_id() == me).unwrap();
    let mut core = core_as(&vset, me_idx);

    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let locked = boundary_reconfig(next);

    let r1 = make_reconfig_proposal(&kps, &vset, locked.clone(), b"drop-r1");
    let r1_block = r1.inner.tip.block.clone();
    let _ = core.handle(Event::Proposal(r1), 1);
    let qc1 = qc_over(r1_block.id(), Round(1), &kps);

    let r2 = prop_of(
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 2,
            timestamp_ms: 2,
            epoch: 0,
            round: Round(2),
            parent_qc: qc1,
            payload_hash: blake3_id(&b"drop-r2".to_vec()),
            author: vset.leader(Round(2)),
            reconfig: Some(locked.clone()),
        },
        None,
    );
    let r2_block = r2.tip.block.clone();
    let _ = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, r2.tip.block.author), &r2)),
        2,
    );
    let qc2 = qc_over(r2_block.id(), Round(2), &kps);

    let r3 = prop_of(
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 3,
            timestamp_ms: 3,
            epoch: 0,
            round: Round(3),
            parent_qc: qc2,
            payload_hash: blake3_id(&b"drop-r3".to_vec()),
            author: vset.leader(Round(3)),
            reconfig: Some(locked),
        },
        None,
    );
    let commands = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, r3.tip.block.author), &r3)),
        3,
    );

    assert!(
        commands.iter().any(|c| matches!(
            c,
            Command::Commit(cb) if cb.two_chain && cb.block.reconfig.is_some()
        )),
        "precondition: this batch must carry the boundary two-chain commit; got {commands:?}"
    );
    assert!(
        commands.iter().all(|c| !matches!(c, Command::Send(_, _))),
        "a live vote survived the boundary-commit batch: {commands:?}"
    );
}

/// Once a transition is certified, a later operator request must not replace
/// it. Nodes receive operator requests at different moments; letting a late
/// one overwrite the lock would leave honest nodes retrying different values,
/// and a node would then reject the QC for the transition it certified itself.
///
/// Dropping the request is deliberate, not an oversight: the operator sees
/// exactly what it saw before this PR, and queuing it would mean a stale
/// request activating in an epoch nobody asked it for.
#[cfg(feature = "operator-reconfig")]
#[test]
fn late_operator_request_cannot_replace_the_certified_lock() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut core = core_as(&vset, me_idx);

    let a = boundary_reconfig(vset.without(&kps[0].node_id()));

    // Certify A: R1 carries it, R2 re-emits it and its QC(R1) locks us.
    let p1 = make_reconfig_proposal(&kps, &vset, a.clone(), b"late-r1");
    let b1 = p1.inner.tip.block.clone();
    let _ = core.handle(Event::Proposal(p1), 1);
    let blk2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"late-r2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: Some(a.clone()),
    };
    let p2 = prop_of(blk2.clone(), None);
    let _ = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, blk2.author), &p2)),
        2,
    );
    assert_eq!(core.epoch_ending_round, Some(Round(1)), "locked on A@R1");
    assert_eq!(core.pending_reconfig.as_ref(), Some(&a));

    // A well-formed, correctly signed request for a DIFFERENT set arrives late.
    let other = vset.without(&kps[1].node_id());
    let operator = Kp::from_seed(999_999);
    let other_sig = operator.sign(
        Domain::Reconfig,
        &azbft_types::reconfig_signing_bytes(&CHAIN, &other, 0),
    );
    let _ = core.handle(Event::RequestReconfig(other.clone(), other_sig), 2);

    assert_eq!(
        core.pending_reconfig.as_ref(),
        Some(&a),
        "a late operator request must not replace the certified transition"
    );

    // And the consequence that makes this load-bearing: we still accept the
    // retry of the transition we ourselves certified.
    let retry = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(blk2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"late-retry".to_vec()),
        author: vset.leader(Round(3)),
        reconfig: Some(a.clone()),
    };
    let p3 = prop_of(retry.clone(), None);
    let retry_id = retry.id();
    let out = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, retry.author), &p3)),
        3,
    );
    // The observable is admission, not the vote: this proposal's parent QC
    // completes the boundary two-chain, so the retired-epoch filter removes
    // our vote from this very batch (see
    // `boundary_commit_batch_drops_a_live_vote`). Admission into the tree is
    // what `on_proposal`'s reconfig gate decides, and that gate compares
    // against the lock — if a late request had replaced it, the retry of our
    // own certified transition would be turned away here.
    assert!(
        core.contains_block(&retry_id),
        "the retry of our own certified transition must still be admitted; got {out:?}"
    );
}

/// A synced batch whose reconfig sits on a deep ancestor applies no reconfig
/// effects — only the two-chain commit target does.
///
/// This shape used to be what `committed_reconfig_records_consumed_evidence`
/// exercised (b1..b4). That test was shortened to a two-block chain when the
/// `i + 1 == n` narrowing landed, which removed the only coverage that could
/// tell the old behaviour from the new one. Rather than restore an assertion
/// that is now false, this pins the new one. See the argument at the
/// narrowing for why the skipped effects are never lost on the active path.
#[cfg(feature = "operator-reconfig")]
#[test]
fn synced_deep_ancestor_reconfig_applies_no_effects() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let equivocator_kp = &kps[1];
    let proof = make_equivocation_proof(equivocator_kp);
    let key = {
        let v = &proof.vote_a.inner;
        (v.voter, v.epoch, v.round.0)
    };
    let operator = Kp::from_seed(999_999);
    let next = vset.without(&equivocator_kp.node_id());
    let removal = Reconfig {
        next_set: next.clone(),
        evidence: vec![proof],
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    };

    let b1 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"deep-one".to_vec()),
        author: vset.leader(Round(1)),
        reconfig: Some(removal),
    };
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"deep-two".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let b3 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 3,
        epoch: 0,
        round: Round(3),
        parent_qc: qc_over(b2.id(), Round(2), &kps),
        payload_hash: blake3_id(&b"deep-three".to_vec()),
        author: vset.leader(Round(3)),
        reconfig: None,
    };
    let b4 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 4,
        epoch: 0,
        round: Round(4),
        parent_qc: qc_over(b3.id(), Round(3), &kps),
        payload_hash: blake3_id(&b"deep-four".to_vec()),
        author: vset.leader(Round(4)),
        reconfig: None,
    };
    let b1_id = b1.id();
    let commit_qc = qc_over(b4.id(), Round(4), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![b1, b2, b3, b4],
            commit_qc,
        },
        0,
    );

    assert!(
        out.iter()
            .any(|c| matches!(c, Command::Commit(cb) if cb.block.id() == b1_id)),
        "precondition: the reconfig ancestor must actually be committed; got {out:?}"
    );
    assert!(
        out.iter().any(|c| matches!(
            c,
            Command::Commit(cb) if cb.block.id() == b1_id && !cb.two_chain
        )),
        "an ancestor is an inert attempt, not an epoch roll: {out:?}"
    );
    assert!(
        !core.consumed_evidence().contains(&key),
        "only the two-chain commit target may consume evidence"
    );
}

// ---- blockchain#95: votes to author + next leader; skip-absent leaders ----

/// A QC over `(block_id, round)` signed by exactly `signers`.
fn qc_by(block_id: Hash, round: Round, signers: &[&Kp]) -> QuorumCert {
    let sigs: Vec<(NodeId, Vec<u8>)> = signers
        .iter()
        .map(|k| (k.node_id(), k.sign(Domain::Vote, &vd(&block_id, round).0)))
        .collect();
    QuorumCert {
        block_id,
        round,
        agg: agg_of(&default_vset(), &sigs),
    }
}

fn vote_targets(out: &[Command]) -> Vec<NodeId> {
    out.iter()
        .filter_map(|c| match c {
            Command::Send(to, ConsensusMessage::Vote(_)) => Some(*to),
            _ => None,
        })
        .collect()
}

/// A vote goes to the next leader, which forms the QC on the happy path, and
/// also to the block's author. If the next leader is down the author still
/// certifies the block and carries that QC into the timeouts, so the block is
/// not orphaned by the view change.
#[test]
fn vote_goes_to_the_block_author_and_the_next_leader() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let leader2 = vset.leader(Round(2));
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != leader1 && k.node_id() != leader2)
        .unwrap();
    let mut core = core_as(&vset, me_idx);
    let b = block_round1(leader1, b"payload-1");
    let out = core.handle(
        Event::Proposal(sign_proposal(kp_of(&kps, leader1), &prop_of(b, None))),
        0,
    );
    let mut targets = vote_targets(&out);
    targets.sort();
    let mut want = vec![leader1, leader2];
    want.sort();
    assert_eq!(
        targets, want,
        "one vote each to the author and the next leader"
    );
}

/// The author's copy of the vote is enough to certify its own block: with the
/// next leader silent, the author collects a quorum, forms the QC and moves on
/// with it as `high_qc`.
#[test]
fn the_author_certifies_its_block_from_the_extra_votes() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let author_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut author = core_as(&vset, author_idx);
    author.start();
    let b = block_round1(leader1, b"payload-1");
    author.tree_insert_for_test(b.clone());
    for kp in kps.iter().filter(|k| k.node_id() != vset.leader(Round(2))) {
        let vote = Vote {
            epoch: 0,
            block_id: b.id(),
            round: Round(1),
            voter: kp.node_id(),
        };
        author.handle(Event::Vote(sign_vote(kp, &vote)), 0);
    }
    assert_eq!(author.high_qc().block_id, b.id());
    assert_eq!(author.round(), Round(2));
}

/// Four validators where `absent` signs nothing. Returns `(b1, b2)` with b2's
/// parent QC (the liveness QC of round 3) signed by the other three.
fn chain_without(kps: &[Kp], vset: &ValidatorSet, absent: NodeId) -> (Block, Block) {
    let present: Vec<&Kp> = kps.iter().filter(|k| k.node_id() != absent).collect();
    let b1 = block_round1(vset.leader(Round(1)), b"b1");
    let b2 = Block {
        height: 2,
        timestamp_ms: 2,
        round: Round(2),
        parent_qc: qc_by(b1.id(), Round(1), &present),
        payload_hash: blake3_id(&b"b2".to_vec()),
        author: vset.leader(Round(2)),
        ..b1.clone()
    };
    (b1, b2)
}

fn round3_block(kps: &[Kp], b2: &Block, author: NodeId, absent: NodeId) -> Block {
    let present: Vec<&Kp> = kps.iter().filter(|k| k.node_id() != absent).collect();
    Block {
        height: 3,
        timestamp_ms: 3,
        round: Round(3),
        parent_qc: qc_by(b2.id(), Round(2), &present),
        payload_hash: blake3_id(&b"b3".to_vec()),
        author,
        ..b2.clone()
    }
}

/// Under round_robin_skip_absent the round of a validator missing from the
/// liveness QC belongs to the next member in schedule order: its own proposal
/// is refused and the skip leader's is voted. The same proposal from the
/// absent base leader is voted under plain round robin (control).
#[test]
fn skip_absent_round_belongs_to_the_next_present_member() {
    let (kps, vset) = validators();
    let absent = vset.leader(Round(3));
    let skip = vset.leader(Round(4));
    let (b1, b2) = chain_without(&kps, &vset, absent);
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != absent && k.node_id() != skip)
        .unwrap();
    let propose = |mode: LeaderSchedule, author: NodeId| {
        let mut core = core_as(&vset, me_idx);
        core.set_leader_mode(mode);
        core.tree_insert_for_test(b1.clone());
        core.tree_insert_for_test(b2.clone());
        let b3 = round3_block(&kps, &b2, author, absent);
        core.handle(
            Event::Proposal(sign_proposal(kp_of(&kps, author), &prop_of(b3, None))),
            0,
        )
    };
    assert!(has_vote(&propose(LeaderSchedule::RoundRobin, absent)));
    assert!(!has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsent,
        absent
    )));
    assert!(has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsent,
        skip
    )));
    assert!(!has_vote(&propose(LeaderSchedule::RoundRobin, skip)));
}

/// The skip leader is the one that builds round 3: the votes on b2 are routed
/// to it (b2's parent QC already shows the absence), it forms the QC, and on
/// entering round 3 it asks for a payload. The absent base leader would not.
#[test]
fn skip_leader_collects_the_votes_and_builds_the_round() {
    let (kps, vset) = validators();
    let absent = vset.leader(Round(3));
    let skip = vset.leader(Round(4));
    let (b1, b2) = chain_without(&kps, &vset, absent);

    // a replica voting on b2 routes to the skip leader and to b2's author
    let voter_idx = kps
        .iter()
        .position(|k| k.node_id() != absent && k.node_id() != skip && k.node_id() != b2.author)
        .unwrap();
    let mut voter = core_as(&vset, voter_idx);
    voter.set_leader_mode(LeaderSchedule::RoundRobinSkipAbsent);
    voter.tree_insert_for_test(b1.clone());
    let out = voter.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, b2.author),
            &prop_of(b2.clone(), None),
        )),
        0,
    );
    let targets = vote_targets(&out);
    assert!(
        targets.contains(&skip) && !targets.contains(&absent),
        "{targets:?}"
    );

    let skip_idx = kps.iter().position(|k| k.node_id() == skip).unwrap();
    let mut leader = core_as(&vset, skip_idx);
    leader.set_leader_mode(LeaderSchedule::RoundRobinSkipAbsent);
    leader.start();
    leader.tree_insert_for_test(b1.clone());
    leader.tree_insert_for_test(b2.clone());
    let mut out = Vec::new();
    for kp in kps.iter().filter(|k| k.node_id() != absent) {
        let vote = Vote {
            epoch: 0,
            block_id: b2.id(),
            round: Round(2),
            voter: kp.node_id(),
        };
        out.extend(leader.handle(Event::Vote(sign_vote(kp, &vote)), 0));
    }
    assert_eq!(leader.round(), Round(3));
    assert!(
        out.iter()
            .any(|c| matches!(c, Command::CreatePayload { round, .. } if *round == Round(3))),
        "the skip leader builds round 3; got {out:?}"
    );
    let parent = leader.high_qc().clone();
    assert!(leader
        .proposal_build_context(Round(3), &parent, 0)
        .is_some());
    assert_eq!(leader.current_leader(), Some(skip));
}

/// Deliver a QC naming the last block of `chain`, then the chain itself as a
/// fetched page (child first). `Err` is the reason the core halted on;
/// `Ok(true)` says a certified block connected although its author failed this
/// core's (configured) leader schedule: a local check, which the quorum that
/// certified the block overrules.
fn fill_from(
    core: &mut ConsensusCore,
    qc: &QuorumCert,
    chain: &[Block],
) -> Result<bool, crate::command::ConnectFault> {
    let mut out = Vec::new();
    assert!(core.process_qc(qc, &mut out));
    let before = core.local_check_overrides();
    let blocks = chain.iter().rev().cloned().collect();
    let out = core.handle(Event::AncestorsFetched { blocks }, 0);
    if let Some(halt) = core.safety_halt() {
        return Err(halt.reason);
    }
    let last = chain.last().expect("a chain").id();
    assert!(core.contains_block(&last), "{out:?}");
    Ok(core.local_check_overrides() > before)
}

/// The connect cascade checks each author against the parent it extends: the
/// third block's liveness QC is the second block's parent QC.
#[test]
fn fill_checks_skip_absent_authors() {
    let (kps, vset) = validators();
    let absent = vset.leader(Round(3));
    let skip = vset.leader(Round(4));
    let (b1, b2) = chain_without(&kps, &vset, absent);
    let present: Vec<&Kp> = kps.iter().filter(|k| k.node_id() != absent).collect();
    let import = |author: NodeId| {
        let mut core = core_as(&vset, 0);
        core.set_leader_mode(LeaderSchedule::RoundRobinSkipAbsent);
        let b3 = round3_block(&kps, &b2, author, absent);
        let target = qc_by(b3.id(), Round(3), &present);
        fill_from(&mut core, &target, &[b1.clone(), b2.clone(), b3])
    };
    assert_eq!(import(absent), Ok(true));
    assert_eq!(import(skip), Ok(false));
}

/// blockchain#174, as a live chain reaches it: b2's parent QC lacks `absent`, the base
/// leader of round 3, so round 3 legitimately goes to the next member, `late` (the base
/// leader of round 4). b3's own parent QC then lacks `late`'s vote, which reached the
/// quorum last. Returns `(b1, b2, b3, late, skip)`, `skip` being round 5's base leader.
fn chain_with_a_late_author(
    kps: &[Kp],
    vset: &ValidatorSet,
) -> (Block, Block, Block, NodeId, NodeId) {
    let absent = vset.leader(Round(3));
    let late = vset.leader(Round(4));
    let (b1, b2) = chain_without(kps, vset, absent);
    let b3 = round3_block(kps, &b2, late, late);
    (b1, b2, b3, late, vset.leader(Round(5)))
}

fn round4_block(kps: &[Kp], b3: &Block, author: NodeId) -> Block {
    let signers: Vec<&Kp> = kps.iter().collect();
    Block {
        height: 4,
        timestamp_ms: 4,
        round: Round(4),
        parent_qc: qc_by(b3.id(), Round(3), &signers),
        payload_hash: blake3_id(&b"b4".to_vec()),
        author,
        ..b3.clone()
    }
}

/// Under a `*Parent` schedule the parent's author keeps its own base round although its
/// vote is missing from the liveness QC; under the earlier schedule it loses the round to
/// the next member (control).
#[test]
fn parent_present_proposal_from_the_parent_author_is_voted() {
    let (kps, vset) = validators();
    let (b1, b2, b3, late, skip) = chain_with_a_late_author(&kps, &vset);
    let me_idx = kps
        .iter()
        .position(|k| k.node_id() != late && k.node_id() != skip)
        .unwrap();
    let propose = |mode: LeaderSchedule, author: NodeId| {
        let mut core = core_as(&vset, me_idx);
        core.set_leader_mode(mode);
        core.tree_insert_for_test(b1.clone());
        core.tree_insert_for_test(b2.clone());
        core.tree_insert_for_test(b3.clone());
        core.handle(
            Event::Proposal(sign_proposal(
                kp_of(&kps, author),
                &prop_of(round4_block(&kps, &b3, author), None),
            )),
            0,
        )
    };
    assert!(has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsentParent,
        late
    )));
    assert!(!has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsentParent,
        skip
    )));
    assert!(!has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsent,
        late
    )));
    assert!(has_vote(&propose(
        LeaderSchedule::RoundRobinSkipAbsent,
        skip
    )));
}

/// A replica voting on b3 routes its vote to round 4's leader, computed from b3's parent
/// QC and b3's author: the late author itself under a `*Parent` schedule, the next member
/// under the earlier one.
#[test]
fn parent_present_routes_the_vote_to_the_parent_author() {
    let (kps, vset) = validators();
    let (b1, b2, b3, late, skip) = chain_with_a_late_author(&kps, &vset);
    let voter_idx = kps
        .iter()
        .position(|k| k.node_id() != late && k.node_id() != skip)
        .unwrap();
    let targets = |mode: LeaderSchedule| {
        let mut voter = core_as(&vset, voter_idx);
        voter.set_leader_mode(mode);
        voter.tree_insert_for_test(b1.clone());
        voter.tree_insert_for_test(b2.clone());
        let out = voter.handle(
            Event::Proposal(sign_proposal(kp_of(&kps, late), &prop_of(b3.clone(), None))),
            0,
        );
        vote_targets(&out)
    };
    let parent_present = targets(LeaderSchedule::RoundRobinSkipAbsentParent);
    assert!(
        parent_present.contains(&late) && !parent_present.contains(&skip),
        "{parent_present:?}"
    );
    let earlier = targets(LeaderSchedule::RoundRobinSkipAbsent);
    assert!(earlier.contains(&skip), "{earlier:?}");
}

/// The connect cascade checks each author against its parent's author too: under a
/// `*Parent` schedule b4 by the late author is the valid ancestry and by the next member it
/// is not; the earlier schedule decides the other way round.
#[test]
fn parent_present_fill_accepts_the_parent_author() {
    let (kps, vset) = validators();
    let (b1, b2, b3, late, skip) = chain_with_a_late_author(&kps, &vset);
    let signers: Vec<&Kp> = kps.iter().collect();
    let import = |mode: LeaderSchedule, author: NodeId| {
        let mut core = core_as(&vset, 0);
        core.set_leader_mode(mode);
        let b4 = round4_block(&kps, &b3, author);
        let target = qc_by(b4.id(), Round(4), &signers);
        fill_from(
            &mut core,
            &target,
            &[b1.clone(), b2.clone(), b3.clone(), b4],
        )
    };
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsentParent, late),
        Ok(false)
    );
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsentParent, skip),
        Ok(true)
    );
    assert_eq!(import(LeaderSchedule::RoundRobinSkipAbsent, late), Ok(true));
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsent, skip),
        Ok(false)
    );
}

/// The first fetched block's parent is already connected: its author counts as present
/// too.
#[test]
fn parent_present_fill_counts_the_anchor_author() {
    let (kps, vset) = validators();
    let (b1, b2, b3, late, skip) = chain_with_a_late_author(&kps, &vset);
    let signers: Vec<&Kp> = kps.iter().collect();
    let import = |mode: LeaderSchedule, author: NodeId| {
        let mut core = core_as(&vset, 0);
        core.set_leader_mode(mode);
        core.tree_insert_for_test(b1.clone());
        core.tree_insert_for_test(b2.clone());
        core.tree_insert_for_test(b3.clone());
        let b4 = round4_block(&kps, &b3, author);
        let target = qc_by(b4.id(), Round(4), &signers);
        fill_from(&mut core, &target, &[b4])
    };
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsentParent, late),
        Ok(false)
    );
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsentParent, skip),
        Ok(true)
    );
    assert_eq!(
        import(LeaderSchedule::RoundRobinSkipAbsent, skip),
        Ok(false)
    );
}

/// The chain B1 <- B2 <- B3 with QCs over each (QC3 commits B2), and a
/// replica that voted all three and then timed out round 4.
struct CommittedPrefix {
    kps: Vec<Kp>,
    vset: ValidatorSet,
    b1: Block,
    b2: Block,
    qc1: QuorumCert,
    qc2: QuorumCert,
    qc3: QuorumCert,
    replica: ConsensusCore,
}

fn committed_prefix() -> CommittedPrefix {
    let (kps, vset) = validators();
    let mk = |round: u64, height: u64, parent_qc: QuorumCert, tag: &[u8]| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height * 10,
        epoch: 0,
        round: Round(round),
        parent_qc,
        payload_hash: blake3_id(&tag.to_vec()),
        author: vset.leader(Round(round)),
        reconfig: None,
    };
    let b1 = mk(1, 1, QuorumCert::genesis(), b"b1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let b2 = mk(2, 2, qc1.clone(), b"b2");
    let qc2 = qc_over(b2.id(), Round(2), &kps);
    let b3 = mk(3, 3, qc2.clone(), b"b3");
    let qc3 = qc_over(b3.id(), Round(3), &kps);

    let mut collector = core_as(&vset, 0);
    for b in [&b1, &b2, &b3] {
        collector.tree.insert((*b).clone());
    }
    let mut out = Vec::new();
    assert!(collector.process_qc(&qc3, &mut out));
    assert!(out
        .iter()
        .any(|c| matches!(c, Command::Commit(cb) if cb.block.id() == b2.id())));

    let me = (0..4)
        .find(|i| kps[*i].node_id() != vset.leader(Round(5)))
        .unwrap();
    let mut replica = core_as(&vset, me);
    for b in [&b1, &b2, &b3] {
        let _ = replica.handle(
            Event::Proposal(sign_proposal(
                kp_of(&kps, b.author),
                &prop_of((*b).clone(), None),
            )),
            100,
        );
    }
    let _ = replica.handle(Event::LocalTimeout(Round(4)), 100);
    assert_eq!(replica.high_qc().round, Round(2));
    CommittedPrefix {
        kps,
        vset,
        b1,
        b2,
        qc1,
        qc2,
        qc3,
        replica,
    }
}

/// A round-5 proposal at height 2 extending `parent_qc`, under `tc`.
fn round5_proposal(
    p: &CommittedPrefix,
    parent_qc: &QuorumCert,
    tc: TimeoutCert,
) -> (Block, Signed<Proposal>) {
    let parent = if parent_qc.round == Round(1) {
        &p.b1
    } else {
        &p.b2
    };
    let block = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: parent.height + 1,
        timestamp_ms: parent.timestamp_ms + 5,
        epoch: 0,
        round: Round(5),
        parent_qc: parent_qc.clone(),
        payload_hash: blake3_id(&b"round-5".to_vec()),
        author: p.vset.leader(Round(5)),
        reconfig: None,
    };
    let signed = sign_proposal(
        kp_of(&p.kps, block.author),
        &prop_of(block.clone(), Some(tc)),
    );
    (block, signed)
}

fn voted_for(out: &[Command], block: &Block) -> bool {
    out.iter().any(|c| {
        matches!(
            c,
            Command::Send(_, ConsensusMessage::Vote(v)) if v.inner.block_id == block.id()
        )
    })
}

/// A proposal justified by a timeout certificate must extend a QC at least as
/// high as every high QC its TC's signers reported. Validators that voted B3
/// report QC2 in their round-4 timeouts, so a certificate built from them can
/// only justify a proposal extending QC2 (or higher), never one extending QC1
/// — which would be a sibling of the committed B2.
#[test]
fn tc_justified_proposal_must_extend_the_certified_high_qc() {
    let p = committed_prefix();
    let honest_tc = tc_from(&p.kps, &p.vset, 0, Round(4), &p.qc2, 3);

    // (1) Relabelling the certificate with the lower QC1 does not verify.
    let mut lower_label = honest_tc.clone();
    lower_label.high_extend = HighExtend::Qc(p.qc1.clone());
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, lower_label);
    let mut replica = committed_prefix().replica;
    let out = replica.handle(Event::Proposal(proposal), 100);
    assert!(!voted_for(&out, &sibling), "relabelled certificate");

    // (2) Regrouping the signatures under the lower rank does not verify.
    let mut regrouped = honest_tc.clone();
    regrouped.groups[0].high_qc_round = Round(1);
    regrouped.high_extend = HighExtend::Qc(p.qc1.clone());
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, regrouped);
    let mut replica = committed_prefix().replica;
    let out = replica.handle(Event::Proposal(proposal), 100);
    assert!(!voted_for(&out, &sibling), "regrouped certificate");

    // (3) The genuine certificate cannot justify extending QC1 either.
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, honest_tc.clone());
    let mut replica = committed_prefix().replica;
    let out = replica.handle(Event::Proposal(proposal), 100);
    assert!(
        !voted_for(&out, &sibling),
        "proposal below the certified high QC"
    );

    // Positive control: the same certificate justifies extending QC2.
    let (child, proposal) = round5_proposal(&p, &p.qc2, honest_tc);
    let mut replica = committed_prefix().replica;
    let out = replica.handle(Event::Proposal(proposal), 100);
    assert!(
        voted_for(&out, &child),
        "extending the certified high QC is voted"
    );
}

/// The TC rule holds on its own: a validator that never saw QC2 refuses a
/// proposal extending QC1 when the certificate's signers reported QC2, and
/// votes it when they reported QC1.
#[test]
fn tc_rule_rejects_extending_below_the_reported_high_qc_without_a_lock() {
    let p = committed_prefix();
    let lagging_idx = (0..4)
        .find(|i| p.kps[*i].node_id() != p.vset.leader(Round(5)))
        .unwrap();
    let make_lagging = || {
        let mut lagging = core_as(&p.vset, lagging_idx);
        let _ = lagging.handle(
            Event::Proposal(sign_proposal(
                kp_of(&p.kps, p.b1.author),
                &prop_of(p.b1.clone(), None),
            )),
            100,
        );
        lagging.tree_insert_for_test(p.b2.clone());
        assert_eq!(lagging.high_qc().round, Round(0));
        lagging
    };

    let reported_qc2 = tc_from(&p.kps, &p.vset, 0, Round(4), &p.qc2, 3);
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, reported_qc2);
    let out = make_lagging().handle(Event::Proposal(proposal), 100);
    assert!(!voted_for(&out, &sibling));

    let reported_qc1 = tc_from(&p.kps, &p.vset, 0, Round(4), &p.qc1, 3);
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, reported_qc1);
    let out = make_lagging().handle(Event::Proposal(proposal), 100);
    assert!(voted_for(&out, &sibling), "positive control");
}

/// A validator that learns QC3 only after the others timed out of round 4
/// (their timeouts report QC2) still votes the round-5 proposal extending QC2
/// under that timeout certificate, although its high QC is now round 3: there
/// is no lock gating votes.
#[test]
fn a_late_certificate_above_the_timeout_certificate_does_not_block_its_proposal() {
    let p = committed_prefix();
    let reported_qc2 = tc_from(&p.kps, &p.vset, 0, Round(4), &p.qc2, 3);
    let late = || {
        let mut replica = committed_prefix().replica;
        let mut out = Vec::new();
        assert!(replica.process_qc(&p.qc3, &mut out));
        assert_eq!(replica.high_qc().round, Round(3));
        // The monitored two-chain lock is QC3's block's parent round.
        assert_eq!(replica.safety.preferred_round, Round(2));
        replica
    };
    let (child, proposal) = round5_proposal(&p, &p.qc2, reported_qc2.clone());
    let out = late().handle(Event::Proposal(proposal), 100);
    assert!(
        voted_for(&out, &child),
        "the certificate justifies the parent"
    );

    // The certificate must still reach the parent: signers that reported QC2
    // cannot justify extending QC1.
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, reported_qc2);
    let out = late().handle(Event::Proposal(proposal), 100);
    assert!(!voted_for(&out, &sibling));
}

/// Safety and tail-fork resistance under a withheld certificate. B2 is
/// committed: QC3 over its child B3 formed from the votes of the three honest
/// validators (and was withheld from them), so each of them holds B3 as its
/// tip. They time out reporting it, and their own timeouts form a real
/// certificate whose highest extension is the tip B3. The Byzantine leader of
/// the next round proposes a sibling of B2 (extending QC1), or a fresh block
/// on QC2 without an NEC, under that certificate. Every honest validator
/// refuses both; the re-proposal of B3 is voted.
#[test]
fn honest_timeouts_keep_a_committed_block_on_every_timeout_certified_chain() {
    let (kps, vset) = validators();
    let mk = |round: u64, height: u64, parent_qc: QuorumCert, tag: &[u8]| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height * 10,
        epoch: 0,
        round: Round(round),
        parent_qc,
        payload_hash: blake3_id(&tag.to_vec()),
        author: vset.leader(Round(round)),
        reconfig: None,
    };
    let b1 = mk(1, 1, QuorumCert::genesis(), b"b1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let b2 = mk(2, 2, qc1.clone(), b"b2");
    let qc2 = qc_over(b2.id(), Round(2), &kps);
    let b3 = mk(3, 3, qc2.clone(), b"b3");
    let byzantine = vset.leader(Round(4));
    let honest: Vec<usize> = (0..4).filter(|i| kps[*i].node_id() != byzantine).collect();
    let mut cores: Vec<ConsensusCore> = honest.iter().map(|i| core_as(&vset, *i)).collect();
    for core in cores.iter_mut() {
        for b in [&b1, &b2, &b3] {
            let out = core.handle(
                Event::Proposal(sign_proposal(
                    kp_of(&kps, b.author),
                    &prop_of(b.clone(), None),
                )),
                100,
            );
            assert!(
                voted_for(&out, b),
                "every honest validator votes {:?}",
                b.round
            );
        }
        assert_eq!(core.high_qc().round, Round(2));
    }
    // QC3 over B3 (from the three honest votes) commits B2; it is withheld.
    let round = cores[0].round();
    assert_eq!(round, Round(3));
    let timeouts: Vec<Signed<Timeout>> = cores
        .iter_mut()
        .flat_map(|core| core.handle(Event::LocalTimeout(round), 100))
        .filter_map(|command| match command {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(timeouts.len(), 3);
    let mut collector = core_as(&vset, honest[0]);
    for t in &timeouts {
        let _ = collector.handle(Event::RemoteTimeout(t.clone()), 100);
    }
    let tc = collector
        .high_tc
        .clone()
        .expect("the honest timeouts form a certificate");
    assert_eq!(tc.round, round);

    let sibling = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 25,
        epoch: 0,
        round: Round(4),
        parent_qc: qc1,
        payload_hash: blake3_id(&b"sibling".to_vec()),
        author: byzantine,
        reconfig: None,
    };
    let proposal = sign_proposal(kp_of(&kps, byzantine), &prop_of(sibling.clone(), Some(tc)));
    for core in cores.iter_mut() {
        let out = core.handle(Event::Proposal(proposal.clone()), 100);
        assert!(
            !voted_for(&out, &sibling),
            "a sibling of the committed block"
        );
    }
    // A fresh block on QC2 drops the tip B3: it needs an NEC, which the
    // honest voters of B3 do not give.
    let child = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 3,
        timestamp_ms: 35,
        epoch: 0,
        round: Round(4),
        parent_qc: qc2,
        payload_hash: blake3_id(&b"child".to_vec()),
        author: byzantine,
        reconfig: None,
    };
    let tc = *proposal.inner.last_round_tc.clone().unwrap();
    assert_eq!(tc.high_tip().map(Tip::id), Some(b3.id()));
    let proposal = sign_proposal(
        kp_of(&kps, byzantine),
        &prop_of(child.clone(), Some(tc.clone())),
    );
    for core in cores.iter_mut() {
        let out = core.handle(Event::Proposal(proposal.clone()), 100);
        assert!(!voted_for(&out, &child), "a fresh block past the tip");
    }
    // Positive control: re-proposing B3 unchanged under the certificate.
    let reproposal = Proposal {
        epoch: 0,
        round: Round(4),
        tip: tc.high_tip().unwrap().clone(),
        last_round_tc: Some(Box::new(tc)),
    };
    let reproposal = sign_proposal(kp_of(&kps, byzantine), &reproposal);
    for core in cores.iter_mut() {
        let out = core.handle(Event::Proposal(reproposal.clone()), 100);
        assert!(voted_for(&out, &b3), "the re-proposed tip is voted");
    }
}

/// The lock is a monitor, not a gate: a proposal whose parent is below the
/// monitored two-chain lock is still voted when it is valid, and counted.
/// B3 is certified in round 4 (a re-proposal), which raises the lock to
/// QC2's round without committing B2, so the proposal still extends the
/// committed root (a block conflicting with the root is never connected).
#[test]
fn a_valid_vote_below_the_monitored_lock_is_cast_and_counted() {
    let p = committed_prefix();
    let mut replica = committed_prefix().replica;
    let mut out = Vec::new();
    let late_qc3 = qc_over(p.qc3.block_id, Round(4), &p.kps);
    assert!(replica.process_qc(&late_qc3, &mut out));
    assert!(!out.iter().any(|c| matches!(c, Command::Commit(_))));
    assert_eq!(replica.safety.preferred_round, Round(2));
    // A TC for round 4 that reports QC1 as the highest extension (a valid
    // certificate formed without the holders of QC2/QC3).
    let reported_qc1 = tc_from(&p.kps, &p.vset, 0, Round(4), &p.qc1, 3);
    let (sibling, proposal) = round5_proposal(&p, &p.qc1, reported_qc1);
    let out = replica.handle(Event::Proposal(proposal), 100);
    assert!(voted_for(&out, &sibling));
    assert_eq!(replica.votes_below_lock(), 1);
}

// ---- BLS-only signing, chain binding and optimistic batch verification ----

fn vote_for(k: &Kp, block_id: Hash, round: Round) -> Signed<Vote> {
    sign_vote(
        k,
        &Vote {
            epoch: 0,
            block_id,
            round,
            voter: k.node_id(),
        },
    )
}

/// The collector of round-1 votes (leader of round 2), with b1 in its tree.
fn round1_collector() -> (Vec<Kp>, ValidatorSet, ConsensusCore, Block) {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    (kps, vset, core, b1)
}

fn emits_signed_output(out: &[Command]) -> bool {
    out.iter().any(|c| {
        matches!(
            c,
            Command::Send(_, _) | Command::Broadcast(_) | Command::CreatePayload { .. }
        )
    })
}

#[test]
fn a_core_over_a_set_without_valid_proofs_of_possession_never_signs() {
    let (kps, vset) = validators();
    let mut members = vset.members().to_vec();
    members[1].bls_pop = vec![0; 96];
    let broken = ValidatorSet::new_members(members);
    let leader1 = broken.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut core = core_as(&broken, me_idx);
    assert_eq!(
        core.signing_blocked(),
        Some(SigningBlocked::ValidatorSetWithoutValidPops)
    );
    assert!(!emits_signed_output(&core.start()));
    assert!(!emits_signed_output(
        &core.handle(Event::LocalTimeout(Round(1)), 0)
    ));
    // A member without a BLS key at all is rejected the same way.
    let mut members = vset.members().to_vec();
    members[2].bls_pubkey.clear();
    members[2].bls_pop.clear();
    let keyless = core_as(&ValidatorSet::new_members(members), me_idx);
    assert_eq!(
        keyless.signing_blocked(),
        Some(SigningBlocked::ValidatorSetWithoutValidPops)
    );
}

#[test]
fn a_core_whose_vote_key_is_not_its_registered_key_never_signs() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let mut identity = Kp::from_seed(1 + me as u64);
    identity.0.bls = azbft_crypto::bls::BlsSecretKey::from_seed(77_777);
    let mut core = ConsensusCore::with_signer(
        CHAIN,
        0,
        vset.clone(),
        100,
        Box::new(TestSigner(identity)),
        Kp::from_seed(999_999).pubkey_bytes(),
    );
    assert_eq!(
        core.signing_blocked(),
        Some(SigningBlocked::VoteKeyMismatch)
    );
    assert!(!emits_signed_output(&core.start()));
    // The control: the same identity with its registered key signs.
    let mut ok = core_as(&vset, me);
    assert_eq!(ok.signing_blocked(), None);
    assert!(emits_signed_output(&ok.start()));
}

#[test]
fn votes_signed_for_another_genesis_hash_do_not_form_a_qc() {
    let (kps, _vset, mut core, b1) = round1_collector();
    for k in kps.iter().take(4) {
        let digest = vote_digest(&Hash([0x5a; 32]), 0, &b1.id(), Round(1));
        let vote = Signed {
            inner: Vote {
                epoch: 0,
                block_id: b1.id(),
                round: Round(1),
                voter: k.node_id(),
            },
            sig: k.sign(Domain::Vote, &digest.0),
        };
        let _ = core.handle(Event::Vote(vote), 0);
    }
    assert_eq!(core.high_qc().round, Round(0));
    assert_eq!(core.round(), Round(1));
}

#[test]
fn an_invalid_vote_in_the_quorum_batch_is_dropped_and_the_next_valid_vote_completes_it() {
    let (kps, vset, mut core, b1) = round1_collector();
    let _ = core.handle(Event::Vote(vote_for(&kps[0], b1.id(), Round(1))), 0);
    let _ = core.handle(Event::Vote(vote_for(&kps[1], b1.id(), Round(1))), 0);
    // kps[2] "votes" with a signature over another block: decodable, invalid.
    let mut forged = vote_for(&kps[2], Hash([9; 32]), Round(1));
    forged.inner.block_id = b1.id();
    let _ = core.handle(Event::Vote(forged), 0);
    assert_eq!(core.round(), Round(1), "two valid votes are not a quorum");
    let _ = core.handle(Event::Vote(vote_for(&kps[3], b1.id(), Round(1))), 0);
    assert_eq!(core.round(), Round(2));
    let qc = core.high_qc().clone();
    assert_eq!(qc.block_id, b1.id());
    assert!(!qc
        .agg
        .signers
        .contains(vset.index_of(&kps[2].node_id()).unwrap()));
    assert!(verify_agg(&qc.agg, &vd(&b1.id(), Round(1)), Domain::Vote, &vset).is_ok());
}

#[test]
fn a_forged_vote_cannot_crowd_out_the_real_vote_of_the_same_voter() {
    let (kps, _vset, mut core, b1) = round1_collector();
    let mut forged = vote_for(&kps[2], Hash([9; 32]), Round(1));
    forged.inner.block_id = b1.id();
    let _ = core.handle(Event::Vote(forged), 0);
    let _ = core.handle(Event::Vote(vote_for(&kps[2], b1.id(), Round(1))), 0);
    let _ = core.handle(Event::Vote(vote_for(&kps[0], b1.id(), Round(1))), 0);
    let _ = core.handle(Event::Vote(vote_for(&kps[1], b1.id(), Round(1))), 0);
    assert_eq!(core.high_qc().block_id, b1.id());
    assert_eq!(core.round(), Round(2));
}

#[test]
fn an_unverifiable_first_vote_is_never_used_as_equivocation_evidence() {
    let (kps, _vset, mut core, b1) = round1_collector();
    // A forged record for kps[2] on another block arrives first ...
    let mut forged = vote_for(&kps[0], Hash([7; 32]), Round(1));
    forged.inner.voter = kps[2].node_id();
    forged.inner.block_id = Hash([7; 32]);
    let _ = core.handle(Event::Vote(forged), 0);
    // ... then kps[2]'s real vote: no evidence against an honest voter.
    let out = core.handle(Event::Vote(vote_for(&kps[2], b1.id(), Round(1))), 0);
    assert!(find_equivocation(&out).is_none());
    // A real conflicting vote by the same voter is evidence.
    let out = core.handle(Event::Vote(vote_for(&kps[2], Hash([8; 32]), Round(1))), 0);
    let proof = find_equivocation(&out).expect("real double vote");
    assert!(crate::evidence::verify_equivocation_proof(
        &CHAIN,
        &proof,
        &default_vset()
    ));
}

#[test]
fn timeouts_with_different_reported_ranks_form_a_grouped_tc() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let me_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, me_idx);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    // Round 3 times out; two validators report QC1, one reports genesis.
    core.advance_round(Round(3), RoundExit::Certified, &mut Vec::new());
    let reports = [qc1.clone(), qc1.clone(), QuorumCert::genesis()];
    for (k, high_qc) in kps.iter().zip(reports) {
        let t = timeout_msg(0, Round(3), high_qc, k.node_id());
        let _ = core.handle(Event::RemoteTimeout(sign_timeout(k, &t)), 0);
    }
    assert_eq!(core.round(), Round(4));
    let tc = core.high_tc.clone().expect("tc formed");
    assert_eq!(tc.groups.len(), 2);
    assert_eq!(tc.max_high_qc_round(), Some(Round(1)));
    assert_eq!(tc.high_extend, HighExtend::Qc(qc1));
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

#[test]
fn a_timeout_whose_statement_disagrees_with_its_qc_is_not_counted() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    core.advance_round(Round(3), RoundExit::Certified, &mut Vec::new());
    for k in kps.iter().take(3) {
        // Claims a genesis high QC in the signed statement but carries QC1.
        let mut t = timeout_msg(0, Round(3), qc1.clone(), k.node_id());
        t.info.high_qc_round = Round(0);
        let _ = core.handle(Event::RemoteTimeout(sign_timeout(k, &t)), 0);
    }
    assert_eq!(core.round(), Round(3));
    assert!(core.high_tc.is_none());
}

#[test]
fn a_forged_timeout_is_dropped_and_the_next_valid_one_completes_the_tc() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let t = |k: &Kp| timeout_msg(0, Round(1), QuorumCert::genesis(), k.node_id());
    let _ = core.handle(Event::RemoteTimeout(sign_timeout(&kps[1], &t(&kps[1]))), 0);
    let mut forged = sign_timeout(&kps[1], &t(&kps[1]));
    forged.inner.sender = kps[2].node_id();
    let _ = core.handle(Event::RemoteTimeout(forged), 0);
    let _ = core.handle(Event::RemoteTimeout(sign_timeout(&kps[3], &t(&kps[3]))), 0);
    assert_eq!(core.round(), Round(1), "only two valid timeouts");
    let _ = core.handle(Event::RemoteTimeout(sign_timeout(&kps[2], &t(&kps[2]))), 0);
    assert_eq!(core.round(), Round(2));
    let tc = core.high_tc.clone().unwrap();
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

#[test]
fn a_verified_qc_is_persisted_as_the_high_qc() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![],
            commit_qc: qc_over(b1.id(), Round(1), &kps),
        },
        0,
    );
    assert_eq!(core.high_qc().round, Round(1));
    assert_eq!(
        persist_snapshot(&out).map(|s| s.high_qc.round),
        Some(Round(1)),
        "the new high QC is persisted before any dependent output"
    );
    // A QC that does not verify moves nothing.
    let mut forged = qc_over(b1.id(), Round(5), &kps);
    forged.round = Round(6);
    let mut out = Vec::new();
    assert!(!core.process_qc(&forged, &mut out));
    assert_eq!(core.high_qc().round, Round(1));
}

#[test]
fn a_round_zero_certificate_other_than_genesis_is_rejected() {
    let (_kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let mut fake = QuorumCert::genesis();
    fake.block_id = Hash([3; 32]);
    let mut out = Vec::new();
    assert!(!core.process_qc(&fake, &mut out));
    assert!(core.process_qc(&QuorumCert::genesis(), &mut out));
}

// ---- Whole-cluster restart with certificates held only in memory ----

fn consensus_event(message: ConsensusMessage) -> Event {
    match message {
        ConsensusMessage::Proposal(p) => Event::Proposal(p),
        ConsensusMessage::Vote(v) => Event::Vote(v),
        ConsensusMessage::Timeout(t) => Event::RemoteTimeout(t),
        ConsensusMessage::RoundRecovery(r) => Event::RoundRecovery(r),
        ConsensusMessage::NoEndorsement(n) => Event::NoEndorsement(n),
    }
}

/// Deliver every message among `cores` (self-delivery included) and answer
/// payload requests, until no message is left or a bounded number of events
/// has been handled (a live cluster keeps producing rounds).
/// Returns the blocks the first core committed, ancestors first.
fn pump(
    cores: &mut [ConsensusCore],
    initial: Vec<(usize, Vec<Command>)>,
    now: LogicalTime,
) -> Vec<Block> {
    let index_of = |cores: &[ConsensusCore], id: NodeId| cores.iter().position(|c| c.me() == id);
    let mut queue: std::collections::VecDeque<(usize, Event)> = Default::default();
    let mut committed = Vec::new();
    let mut route = |cores: &mut [ConsensusCore],
                     queue: &mut std::collections::VecDeque<(usize, Event)>,
                     from: usize,
                     cmds: Vec<Command>| {
        for command in cmds {
            match command {
                Command::Commit(cb) if from == 0 => committed.push(cb.block),
                Command::Broadcast(m) => {
                    for to in 0..cores.len() {
                        queue.push_back((to, consensus_event(m.clone())));
                    }
                }
                Command::Send(id, m) => {
                    if let Some(to) = index_of(cores, id) {
                        queue.push_back((to, consensus_event(m)));
                    }
                }
                Command::CreatePayload { round, parent } => {
                    if let Some(context) = cores[from].proposal_build_context(round, &parent, now) {
                        queue.push_back((
                            from,
                            Event::PayloadReady {
                                context,
                                payload: vec![round.0 as u8],
                            },
                        ));
                    }
                }
                _ => {}
            }
        }
    };
    for (from, cmds) in initial {
        route(cores, &mut queue, from, cmds);
    }
    let mut events = 0;
    while let Some((to, event)) = queue.pop_front() {
        events += 1;
        if events > 400 {
            break;
        }
        let out = cores[to].handle(event, now);
        route(cores, &mut queue, to, out);
    }
    committed
}

/// Every validator persisted `last_voted_round = 5` and a high QC QC4 (over
/// B4, which extends QC2 through a timeout certificate for round 3); QC5 never
/// formed and QC4 existed only in memory. The durable tip is B1, committed by
/// QC2. All four validators restart at once.
fn whole_cluster_restart(restore_certificates: bool) -> (Vec<ConsensusCore>, Hash, Vec<Block>) {
    let (kps, vset) = validators();
    let mk = |round: u64, height: u64, parent_qc: QuorumCert, tag: &[u8]| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height * 10,
        epoch: 0,
        round: Round(round),
        parent_qc,
        payload_hash: blake3_id(&tag.to_vec()),
        author: vset.leader(Round(round)),
        reconfig: None,
    };
    let b1 = mk(1, 1, QuorumCert::genesis(), b"b1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let b2 = mk(2, 2, qc1, b"b2");
    let qc2 = qc_over(b2.id(), Round(2), &kps);
    let b4 = mk(4, 3, qc2.clone(), b"b4");
    let qc4 = qc_over(b4.id(), Round(4), &kps);
    let durable_tip = CommitCert {
        block: b1.clone(),
        child: b2,
        commit_qc: qc2,
    };
    let mut cores: Vec<ConsensusCore> = (0..4)
        .map(|i| {
            let mut core = core_restored(&vset, i, Some(watermarks(Round(5), Round(4))))
                .with_chain_anchor(ChainAnchorV2::from_block(&b1));
            core.restore_committed_tip(&durable_tip)
                .expect("durable tip");
            if restore_certificates {
                core.restore_safety_certificates(&qc4, Some(&b4), None)
                    .expect("persisted certificates");
                assert_eq!(core.high_qc().round, Round(4));
            } else {
                assert_eq!(core.high_qc().round, Round(2));
            }
            core
        })
        .collect();
    let now = 100;
    let started: Vec<_> = (0..4).map(|i| (i, cores[i].start())).collect();
    let mut committed = pump(&mut cores, started, now);
    let round = cores[0].round();
    let timed_out: Vec<_> = (0..4)
        .map(|i| (i, cores[i].handle(Event::LocalTimeout(round), now)))
        .collect();
    committed.extend(pump(&mut cores, timed_out, now));
    (cores, b4.id(), committed)
}

/// The first block above `round` on the chain of the highest QC any core
/// holds (its committed prefix, which the tree prunes, included): the block
/// above `round` whose parent is at or below it.
fn first_certified_above(
    cores: &[ConsensusCore],
    committed: &[Block],
    round: Round,
) -> Option<Block> {
    let core = cores.iter().max_by_key(|c| c.high_qc().round)?;
    let mut chain = vec![core.high_qc_block()?];
    while let Some(parent) = core.tree.get(&chain.last()?.parent_qc.block_id) {
        chain.push(parent.clone());
    }
    chain.extend(committed.iter().rev().cloned());
    chain
        .into_iter()
        .find(|block| block.round > round && block.parent_qc.round <= round)
}

#[test]
fn a_whole_cluster_restart_resumes_from_the_persisted_high_qc() {
    let (cores, b4, committed) = whole_cluster_restart(true);
    let extended = first_certified_above(&cores, &committed, Round(4))
        .expect("a block extending QC4 is certified");
    assert_eq!(
        extended.parent_qc.block_id, b4,
        "it extends the persisted high QC's block"
    );
}

/// With the watermarks alone, a validator would report QC2 in its timeouts,
/// below the QC4 it reported before, and a timeout certificate of such
/// reports would justify a sibling of B4. A core restored with a rank but
/// without its certificate therefore signs nothing and persists nothing.
#[test]
fn without_the_persisted_certificates_a_restarted_validator_signs_nothing() {
    let (cores, _, committed) = whole_cluster_restart(false);
    assert!(cores.iter().all(|c| c.certificates_missing()));
    assert!(first_certified_above(&cores, &committed, Round(4)).is_none());
    assert!(cores.iter().all(|c| c.high_qc().round == Round(2)));
}

/// The durable tip is B1, committed by QC2 over B2. B4 extends QC2 through
/// a round-3 timeout certificate and is certified by QC4; B6 extends QC4
/// through a round-5 timeout certificate and is certified by QC6. Nothing
/// above B1 commits, and every validator persisted `last_voted_round = 6` and
/// the high QC QC6. All four restart at once; `held[i]` is what validator `i`
/// restores beyond its durable tip: the uncommitted blocks it kept, or none.
fn restart_above_an_uncommitted_high_qc(
    held: [&[u64]; 4],
    high_qc_block_in_slot: bool,
) -> Vec<ConsensusCore> {
    let (kps, vset) = validators();
    let mk = |round: u64, height: u64, parent_qc: QuorumCert, tag: &[u8]| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height * 10,
        epoch: 0,
        round: Round(round),
        parent_qc,
        payload_hash: blake3_id(&tag.to_vec()),
        author: vset.leader(Round(round)),
        reconfig: None,
    };
    let b1 = mk(1, 1, QuorumCert::genesis(), b"b1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let b2 = mk(2, 2, qc1, b"b2");
    let qc2 = qc_over(b2.id(), Round(2), &kps);
    let b4 = mk(4, 3, qc2.clone(), b"b4");
    let qc4 = qc_over(b4.id(), Round(4), &kps);
    let b6 = mk(6, 4, qc4, b"b6");
    let qc6 = qc_over(b6.id(), Round(6), &kps);
    let durable_tip = CommitCert {
        block: b1.clone(),
        child: b2,
        commit_qc: qc2,
    };
    let by_round = |round: u64| if round == 4 { &b4 } else { &b6 };
    let mut cores: Vec<ConsensusCore> = (0..4)
        .map(|i| {
            let mut core = core_restored(&vset, i, Some(watermarks(Round(6), Round(6))))
                .with_chain_anchor(ChainAnchorV2::from_block(&b1));
            core.restore_committed_tip(&durable_tip)
                .expect("durable tip");
            for round in held[i] {
                core.restore_uncommitted_block(by_round(*round))
                    .expect("restored block");
            }
            core.restore_safety_certificates(&qc6, high_qc_block_in_slot.then_some(&b6), None)
                .expect("persisted certificates");
            assert_eq!(core.high_qc().round, Round(6));
            // The certified block comes from the slot or, failing that, from
            // the restored tree; it enters the tree when its parent is known.
            let installed = held[i].contains(&6) || (high_qc_block_in_slot && held[i].contains(&4));
            assert_eq!(core.contains_block(&b6.id()), installed, "validator {i}");
            core
        })
        .collect();
    let now = 100;
    let started: Vec<_> = (0..4).map(|i| (i, cores[i].start())).collect();
    pump(&mut cores, started, now);
    // Let every round time out a few times, so each validator leads once.
    for _ in 0..6 {
        if cores.iter().any(|c| c.high_qc().round > Round(6)) {
            break;
        }
        let round = cores.iter().map(|c| c.round()).max().unwrap();
        let timed_out: Vec<_> = (0..4)
            .map(|i| (i, cores[i].handle(Event::LocalTimeout(round), now)))
            .collect();
        pump(&mut cores, timed_out, now);
    }
    cores
}

#[test]
fn a_restart_above_an_uncommitted_high_qc_resumes_from_the_restored_blocks() {
    // Validator 3 kept nothing beyond its tip; the other three kept B4 and B6.
    let cores = restart_above_an_uncommitted_high_qc([&[4, 6], &[4, 6], &[4, 6], &[]], false);
    assert!(
        cores.iter().any(|c| c.high_qc().round > Round(6)),
        "a proposal extending QC6 is certified"
    );
}

#[test]
fn a_restart_above_an_uncommitted_high_qc_without_its_blocks_cannot_progress() {
    // Only the certificate (and the certified block itself) survives: B4 is
    // gone everywhere, so B6 cannot be installed and nothing extends QC6.
    let cores = restart_above_an_uncommitted_high_qc([&[], &[], &[], &[]], true);
    assert!(cores.iter().all(|c| c.high_qc().round == Round(6)));
    assert!(
        cores.iter().all(|c| c.round() > Round(8)),
        "rounds keep timing out"
    );
}

#[test]
fn a_restored_uncommitted_block_needs_a_known_parent_a_valid_header_and_a_verified_certificate() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let child = |parent_qc: QuorumCert, height: u64| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: b1.timestamp_ms + 1,
        epoch: 0,
        round: Round(2),
        parent_qc,
        payload_hash: blake3_id(&b"child".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    let mut core = core_as(&vset, 0);
    assert_eq!(
        core.restore_uncommitted_block(&child(qc1.clone(), 2)),
        Err("restored block extends an unknown parent")
    );
    core.restore_uncommitted_block(&b1)
        .expect("extends genesis");
    assert_eq!(
        core.restore_uncommitted_block(&child(qc1.clone(), 5)),
        Err("restored block header is invalid")
    );
    let mut forged = qc1.clone();
    forged.agg = qc_over(b1.id(), Round(5), &kps).agg;
    assert_eq!(
        core.restore_uncommitted_block(&child(forged, 2)),
        Err("restored block parent certificate does not verify")
    );
    let mut other_epoch = child(qc1.clone(), 2);
    other_epoch.epoch = 1;
    assert_eq!(
        core.restore_uncommitted_block(&other_epoch),
        Err("restored block is not in the active epoch")
    );
    let good = child(qc1, 2);
    core.restore_uncommitted_block(&good).expect("restored");
    assert!(core.contains_block(&good.id()));
    assert_eq!(
        core.high_qc().round,
        Round(0),
        "certificates are left to restore_safety_certificates"
    );
}

/// A snapshot with a non-zero rank whose certificate cannot be restored (here
/// the genesis QC is offered) is refused, and the core then neither signs nor
/// persists until a verified QC of at least that rank arrives.
#[test]
fn a_missing_restored_certificate_blocks_signing_and_persisting() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(0), Round(2))));
    assert_eq!(
        core.restore_safety_certificates(&QuorumCert::genesis(), None, None),
        Err("restored certificates are below the persisted rank")
    );
    assert!(core.certificates_missing());
    let started = core.start();
    assert!(!started.iter().any(|c| matches!(
        c,
        Command::Send(..) | Command::Broadcast(_) | Command::CreatePayload { .. }
    )));
    // A local timeout moves the vote watermark, but neither a timeout nor a
    // snapshot with the genesis QC leaves the core.
    let round = core.round();
    let out = core.handle(Event::LocalTimeout(round), 0);
    assert_eq!(core.safety.last_voted_round, round, "the watermark moved");
    assert!(!out.iter().any(|c| matches!(c, Command::Persist(_))));
    assert!(!out
        .iter()
        .any(|c| matches!(c, Command::Broadcast(_) | Command::Send(..))));

    // A verified QC of the restored rank restores it; the next snapshot
    // carries it.
    core.tree_insert_for_test(b1.clone());
    let b2 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 2,
        epoch: 0,
        round: Round(2),
        parent_qc: qc_over(b1.id(), Round(1), &kps),
        payload_hash: blake3_id(&b"payload-2".to_vec()),
        author: vset.leader(Round(2)),
        reconfig: None,
    };
    core.tree_insert_for_test(b2.clone());
    let qc2 = qc_over(b2.id(), Round(2), &kps);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![],
            commit_qc: qc2.clone(),
        },
        0,
    );
    assert!(!core.certificates_missing());
    assert_eq!(persist_snapshot(&out).map(|s| s.high_qc), Some(qc2));
}

/// A restored tip is part of the persisted rank: without it the core signs
/// nothing, and with it its timeout reports the tip (and votes for it).
#[test]
fn a_restored_tip_is_reported_after_a_restart() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let mut voter = core_as(&vset, me_idx);
    let b1 = block_round1(leader1, b"payload-1");
    let out = voter.handle(
        Event::Proposal(sign_proposal(
            kp_of(&kps, leader1),
            &prop_of(b1.clone(), None),
        )),
        0,
    );
    let snap = persist_snapshot(&out).expect("the vote persists its tip");
    let tip = snap.high_tip.clone().expect("the voted block is the tip");
    assert_eq!(tip.id(), b1.id());
    assert_eq!(
        snap.rank(),
        Rank::Tip {
            round: Round(1),
            qc_round: Round(0)
        }
    );

    let mut lost = core_restored(&vset, me_idx, Some(snap.clone()));
    assert_eq!(
        lost.restore_safety_certificates(&snap.high_qc, None, None),
        Err("restored certificates are below the persisted rank")
    );
    assert!(lost.certificates_missing());

    let mut restored = core_restored(&vset, me_idx, Some(snap.clone()));
    restored
        .restore_safety_certificates(&snap.high_qc, None, Some(&tip))
        .expect("tip restored");
    // A forged tip is refused.
    let mut forged = tip.clone();
    forged.author_sig[5] ^= 1;
    let mut other = core_restored(&vset, me_idx, Some(snap.clone()));
    assert_eq!(
        other.restore_safety_certificates(&snap.high_qc, None, Some(&forged)),
        Err("restored tip does not verify")
    );
    // The restored core voted round 1, so it times out round 2 reporting the
    // tip; the tip vote is for round 2 (it did not vote in round 2).
    let round = Round(2);
    let _ = restored.handle(Event::LocalTimeout(Round(1)), 0);
    let mut out = Vec::new();
    restored.advance_round(round, RoundExit::TimedOut, &mut out);
    let out = restored.handle(Event::LocalTimeout(round), 0);
    let timeout = out
        .iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t.inner.clone()),
            _ => None,
        })
        .expect("timeout");
    assert_eq!(
        timeout.info.rank(),
        Rank::Tip {
            round: Round(1),
            qc_round: Round(0)
        }
    );
    assert!(matches!(&timeout.high_extend, HighExtend::Tip(t) if t.id() == b1.id()));
    assert!(
        timeout.tip_vote.is_some(),
        "the tip vote is its one vote of round 2"
    );
}

/// A durable tip whose commit QC is at or above the restored rank carries the
/// certificate, so the snapshot's own may be absent.
#[test]
fn a_durable_tip_at_the_restored_rank_supplies_the_certificate() {
    let (kps, vset) = validators();
    let b4 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 4,
        epoch: 0,
        round: Round(4),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&b"tip-b4".to_vec()),
        author: vset.leader(Round(4)),
        reconfig: None,
    };
    let b5 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 5,
        timestamp_ms: 5,
        epoch: 0,
        round: Round(5),
        parent_qc: qc_over(b4.id(), Round(4), &kps),
        payload_hash: blake3_id(&b"tip-b5".to_vec()),
        author: vset.leader(Round(5)),
        reconfig: None,
    };
    let commit_qc = qc_over(b5.id(), Round(5), &kps);
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(5), Round(4))))
        .with_chain_anchor(ChainAnchorV2::from_block(&b4));
    core.restore_committed_tip(&CommitCert {
        block: b4,
        child: b5.clone(),
        commit_qc: commit_qc.clone(),
    })
    .expect("durable tip");
    assert!(!core.certificates_missing());
    assert_eq!(core.high_qc(), &commit_qc);
    assert_eq!(core.high_qc_block, Some(b5));
    assert_eq!(
        core.restore_safety_certificates(&QuorumCert::genesis(), None, None),
        Ok(())
    );
}

#[test]
fn restored_certificates_below_the_persisted_rank_are_refused() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(3), Round(2))));
    assert_eq!(
        core.restore_safety_certificates(&qc1, Some(&b1), None),
        Err("restored certificates are below the persisted rank")
    );
    assert!(core.certificates_missing());
}

#[test]
fn the_high_qc_and_its_block_are_persisted_when_the_high_qc_rises() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let mut core = core_as(&vset, 0);
    core.tree_insert_for_test(b1.clone());
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![],
            commit_qc: qc1.clone(),
        },
        0,
    );
    let snapshot = persist_snapshot(&out).expect("persisted");
    assert_eq!(snapshot.high_qc, qc1);
    assert_eq!(snapshot.high_qc_block, Some(b1));
}

#[test]
fn restore_safety_certificates_rejects_a_certificate_that_does_not_verify() {
    let (kps, vset) = validators();
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    let mut forged = qc1.clone();
    forged.agg.agg_sig[3] ^= 1;
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(1), Round(1))));
    assert!(core
        .restore_safety_certificates(&forged, Some(&b1), None)
        .is_err());
    // A certificate above the persisted rank is accepted.
    let mut higher = core_restored(&vset, 0, Some(watermarks(Round(1), Round(0))));
    assert!(higher
        .restore_safety_certificates(&qc1, Some(&b1), None)
        .is_ok());
    assert!(core
        .restore_safety_certificates(&qc1, Some(&b1), None)
        .is_ok());
    assert_eq!(core.high_qc(), &qc1);
    assert!(core.contains_block(&b1.id()));
    assert_eq!(core.round(), Round(2));
}

/// Two validators whose BLS secret keys sum to zero time out first, reporting a
/// genesis high QC no honest validator reports: their group's aggregate key is
/// the identity. The timeout certificate must still form and verify.
#[test]
fn a_cancelling_pair_of_vote_keys_cannot_block_timeout_certificates() {
    let mut kps: Vec<Kp> = (1..=5u64).map(Kp::from_seed).collect();
    let a = Kp::from_seed(6);
    let b = Kp(azbft_crypto::test_keys::cancelling_validator(7, &a.0));
    kps.push(a.clone());
    kps.push(b.clone());
    let vset = ValidatorSet::new_members(kps.iter().map(|k| k.member(1)).collect());
    assert_eq!(vset.quorum(), 5);
    let honest = &kps[..5];
    let mut core = ConsensusCore::with_signer(
        CHAIN,
        0,
        vset.clone(),
        100,
        Box::new(TestSigner(honest[0].clone())),
        Kp::from_seed(999_999).pubkey_bytes(),
    );
    assert_eq!(core.signing_blocked(), None);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let sigs: Vec<(NodeId, Vec<u8>)> = honest
        .iter()
        .map(|k| (k.node_id(), k.sign(Domain::Vote, &vd(&b1.id(), Round(1)).0)))
        .collect();
    let qc1 = QuorumCert {
        block_id: b1.id(),
        round: Round(1),
        agg: agg_of(&vset, &sigs),
    };
    core.advance_round(Round(3), RoundExit::Certified, &mut Vec::new());
    let mut senders: Vec<(&Kp, QuorumCert)> =
        vec![(&a, QuorumCert::genesis()), (&b, QuorumCert::genesis())];
    senders.extend(honest[1..4].iter().map(|k| (k, qc1.clone())));
    for (k, high_qc) in senders {
        let t = timeout_msg(0, Round(3), high_qc, k.node_id());
        let _ = core.handle(Event::RemoteTimeout(sign_timeout(k, &t)), 0);
    }
    assert_eq!(core.round(), Round(4), "the timeout certificate formed");
    let tc = core.high_tc.clone().expect("tc");
    assert_eq!(tc.groups.len(), 2);
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

/// A timeout whose signed statement reports a lower high-QC round than the QC
/// it carries is not collected. If it were, the highest carried QC (round 1)
/// would exceed every reported round (0), no certificate could ever be formed
/// from the collected set, and the round would never close.
#[test]
fn a_timeout_understating_its_carried_qc_is_not_collected_and_cannot_block_the_tc() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let b1 = block_round1(vset.leader(Round(1)), b"payload-1");
    core.tree_insert_for_test(b1.clone());
    let qc1 = qc_over(b1.id(), Round(1), &kps);
    core.advance_round(Round(3), RoundExit::Certified, &mut Vec::new());
    for (i, k) in kps.iter().enumerate() {
        let mut t = timeout_msg(0, Round(3), QuorumCert::genesis(), k.node_id());
        if i == 2 {
            t.high_extend = HighExtend::Qc(qc1.clone());
        }
        let _ = core.handle(Event::RemoteTimeout(sign_timeout(k, &t)), 0);
    }
    assert_eq!(
        core.round(),
        Round(4),
        "three consistent timeouts form the TC"
    );
    let tc = core.high_tc.clone().unwrap();
    assert_eq!(tc.max_high_qc_round(), Some(Round(0)));
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

/// A verified QC becomes the high QC even when its block is not in the tree.
#[test]
fn a_verified_qc_for_an_unknown_block_becomes_the_high_qc() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let unknown = Hash([0x77; 32]);
    let qc = qc_over(unknown, Round(5), &kps);
    assert!(!core.contains_block(&unknown));
    let mut out = Vec::new();
    assert!(core.process_qc(&qc, &mut out));
    assert_eq!(core.safety_snapshot().high_qc, qc);
    assert_eq!(core.safety_snapshot().high_qc_block, None);
    assert_eq!(core.round(), Round(6));
}

mod collection_window;
mod fill;
mod rejoin_liveness;
mod superset_qc;
mod tail_fork;
mod tail_fork_rules;

// ---- reconfiguration authority: execution-derived by default ----

use crate::reconfig::ReconfigAuthority;

/// A core built without choosing an authority, as a production host builds
/// it: the operator keys it was given are the test operator's.
fn default_core_as(vset: &ValidatorSet, me_idx: usize) -> ConsensusCore {
    let signer = TestSigner(Kp::from_seed(1 + me_idx as u64));
    let operator = Kp::from_seed(999_999);
    ConsensusCore::with_signer(
        CHAIN,
        0,
        vset.clone(),
        100,
        Box::new(signer),
        operator.pubkey_bytes(),
    )
    .with_operator_set(OperatorSet::single(operator.pubkey_bytes()))
}

/// The retired reconfiguration shapes, each valid under the operator rules,
/// each carrying exactly one retired element: an operator signature,
/// evidence, or a jail record (unsigned, so that only the record is retired).
/// `offender` is the member they remove.
fn retired_reconfigs(vset: &ValidatorSet, offender: &Kp) -> [(&'static str, Reconfig); 4] {
    let operator = Kp::from_seed(999_999);
    let next = vset.without(&offender.node_id());
    let signed = Reconfig {
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        ..execution_reconfig(next.clone())
    };
    let removal = Reconfig {
        evidence: vec![make_equivocation_proof(offender)],
        ..execution_reconfig(next.clone())
    };
    let jail = Some(JailRecord {
        offender: offender.node_id(),
        until_epoch: 2,
    });
    let jail_only = Reconfig {
        jail: jail.clone(),
        ..execution_reconfig(next.clone())
    };
    let signed_jail = Reconfig {
        operator_sig: Some(operator.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes_jail(&CHAIN, &next, 0, &jail),
        )),
        jail,
        ..execution_reconfig(next)
    };
    [
        ("operator", signed),
        ("evidence", removal),
        ("jail", jail_only),
        ("signed jail", signed_jail),
    ]
}

/// A follower of the round-1 leader and a member other than both, to remove.
fn follower_and_offender(kps: &[Kp], vset: &ValidatorSet) -> (usize, usize) {
    let leader1 = vset.leader(Round(1));
    let me_idx = kps.iter().position(|k| k.node_id() != leader1).unwrap();
    let offender = kps
        .iter()
        .enumerate()
        .position(|(i, k)| i != me_idx && k.node_id() != leader1)
        .unwrap();
    (me_idx, offender)
}

/// The reconfiguration the leader of round 1 proposes after `request`.
fn proposed_after(core: &mut ConsensusCore, request: Option<Event>) -> Option<Option<Reconfig>> {
    if let Some(request) = request {
        let _ = core.handle(request, 0);
    }
    let _ = core.start();
    let out = handle_payload_ready(core, Round(1), b"p".to_vec(), 0);
    out.iter().find_map(|c| match c {
        Command::Broadcast(ConsensusMessage::Proposal(sp)) => {
            Some(sp.inner.tip.block.reconfig.clone())
        }
        _ => None,
    })
}

/// The three retired requests, each valid under the operator rules.
fn retired_requests(vset: &ValidatorSet, offender: &Kp) -> [(&'static str, Event); 3] {
    let operator = Kp::from_seed(999_999);
    let next = vset.without(&offender.node_id());
    let jail = JailRecord {
        offender: offender.node_id(),
        until_epoch: 2,
    };
    [
        (
            "operator",
            Event::RequestReconfig(
                next.clone(),
                operator.sign(
                    Domain::Reconfig,
                    &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
                ),
            ),
        ),
        (
            "evidence",
            Event::RequestRemoval(offender.node_id(), make_equivocation_proof(offender)),
        ),
        (
            "jail",
            Event::RequestJail(
                next.clone(),
                operator.sign(
                    Domain::Reconfig,
                    &azbft_types::reconfig_signing_bytes_jail(
                        &CHAIN,
                        &next,
                        0,
                        &Some(jail.clone()),
                    ),
                ),
                jail,
            ),
        ),
    ]
}

/// Without a choice the core is execution-derived from genesis, and no
/// handover height moves that.
#[test]
fn the_default_authority_is_execution_derived_from_genesis() {
    let (_, vset) = validators();
    let mut core = default_core_as(&vset, 0);
    assert_eq!(
        core.reconfig_authority(),
        ReconfigAuthority::ExecutionDerived
    );
    assert!(!core.reconfig_authority().is_operator());
    assert_eq!(core.execution_reconfig_from(), Some(0));
    core.set_execution_reconfig_from(5);
    assert_eq!(core.execution_reconfig_from(), Some(0));
    assert!(core.execution_owns(0));
}

/// Execution-derived: a block carrying an operator signature, evidence or a
/// jail record is not voted, although the operator keys it was signed with
/// are the core's own, although the host tried to set a later handover, and
/// although the host staged exactly that block's set.
#[test]
fn execution_derived_never_votes_a_retired_shape() {
    let (kps, vset) = validators();
    let (me_idx, offender) = follower_and_offender(&kps, &vset);
    for (name, rc) in retired_reconfigs(&vset, &kps[offender]) {
        for handover in [None, Some(2)] {
            let mut core = default_core_as(&vset, me_idx);
            if let Some(height) = handover {
                core.set_execution_reconfig_from(height);
            }
            let _ = core.handle(Event::RequestExecutionReconfig(rc.next_set.clone()), 0);
            let out = core.handle(
                Event::Proposal(make_reconfig_proposal(
                    &kps,
                    &vset,
                    rc.clone(),
                    name.as_bytes(),
                )),
                0,
            );
            assert!(!voted(&out), "{name}, handover {handover:?}: {out:?}");
        }
    }
}

/// Execution-derived: the set this node's own host staged is voted, new
/// member and all. A well-formed set the host did not stage, or none staged,
/// is not: the core cannot tell what execution derived, so a leader's choice
/// is not enough.
#[test]
fn execution_derived_votes_only_the_set_its_host_staged() {
    let (kps, vset) = validators();
    let (me_idx, _) = follower_and_offender(&kps, &vset);
    let derived = execution_next_set(&kps);
    let other = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let vote_on = |staged: Option<&ValidatorSet>, proposed: &ValidatorSet| {
        let mut core = default_core_as(&vset, me_idx);
        if let Some(set) = staged {
            let _ = core.handle(Event::RequestExecutionReconfig(set.clone()), 0);
        }
        let out = core.handle(
            Event::Proposal(make_reconfig_proposal(
                &kps,
                &vset,
                execution_reconfig(proposed.clone()),
                b"execution",
            )),
            0,
        );
        voted(&out)
    };
    assert!(vote_on(Some(&derived), &derived), "the staged set");
    assert!(!vote_on(None, &derived), "nothing staged");
    assert!(!vote_on(Some(&derived), &other), "another well-formed set");
    assert!(!vote_on(Some(&other), &derived), "another staged set");
}

/// Execution-derived: the operator, evidence and jail requests stage nothing,
/// and the leader's next block carries no reconfiguration.
#[test]
fn execution_derived_stages_no_retired_request() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let leader_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let offender = kps.iter().find(|k| k.node_id() != leader1).unwrap();
    for (name, request) in retired_requests(&vset, offender) {
        let mut core = default_core_as(&vset, leader_idx);
        let _ = core.handle(request.clone(), 0);
        assert!(core.pending_reconfig.is_none(), "{name}");
        assert_eq!(proposed_after(&mut core, None), Some(None), "{name}");
    }
}

/// Execution-derived: a retired shape is not voted even when it is this
/// core's own pending value, staged or locked, so the shape check stands on
/// its own and not only behind the staged-set check. Each shape carries one
/// retired element (operator signature, evidence, jail record).
#[test]
fn execution_derived_retries_no_locked_retired_shape() {
    let (kps, vset) = validators();
    let (me_idx, offender) = follower_and_offender(&kps, &vset);
    for (name, rc) in retired_reconfigs(&vset, &kps[offender]) {
        for locked in [false, true] {
            let mut core = default_core_as(&vset, me_idx);
            core.pending_reconfig = Some(rc.clone());
            if locked {
                core.epoch_ending_round = Some(Round(0));
            }
            let out = core.handle(
                Event::Proposal(make_reconfig_proposal(&kps, &vset, rc.clone(), b"retry")),
                0,
            );
            assert!(!voted(&out), "{name}, locked {locked}: {out:?}");
        }
    }
}

/// Execution-derived: however an operator reconfiguration got staged, the
/// leader drops it rather than propose it.
#[test]
fn execution_derived_leader_drops_a_staged_operator_reconfig() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let leader_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let offender = kps.iter().find(|k| k.node_id() != leader1).unwrap();
    let [(_, signed), ..] = retired_reconfigs(&vset, offender);
    let mut core = default_core_as(&vset, leader_idx);
    core.pending_reconfig = Some(signed);
    assert_eq!(proposed_after(&mut core, None), Some(None));
}

/// Execution-derived: the host's execution set is staged and proposed from
/// genesis, with no handover height set.
#[test]
fn execution_derived_proposes_the_execution_set_from_genesis() {
    let (kps, vset) = validators();
    let leader1 = vset.leader(Round(1));
    let leader_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
    let next = execution_next_set(&kps);
    let mut core = default_core_as(&vset, leader_idx);
    assert_eq!(
        proposed_after(
            &mut core,
            Some(Event::RequestExecutionReconfig(next.clone()))
        ),
        Some(Some(execution_reconfig(next)))
    );
}

/// The non-production operator authority: each control below shows the
/// execution-derived refusal is the authority's doing.
#[cfg(feature = "operator-reconfig")]
mod operator_authority {
    use super::*;

    fn operator_core_as(vset: &ValidatorSet, me_idx: usize) -> ConsensusCore {
        default_core_as(vset, me_idx).with_reconfig_authority(ReconfigAuthority::Operator)
    }

    #[test]
    fn the_operator_authority_is_explicit() {
        let (_, vset) = validators();
        let core = operator_core_as(&vset, 0);
        assert_eq!(core.reconfig_authority(), ReconfigAuthority::Operator);
        assert!(core.reconfig_authority().is_operator());
        assert_eq!(core.execution_reconfig_from(), None);
    }

    /// Each retired shape is voted at block 1 under the operator rules.
    #[test]
    fn the_operator_authority_still_votes_the_retired_shapes() {
        let (kps, vset) = validators();
        let (me_idx, offender) = follower_and_offender(&kps, &vset);
        for (name, rc) in retired_reconfigs(&vset, &kps[offender]) {
            if name == "jail" {
                // An unsigned jail record has no operator authorization.
                continue;
            }
            let mut core = operator_core_as(&vset, me_idx);
            let out = core.handle(
                Event::Proposal(make_reconfig_proposal(&kps, &vset, rc, name.as_bytes())),
                0,
            );
            assert!(voted(&out), "{name}: {out:?}");
        }
    }

    /// Each retired request is staged and proposed under the operator rules.
    #[test]
    fn the_operator_authority_stages_each_retired_request() {
        let (kps, vset) = validators();
        let leader1 = vset.leader(Round(1));
        let leader_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
        let offender = kps.iter().find(|k| k.node_id() != leader1).unwrap();
        for (name, request) in retired_requests(&vset, offender) {
            let mut core = operator_core_as(&vset, leader_idx);
            let _ = core.handle(request, 0);
            assert!(core.pending_reconfig.is_some(), "{name}");
            assert!(
                matches!(proposed_after(&mut core, None), Some(Some(_))),
                "{name}"
            );
        }
    }

    /// A locked operator transition is retried under the operator rules.
    #[test]
    fn the_operator_authority_retries_a_locked_operator_transition() {
        let (kps, vset) = validators();
        let (me_idx, offender) = follower_and_offender(&kps, &vset);
        let [(_, signed), ..] = retired_reconfigs(&vset, &kps[offender]);
        let mut locked = operator_core_as(&vset, me_idx);
        locked.set_execution_reconfig_from(1);
        locked.pending_reconfig = Some(signed.clone());
        locked.epoch_ending_round = Some(Round(0));
        let out = locked.handle(
            Event::Proposal(make_reconfig_proposal(&kps, &vset, signed, b"retry")),
            0,
        );
        assert!(voted(&out), "{out:?}");
    }

    /// The leader still proposes a staged operator reconfiguration.
    #[test]
    fn the_operator_leader_proposes_a_staged_operator_reconfig() {
        let (kps, vset) = validators();
        let leader1 = vset.leader(Round(1));
        let leader_idx = kps.iter().position(|k| k.node_id() == leader1).unwrap();
        let offender = kps.iter().find(|k| k.node_id() != leader1).unwrap();
        let [(_, signed), ..] = retired_reconfigs(&vset, offender);
        let mut core = operator_core_as(&vset, leader_idx);
        core.pending_reconfig = Some(signed.clone());
        assert_eq!(proposed_after(&mut core, None), Some(Some(signed)));
    }
}
