use super::*;
mod closing;
mod interval;
use crate::{AggScheme, Command, Event, Signer};
use azbft_crypto::{
    aggregator::{BlsMultiSig, VoteAggregator},
    bls::BlsSecretKey,
    domain::Domain,
    keypair::Keypair,
};

const GENESIS: Hash = Hash([41; 32]);
#[derive(Clone)]
struct Key(Keypair, BlsSecretKey);
impl Signer for Key {
    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }
    fn sign(&self, d: Domain, m: &[u8]) -> Vec<u8> {
        self.0.sign(d, m)
    }
    fn sign_bls_vote(&self, m: &[u8]) -> Vec<u8> {
        self.1.sign(Domain::Vote, m).to_bytes().to_vec()
    }
    fn sign_bls_timeout(&self, m: &[u8]) -> Vec<u8> {
        self.1.sign(Domain::TimeoutStatement, m).to_bytes().to_vec()
    }
}
struct Network {
    keys: Vec<Key>,
    set: ValidatorSet,
}
impl Network {
    fn new() -> Self {
        let keys: Vec<_> = (1..=4)
            .map(|i| Key(Keypair::from_seed(i), BlsSecretKey::from_seed(i + 800)))
            .collect();
        let set = ValidatorSet::new_members(
            keys.iter()
                .zip([3, 7, 13, 19])
                .map(|(k, s)| {
                    Member::new(
                        k.node_id(),
                        k.0.pubkey_bytes(),
                        k.1.public().to_bytes().to_vec(),
                        k.1.prove_possession().to_bytes().to_vec(),
                        s,
                    )
                })
                .collect(),
        );
        Self { keys, set }
    }
    fn core(
        &self,
        index: usize,
        epoch: u64,
        set: &ValidatorSet,
        anchor: ChainAnchorV2,
    ) -> ConsensusCore {
        let mut c = ConsensusCore::with_signer_restored_scheme(
            epoch,
            set.clone(),
            300,
            Box::new(self.keys[index].clone()),
            None,
            vec![],
            AggScheme::Bls,
        )
        .with_chain_anchor(anchor);
        c.enable_bls_timeout_statements(GENESIS);
        c.set_leader_mode(LeaderSchedule::StakeWeightedSkipAbsentParent);
        c
    }
    fn zero(&self) -> (ConsensusCore, OpportunityFold) {
        let c = self.core(0, 0, &self.set, ChainAnchorV2::default());
        let f = OpportunityFold::genesis(&c, GENESIS, validator_set_hash(&self.set)).unwrap();
        (c, f)
    }
    fn cert(&self, b: &Block, keys: &[Key]) -> QuorumCert {
        let d = vote_digest(&b.id(), b.round);
        let sigs = keys
            .iter()
            .map(|k| (k.node_id(), k.sign_bls_vote(&d.0)))
            .collect::<Vec<_>>();
        QuorumCert {
            block_id: b.id(),
            round: b.round,
            agg: BlsMultiSig::aggregate(&sigs),
        }
    }
    fn voted_qc(
        &self,
        peers: &mut [ConsensusCore],
        b: &Block,
        tc: Option<TimeoutCert>,
    ) -> QuorumCert {
        let proposal = Proposal {
            block: b.clone(),
            last_round_tc: tc,
        };
        let proposer = self.keys.iter().find(|k| k.node_id() == b.author).unwrap();
        let signed = Signed {
            sig: proposer.sign(Domain::Proposal, &borsh::to_vec(&proposal).unwrap()),
            inner: proposal,
        };
        let mut actual = Vec::new();
        for peer in peers {
            let vote = peer
                .handle(Event::Proposal(signed.clone()), b.timestamp_ms)
                .into_iter()
                .find_map(|cmd| match cmd {
                    Command::Send(_, ConsensusMessage::Vote(v)) => Some(v),
                    _ => None,
                })
                .expect("state machine emitted a real BLS vote for this proposal");
            assert_eq!((vote.inner.block_id, vote.inner.round), (b.id(), b.round));
            actual.push((vote.inner.voter, vote.sig));
        }
        QuorumCert {
            block_id: b.id(),
            round: b.round,
            agg: BlsMultiSig::aggregate(&actual),
        }
    }
    fn block(
        &self,
        c: &mut ConsensusCore,
        round: u64,
        parent: QuorumCert,
        rec: Option<Reconfig>,
    ) -> Block {
        let anchor = c
            .tree
            .get(&parent.block_id)
            .map(ChainAnchorV2::from_block)
            .unwrap_or(c.chain_anchor);
        let b = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: anchor.height + 1,
            timestamp_ms: anchor.timestamp_ms + 1,
            epoch: c.epoch,
            round: Round(round),
            author: c.leader_after_parent(Round(round), &parent).unwrap(),
            parent_qc: parent,
            payload_hash: Hash([7; 32]),
            reconfig: rec,
        };
        c.tree.insert(b.clone());
        b
    }
    fn timeout(&self, c: &mut ConsensusCore, r: u64, b: &Block, q: &QuorumCert) -> TimeoutCert {
        let view = Round(r);
        c.round = view;
        for i in 0..self.keys.len() {
            let mut peer = self.core(i, c.epoch, &c.vset, c.chain_anchor);
            peer.tree.insert(b.clone());
            peer.round = view;
            peer.high_qc = q.clone();
            let msg = peer
                .handle(Event::LocalTimeout(view), 0)
                .into_iter()
                .find_map(|cmd| match cmd {
                    Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
                    _ => None,
                })
                .unwrap();
            c.handle(Event::RemoteTimeout(msg), 0);
            if let Some(tc) = &c.high_tc {
                if tc.round == view {
                    return tc.clone();
                }
            }
        }
        panic!("genuine BLS quorum did not produce a timeout certificate");
    }
}

#[test]
fn consecutive_bls_qc_tc_qc_count_once_with_canonical_weighted_totals() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let mut peers: Vec<_> = (0..n.keys.len())
        .map(|i| n.core(i, 0, &n.set, ChainAnchorV2::default()))
        .collect();
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.voted_qc(&mut peers, &b, None);
    let one = z
        .advance(&c, z.cursor(), Witness::Quorum(&q))
        .expect("round 1 BLS certificate");
    let t = n.timeout(&mut c, 2, &b, &q);
    let two = one
        .advance(&c, one.cursor(), Witness::Timeout(&t))
        .expect("round 2 genuine BLS TC");
    let b3 = n.block(&mut c, 3, q, None);
    let q3 = n.voted_qc(&mut peers, &b3, Some(t));
    let three = two
        .advance(&c, two.cursor(), Witness::Quorum(&q3))
        .expect("round 3 BLS certificate");
    for (f, end) in [(&z, 0), (&one, 1), (&two, 2), (&three, 3)] {
        assert_eq!(f.through, Round(end));
        let expected = n
            .set
            .members()
            .iter()
            .map(|m| {
                (
                    m.node_id,
                    (1..=end)
                        .filter(|r| n.set.leader_weighted(Round(*r)) == m.node_id)
                        .count() as u64,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(f.counts, expected);
        assert_eq!(f.counts.iter().map(|x| x.1).sum::<u64>(), end);
    }
    assert!((1..=3).any(|r| n.set.leader(Round(r)) != n.set.leader_weighted(Round(r))));
}

#[test]
fn valid_timeout_cannot_skip_a_view_and_a_replayed_quorum_cannot_count_twice() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.cert(&b, &n.keys);
    let one = z.advance(&c, z.cursor(), Witness::Quorum(&q)).unwrap();
    let late = n.timeout(&mut c, 5, &b, &q);
    assert!(
        c.accepts_timeout_cert(&late),
        "late certificate is genuinely valid"
    );
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Timeout(&late)),
        Err(Rejected::Gap)
    );
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Quorum(&q)),
        Err(Rejected::Gap)
    );
    assert_eq!(
        z.advance(&c, one.cursor(), Witness::Quorum(&q)),
        Err(Rejected::Predecessor)
    );
}

#[test]
fn different_aggregate_subsets_do_not_make_different_cursors_but_forks_do() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.cert(&b, &n.keys);
    // 7+13+19 out of 42 is still a quorum.
    let other = n.cert(&b, &n.keys[1..]);
    assert_ne!(other.agg, q.agg);
    let one = z.advance(&c, z.cursor(), Witness::Quorum(&q)).unwrap();
    assert_eq!(
        z.advance(&c, z.cursor(), Witness::Quorum(&other)).unwrap(),
        one
    );
    let mut fork = b.clone();
    fork.payload_hash = Hash([9; 32]);
    c.tree.insert(fork.clone());
    let fq = n.cert(&fork, &n.keys);
    let fork_one = z.advance(&c, z.cursor(), Witness::Quorum(&fq)).unwrap();
    assert_eq!(one.counts(), fork_one.counts());
    assert_ne!(one.cursor(), fork_one.cursor());
    let t = n.timeout(&mut c, 2, &fork, &fq);
    assert!(c.accepts_timeout_cert(&t));
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Timeout(&t)),
        Err(Rejected::Branch)
    );
    let next = n.block(&mut c, 2, fq, None);
    let q2 = n.cert(&next, &n.keys);
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Quorum(&q2)),
        Err(Rejected::Branch)
    );
    assert_eq!(
        one.advance(&c, fork_one.cursor(), Witness::Quorum(&q2)),
        Err(Rejected::Predecessor)
    );
}

#[test]
fn corrupt_qc_tc_and_invalid_child_header_are_not_opportunities() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.cert(&b, &n.keys);
    let mut bad = q.clone();
    let AggSig::Bls(agg) = &mut bad.agg else {
        unreachable!()
    };
    agg.agg_sig[0] ^= 1;
    assert_eq!(
        z.advance(&c, z.cursor(), Witness::Quorum(&bad)),
        Err(Rejected::Proof)
    );
    let one = z.advance(&c, z.cursor(), Witness::Quorum(&q)).unwrap();
    let mut t = n.timeout(&mut c, 2, &b, &q);
    let TimeoutProof::Statements { aggregate, .. } = &mut t.agg else {
        unreachable!()
    };
    aggregate.agg_sig[0] ^= 1;
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Timeout(&t)),
        Err(Rejected::Proof)
    );
    let mut child = n.block(&mut c, 2, q, None);
    child.height += 1;
    c.tree.insert(child.clone());
    let q2 = n.cert(&child, &n.keys);
    assert_eq!(
        one.advance(&c, one.cursor(), Witness::Quorum(&q2)),
        Err(Rejected::Proof)
    );
}

#[test]
fn context_binds_roster_chain_epoch_schedule_and_height_zero_origin() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let digest = validator_set_hash(&n.set);
    assert_eq!(
        OpportunityFold::genesis(&c, Hash([91; 32]), digest),
        Err(Rejected::Context)
    );
    assert_eq!(
        OpportunityFold::genesis(&c, GENESIS, Hash([51; 32])),
        Err(Rejected::Context)
    );
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.cert(&b, &n.keys);
    let mut ms = n.set.members().to_vec();
    ms[0].stake += 1;
    let wrong = n.core(
        0,
        0,
        &ValidatorSet::new_members(ms),
        ChainAnchorV2::default(),
    );
    let old = n.core(0, 1, &n.set, ChainAnchorV2::default());
    for bad in [&wrong, &old] {
        assert_eq!(
            z.advance(bad, z.cursor(), Witness::Quorum(&q)),
            Err(Rejected::Context)
        );
    }
    let bad = n.core(0, 0, &n.set, ChainAnchorV2::from_block(&b));
    assert_eq!(
        OpportunityFold::genesis(&bad, GENESIS, digest),
        Err(Rejected::Context)
    );
    c.set_leader_mode(LeaderSchedule::RoundRobin);
    assert_eq!(
        z.advance(&c, z.cursor(), Witness::Quorum(&q)),
        Err(Rejected::Context)
    );
}

#[test]
fn canonical_shape_checks_node_order_and_checked_count_and_power_totals() {
    let n = Network::new();
    let (mut c, z) = n.zero();
    let b = n.block(&mut c, 1, QuorumCert::genesis(), None);
    let q = n.cert(&b, &n.keys);
    let mut huge = n.set.members().to_vec();
    huge[0].stake = u64::MAX;
    let huge = ValidatorSet::new_members(huge);
    let bad = n.core(0, 0, &huge, ChainAnchorV2::default());
    assert_eq!(
        OpportunityFold::genesis(&bad, GENESIS, validator_set_hash(&huge)),
        Err(Rejected::Context)
    );
    let mut ids = z.clone();
    ids.counts.swap(0, 1);
    let mut sum = z.clone();
    sum.counts[0].1 = u64::MAX;
    sum.counts[1].1 = 1;
    let mut wrong = z.clone();
    wrong.counts[0].1 = 1;
    for damaged in [ids, sum, wrong] {
        // A freshly computed local digest does not excuse an impossible state.
        assert_eq!(
            damaged.advance(&c, damaged.cursor(), Witness::Quorum(&q)),
            Err(Rejected::Invariant)
        );
    }
    let mut exhausted = z;
    exhausted.through = Round(u64::MAX);
    exhausted.counts[0].1 = u64::MAX;
    assert_eq!(
        exhausted.advance(&c, exhausted.cursor(), Witness::Quorum(&q)),
        Err(Rejected::Gap)
    );
}

#[test]
fn certified_reconfiguration_resets_only_at_exact_old_branch_into_the_authorized_new_roster() {
    let n = Network::new();
    let (mut old, z) = n.zero();
    let mut ms = n.set.members().to_vec();
    ms[1].stake += 47;
    let next_set = ValidatorSet::new_members(ms);
    let digest = validator_set_hash(&next_set);
    let rc = Reconfig {
        next_set: next_set.clone(),
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let b = n.block(&mut old, 1, QuorumCert::genesis(), Some(rc));
    let q = n.cert(&b, &n.keys);
    let one = z.advance(&old, z.cursor(), Witness::Quorum(&q)).unwrap();
    let child = n.block(&mut old, 2, q.clone(), None);
    let ecc = EpochChangeCert {
        reconfig_block: b.clone(),
        child_block: child.clone(),
        commit_qc: n.cert(&child, &n.keys),
    };
    let start = ChainAnchorV2::from_block(&b);
    let mut new = n.core(0, 1, &next_set, start);
    let after = one
        .next_epoch(&old, one.cursor(), &ecc, &new, digest)
        .unwrap();
    assert_eq!(after.domain(), (GENESIS, 1, b.id(), digest));
    assert_eq!(after.through(), Round(0));
    assert!(after.counts().iter().all(|row| row.1 == 0));
    new.tree.insert(b.clone());
    assert_eq!(
        after.advance(&new, after.cursor(), Witness::Quorum(&q)),
        Err(Rejected::Proof)
    );
    let first = n.block(&mut new, 1, QuorumCert::genesis(), None);
    let fresh = n.cert(&first, &n.keys);
    let projected = after
        .advance(&new, after.cursor(), Witness::Quorum(&fresh))
        .unwrap();
    assert_eq!(
        projected
            .counts()
            .iter()
            .filter(|r| r.1 > 0)
            .collect::<Vec<_>>(),
        vec![&(next_set.leader_weighted(Round(1)), 1)]
    );
    assert_eq!(
        one.next_epoch(&old, one.cursor(), &ecc, &new, validator_set_hash(&n.set)),
        Err(Rejected::Context)
    );
    let mut bad = ecc.clone();
    let AggSig::Bls(a) = &mut bad.commit_qc.agg else {
        unreachable!()
    };
    a.agg_sig[1] ^= 1;
    assert_eq!(
        one.next_epoch(&old, one.cursor(), &bad, &new, digest),
        Err(Rejected::Proof)
    );
    let mut fork = b;
    fork.payload_hash = Hash([83; 32]);
    old.tree.insert(fork.clone());
    let fq = n.cert(&fork, &n.keys);
    let f = z.advance(&old, z.cursor(), Witness::Quorum(&fq)).unwrap();
    assert_eq!(
        f.next_epoch(&old, f.cursor(), &ecc, &new, digest),
        Err(Rejected::Branch)
    );
    let different_anchor = n.core(
        0,
        1,
        &next_set,
        ChainAnchorV2 {
            height: start.height,
            timestamp_ms: start.timestamp_ms + 1,
        },
    );
    assert_eq!(
        one.next_epoch(&old, one.cursor(), &ecc, &different_anchor, digest),
        Err(Rejected::Context)
    );
}
