use super::*;
use crate::{AggScheme, Command, Event, Signer};
use azbft_crypto::{bls::BlsSecretKey, keypair::Keypair};

const GENESIS: Hash = Hash([59; 32]);
const VIEW: Round = Round(4);

#[derive(Clone)]
struct Dual(Keypair, BlsSecretKey);

impl Signer for Dual {
    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }
    fn sign(&self, domain: Domain, message: &[u8]) -> Vec<u8> {
        self.0.sign(domain, message)
    }
    fn sign_bls_vote(&self, message: &[u8]) -> Vec<u8> {
        self.1.sign(Domain::Vote, message).to_bytes().to_vec()
    }
    fn sign_bls_timeout(&self, message: &[u8]) -> Vec<u8> {
        self.1
            .sign(Domain::TimeoutStatement, message)
            .to_bytes()
            .to_vec()
    }
}

struct Fixture {
    keys: Vec<Dual>,
    set: ValidatorSet,
    parent: Block,
    qc: QuorumCert,
}

impl Fixture {
    fn new() -> Self {
        let keys: Vec<_> = (401..405)
            .map(|s| Dual(Keypair::from_seed(s), BlsSecretKey::from_seed(1000 + s)))
            .collect();
        let set = ValidatorSet::new_members(
            keys.iter()
                .map(|k| {
                    Member::new(
                        k.node_id(),
                        k.0.pubkey_bytes(),
                        k.1.public().to_bytes().to_vec(),
                        k.1.prove_possession().to_bytes().to_vec(),
                        1,
                    )
                })
                .collect(),
        );
        let parent = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 0,
            round: Round(1),
            parent_qc: QuorumCert::genesis(),
            payload_hash: Hash([11; 32]),
            author: set.leader(Round(1)),
            reconfig: None,
        };
        let msg = vote_digest(&parent.id(), parent.round);
        let sigs: Vec<_> = keys[..3]
            .iter()
            .map(|k| (k.node_id(), k.sign_bls_vote(&msg.0)))
            .collect();
        let qc = QuorumCert {
            block_id: parent.id(),
            round: parent.round,
            agg: BlsMultiSig::aggregate(&sigs),
        };
        assert!(authenticated_qc(&qc, &set));
        Self {
            keys,
            set,
            parent,
            qc,
        }
    }
    fn core(&self, index: usize, genesis: Hash, epoch: u64, set: &ValidatorSet) -> ConsensusCore {
        let mut c = ConsensusCore::with_signer_restored_scheme(
            epoch,
            set.clone(),
            300,
            Box::new(self.keys[index].clone()),
            None,
            vec![],
            AggScheme::Bls,
        );
        c.enable_bls_timeout_statements(genesis);
        c.tree.insert(self.parent.clone());
        c
    }
    fn report(&self, index: usize, qc: QuorumCert) -> Signed<Timeout> {
        let mut c = self.core(index, GENESIS, 0, &self.set);
        c.round = VIEW;
        c.high_qc = qc;
        c.handle(Event::LocalTimeout(VIEW), 0)
            .into_iter()
            .find_map(|command| match command {
                Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
                _ => None,
            })
            .expect("real local timeout broadcast")
    }
    fn collect(&self) -> TimeoutCert {
        let mut c = self.core(3, GENESIS, 0, &self.set);
        c.round = VIEW;
        let a = self.report(0, QuorumCert::genesis());
        let b = self.report(1, self.qc.clone());
        for r in [b.clone(), a, b] {
            c.handle(Event::RemoteTimeout(r), 0);
        }
        assert!(c.high_tc.is_none(), "two distinct votes are not a quorum");
        c.handle(
            Event::RemoteTimeout(self.report(2, QuorumCert::genesis())),
            0,
        );
        assert_eq!(c.round(), Round(5));
        let tc = c
            .high_tc
            .expect("three genuine local reports form a certificate");
        assert_eq!(tc.high_qc, self.qc);
        assert!(matches!(tc.agg, TimeoutProof::Statements { .. }));
        borsh::from_slice(&borsh::to_vec(&tc).unwrap()).unwrap()
    }
    fn voted(&self, tc: TimeoutCert) -> bool {
        let mut peer = self.core(3, GENESIS, 0, &self.set);
        peer.tree.insert(self.parent.clone());
        let author = self.set.leader(Round(5));
        let proposal = Proposal {
            block: Block {
                header_version: BLOCK_HEADER_VERSION_V2,
                height: 2,
                timestamp_ms: 2,
                epoch: 0,
                round: Round(5),
                parent_qc: self.qc.clone(),
                payload_hash: Hash([12; 32]),
                author,
                reconfig: None,
            },
            last_round_tc: Some(tc),
        };
        let key = self.keys.iter().find(|k| k.node_id() == author).unwrap();
        let sig = key.sign(Domain::Proposal, &borsh::to_vec(&proposal).unwrap());
        peer.handle(
            Event::Proposal(Signed {
                inner: proposal,
                sig,
            }),
            2,
        )
        .iter()
        .any(|c| matches!(c, Command::Send(_, ConsensusMessage::Vote(_))))
    }
}

mod tail;

#[test]
fn durable_endorsement_matches_actual_signed_vote_and_timeout_does_not_invent_another() {
    use crate::endorsement::VoteKnowledge::{Endorsed, Unknown};
    let f = Fixture::new();
    let mut c = f.core(3, GENESIS, 0, &f.set);
    let proposal = Proposal {
        block: f.parent.clone(),
        last_round_tc: None,
    };
    let leader = f
        .keys
        .iter()
        .find(|k| k.node_id() == proposal.block.author)
        .unwrap();
    let sig = leader.sign(Domain::Proposal, &borsh::to_vec(&proposal).unwrap());
    let commands = c.handle(
        Event::Proposal(Signed {
            inner: proposal,
            sig,
        }),
        1,
    );
    let Some(Command::Persist(saved)) = commands.first() else {
        panic!("no pre-send safety fence")
    };
    let vote = commands
        .iter()
        .find_map(|cmd| match cmd {
            Command::Send(_, ConsensusMessage::Vote(v)) => Some(v),
            _ => None,
        })
        .expect("a genuine local vote");
    assert_eq!(vote.inner.block_id, f.parent.id());
    assert_eq!(
        vote.sig,
        f.keys[3].sign_bls_vote(&vote_digest(&vote.inner.block_id, vote.inner.round).0)
    );
    assert_eq!(
        saved
            .endorsements
            .as_ref()
            .map_or(Unknown, |w| w.at(vote.inner.round)),
        Endorsed(f.parent.id())
    );
    c.round = Round(2);
    let timeouts = c.handle(Event::LocalTimeout(Round(2)), 2);
    let Some(Command::Persist(timed)) = timeouts.first() else {
        panic!("missing timeout fence")
    };
    assert_eq!(timed.last_voted_round, Round(2));
    let window = timed.endorsements.as_ref().unwrap();
    assert_eq!(window.at(Round(1)), Endorsed(f.parent.id()));
    assert_eq!(window.at(Round(2)), Unknown);
    let reboot = |i: usize, genesis, epoch, roster: &ValidatorSet, last, preferred, activate| {
        let mut fresh = ConsensusCore::with_signer_restored_scheme(
            epoch,
            roster.clone(),
            300,
            Box::new(f.keys[i].clone()),
            Some((last, preferred)),
            vec![],
            AggScheme::Bls,
        );
        if activate {
            fresh.enable_bls_timeout_statements(genesis);
        }
        fresh.restore_endorsements(timed);
        fresh
    };
    let (last, pref) = (timed.last_voted_round, timed.preferred_round);
    let restored = reboot(3, GENESIS, 0, &f.set, last, pref, true);
    assert_eq!(restored.local_vote_at(0, Round(1)), Endorsed(f.parent.id()));
    assert_eq!(restored.local_vote_at(1, Round(1)), Unknown);
    assert_eq!(restored.local_vote_at(0, Round(2)), Unknown);
    let mut other = f.set.members().to_vec();
    other[0].stake += 1;
    for fresh in [
        reboot(2, GENESIS, 0, &f.set, last, pref, true),
        reboot(3, Hash([60; 32]), 0, &f.set, last, pref, true),
        reboot(3, GENESIS, 1, &f.set, last, pref, true),
        reboot(
            3,
            GENESIS,
            0,
            &ValidatorSet::new_members(other),
            last,
            pref,
            true,
        ),
        reboot(3, GENESIS, 0, &f.set, Round(3), pref, true),
        reboot(3, GENESIS, 0, &f.set, last, Round(1), true),
        reboot(3, GENESIS, 0, &f.set, last, pref, false),
    ] {
        assert_eq!(fresh.local_vote_at(fresh.epoch(), Round(1)), Unknown);
    }
}

#[test]
fn a_quorum_of_different_reports_forms_a_tc_and_another_core_votes_for_its_certified_parent() {
    let f = Fixture::new();
    let tc = f.collect();
    assert!(f.voted(tc.clone()));
    let peer = f.core(3, GENESIS, 0, &f.set);
    assert!(peer.accepts_timeout_cert(&tc));
    assert!(!f
        .core(3, Hash([58; 32]), 0, &f.set)
        .accepts_timeout_cert(&tc));
    assert!(!f.core(3, GENESIS, 1, &f.set).accepts_timeout_cert(&tc));
    let mut changed = f.set.members().to_vec();
    changed
        .iter_mut()
        .find(|m| m.node_id == f.keys[0].node_id())
        .unwrap()
        .stake = 2;
    assert!(!f
        .core(3, GENESIS, 0, &ValidatorSet::new_members(changed))
        .accepts_timeout_cert(&tc));
    let mut replaced = tc.clone();
    replaced.high_qc = QuorumCert::genesis();
    assert!(!peer.accepts_timeout_cert(&replaced));
    let mut altered = tc.clone();
    let TimeoutProof::Statements { reports, .. } = &mut altered.agg else {
        unreachable!()
    };
    let i = reports.iter().position(|q| q.round == Round(0)).unwrap();
    reports[i] = (&f.qc).into(); // same maximum: only the signer association can catch this
    assert!(!f.voted(altered));
    let mut other_round = tc.clone();
    other_round.round = Round(3);
    assert!(!peer.accepts_timeout_cert(&other_round));
    let mut damaged = tc;
    damaged.high_qc.agg = AggSig::default();
    assert!(!peer.accepts_timeout_cert(&damaged));
}

#[test]
fn malformed_or_substituted_carrying_qc_never_contributes_to_a_latest_tc() {
    let f = Fixture::new();
    let mut c = f.core(3, GENESIS, 0, &f.set);
    c.round = VIEW;
    for index in 0..2 {
        c.handle(
            Event::RemoteTimeout(f.report(index, QuorumCert::genesis())),
            0,
        );
    }
    let mut substituted = f.report(2, QuorumCert::genesis());
    substituted.inner.high_qc = f.qc.clone();
    c.handle(Event::RemoteTimeout(substituted), 0);
    let mut wrong = f.qc.clone();
    wrong.agg = AggSig::default();
    c.handle(Event::RemoteTimeout(f.report(2, wrong)), 0);
    let mut prior = f.parent.clone();
    prior.epoch = 7;
    let id = prior.id();
    let msg = vote_digest(&id, prior.round);
    let signatures: Vec<_> = f.keys[..3]
        .iter()
        .map(|k| (k.node_id(), k.sign_bls_vote(&msg.0)))
        .collect();
    let other_epoch = QuorumCert {
        block_id: id,
        round: prior.round,
        agg: BlsMultiSig::aggregate(&signatures),
    };
    assert!(
        authenticated_qc(&other_epoch, &f.set),
        "same keys still verify the QC alone"
    );
    c.handle(Event::RemoteTimeout(f.report(2, other_epoch.clone())), 0); // unknown header
    c.tree.insert(prior);
    c.handle(Event::RemoteTimeout(f.report(2, other_epoch)), 0); // known, wrong epoch
    let mut false_genesis = QuorumCert::genesis();
    false_genesis.block_id = Hash([99; 32]);
    c.handle(Event::RemoteTimeout(f.report(2, false_genesis)), 0);
    assert!(c.high_tc.is_none());
    assert_eq!(c.high_qc(), &QuorumCert::genesis());
    assert_eq!(c.timeouts[&VIEW].len(), 2);
    c.handle(Event::RemoteTimeout(f.report(2, f.qc.clone())), 0);
    assert!(
        c.high_tc.is_some(),
        "the same slot remains usable by a valid report"
    );
}

#[test]
fn relay_and_stale_reply_sign_the_local_report_and_latest_does_not_accept_legacy_proofs() {
    let f = Fixture::new();
    let mut relay = f.core(3, GENESIS, 0, &f.set);
    relay.handle(Event::RemoteTimeout(f.report(0, QuorumCert::genesis())), 0);
    let commands = relay.handle(Event::RemoteTimeout(f.report(1, QuorumCert::genesis())), 0);
    let emitted = commands
        .into_iter()
        .find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
            _ => None,
        })
        .expect("f+1 reporters relay one future view");
    assert_eq!(emitted.inner.sender, f.keys[3].node_id());
    assert!(relay.authentic_timeout(&emitted.inner, &emitted.sig));
    let mut ahead = f.core(3, GENESIS, 0, &f.set);
    ahead.round = Round(5);
    ahead.stuck_in_round = true;
    ahead.high_qc = f.qc.clone();
    let reply = ahead
        .handle(Event::RemoteTimeout(f.report(0, QuorumCert::genesis())), 0)
        .into_iter()
        .find_map(|c| match c {
            Command::Send(to, ConsensusMessage::Timeout(t)) if to == f.keys[0].node_id() => Some(t),
            _ => None,
        })
        .expect("reply to a recent stale report");
    assert_eq!(reply.inner.high_qc, f.qc);
    assert!(relay.authentic_timeout(&reply.inner, &reply.sig));
    let mut legacy = f.collect();
    let signatures: Vec<_> = f.keys[..3]
        .iter()
        .map(|k| {
            (
                k.node_id(),
                k.sign(Domain::Timeout, &timeout_digest(0, VIEW).0),
            )
        })
        .collect();
    legacy.agg = azbft_crypto::aggregator::SecpMultiSig::aggregate(&signatures).into();
    assert!(
        !ahead.accepts_timeout_cert(&legacy),
        "no downgrade on a latest network"
    );
    let mut old = f.core(3, GENESIS, 0, &f.set);
    old.timeout_context = None;
    assert!(old.accepts_timeout_cert(&legacy));
    assert!(
        !old.accepts_timeout_cert(&f.collect()),
        "legacy mode does not partially interpret latest semantics"
    );
}
