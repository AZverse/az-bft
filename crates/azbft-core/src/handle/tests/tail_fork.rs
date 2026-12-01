//! Tail-fork resistance: tips in timeouts, re-proposals, no-endorsements,
//! certifying-round commits and their persistence across restarts.

use super::*;

/// One message in flight.
#[derive(Clone, Debug)]
struct Sent {
    from: usize,
    to: usize,
    message: ConsensusMessage,
}

/// A four-validator cluster of real cores with an adversarial network: every
/// message passes `drop` before delivery, and everything delivered is
/// recorded. Payload requests are answered at once.
struct Cluster {
    kps: Vec<Kp>,
    vset: ValidatorSet,
    cores: Vec<ConsensusCore>,
    /// Indices of validators whose own messages are never delivered.
    silent: Vec<usize>,
    /// Every delivered message, in order.
    log: Vec<Sent>,
    /// Commits per validator.
    commits: Vec<Vec<CommittedBlock>>,
    /// The last persisted snapshot per validator.
    persisted: Vec<Option<SafetySnapshot>>,
    /// Blocks each validator received in a proposal (its voted-chain store).
    held: Vec<Vec<Block>>,
    now: LogicalTime,
}

impl Cluster {
    fn new() -> Self {
        let (kps, vset) = validators();
        let cores = (0..4).map(|i| core_as(&vset, i)).collect();
        Self {
            kps,
            vset,
            cores,
            silent: Vec::new(),
            log: Vec::new(),
            commits: vec![Vec::new(); 4],
            persisted: vec![None; 4],
            held: vec![Vec::new(); 4],
            now: 1_000,
        }
    }

    fn index(&self, id: NodeId) -> usize {
        self.cores.iter().position(|c| c.me() == id).unwrap()
    }

    fn leader_index(&self, round: u64) -> usize {
        self.index(self.vset.leader(Round(round)))
    }

    fn kp(&self, i: usize) -> &Kp {
        kp_of(&self.kps, self.cores[i].me())
    }

    /// Deliver until quiet, dropping what `drop` rejects.
    fn run(&mut self, initial: Vec<(usize, Vec<Command>)>, drop: &dyn Fn(&Cluster, &Sent) -> bool) {
        let mut queue: std::collections::VecDeque<Sent> = Default::default();
        for (from, cmds) in initial {
            self.route(&mut queue, from, cmds);
        }
        // A healthy cluster keeps producing rounds without timeouts: stop
        // after a bounded number of deliveries.
        let mut events = 0;
        while let Some(sent) = queue.pop_front() {
            events += 1;
            if events > 2_000 {
                return;
            }
            if self.silent.contains(&sent.from) || drop(self, &sent) {
                continue;
            }
            self.log.push(sent.clone());
            if let ConsensusMessage::Proposal(p) = &sent.message {
                if !self.held[sent.to].contains(&p.inner.tip.block) {
                    self.held[sent.to].push(p.inner.tip.block.clone());
                }
            }
            let out = self.cores[sent.to].handle(consensus_event(sent.message), self.now);
            self.route(&mut queue, sent.to, out);
        }
    }

    fn route(
        &mut self,
        queue: &mut std::collections::VecDeque<Sent>,
        from: usize,
        cmds: Vec<Command>,
    ) {
        for command in cmds {
            match command {
                Command::Broadcast(message) => {
                    for to in 0..self.cores.len() {
                        queue.push_back(Sent {
                            from,
                            to,
                            message: message.clone(),
                        });
                    }
                }
                Command::Send(id, message) => {
                    let to = self.index(id);
                    queue.push_back(Sent { from, to, message });
                }
                Command::CreatePayload { round, parent } => {
                    if let Some(context) =
                        self.cores[from].proposal_build_context(round, &parent, self.now)
                    {
                        let out = self.cores[from].handle(
                            Event::PayloadReady {
                                context,
                                payload: vec![round.0 as u8, from as u8],
                            },
                            self.now,
                        );
                        self.route(queue, from, out);
                    }
                }
                Command::Commit(committed) => self.commits[from].push(*committed),
                Command::Persist(snapshot) => self.persisted[from] = Some(*snapshot),
                _ => {}
            }
        }
    }

    fn start(&mut self, drop: &dyn Fn(&Cluster, &Sent) -> bool) {
        let started: Vec<_> = (0..4).map(|i| (i, self.cores[i].start())).collect();
        self.run(started, drop);
    }

    /// Time out the current round of the given validators, in order.
    fn time_out(&mut self, who: &[usize], drop: &dyn Fn(&Cluster, &Sent) -> bool) {
        self.now += 10;
        let out: Vec<_> = who
            .iter()
            .map(|i| {
                let round = self.cores[*i].round();
                (
                    *i,
                    self.cores[*i].handle(Event::LocalTimeout(round), self.now),
                )
            })
            .collect();
        self.run(out, drop);
    }

    /// Time out every honest validator's round until all of them committed
    /// `id` (or a bound is reached).
    fn settle(&mut self, id: Hash) {
        self.settle_with(id, &no_drop);
    }

    fn settle_with(&mut self, id: Hash, drop: &dyn Fn(&Cluster, &Sent) -> bool) {
        for _ in 0..6 {
            if self.honest().iter().all(|i| self.committed(*i, id)) {
                return;
            }
            let honest = self.honest();
            self.time_out(&honest, drop);
        }
    }

    fn honest(&self) -> Vec<usize> {
        (0..4).filter(|i| !self.silent.contains(i)).collect()
    }

    fn committed(&self, i: usize, id: Hash) -> bool {
        self.commits[i].iter().any(|c| c.block.id() == id)
    }

    fn proposals(&self) -> Vec<Proposal> {
        let mut seen: Vec<Proposal> = Vec::new();
        for sent in &self.log {
            if let ConsensusMessage::Proposal(p) = &sent.message {
                if !seen.contains(&p.inner) {
                    seen.push(p.inner.clone());
                }
            }
        }
        seen
    }

    fn sent_by(&self, i: usize, pred: impl Fn(&ConsensusMessage) -> bool) -> usize {
        self.log
            .iter()
            .filter(|s| s.from == i && pred(&s.message))
            .map(|s| format!("{:?}", s.message))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }
}

fn no_drop(_: &Cluster, _: &Sent) -> bool {
    false
}

fn block_of(p: &Proposal) -> &Block {
    &p.tip.block
}

/// The tail-fork scenario. Round 2's block B2 reaches every validator except
/// `left_out`; the leader of round 3 (`byzantine`) is silent throughout, so no
/// QC for B2 forms (its two honest voters are short of a quorum, and their
/// tip votes too). Returns the cluster after round 3 timed out, and B2.
fn withheld_round_2(left_out: impl Fn(&Cluster) -> usize) -> (Cluster, Block, usize, usize) {
    let mut c = Cluster::new();
    let byzantine = c.leader_index(3);
    c.silent.push(byzantine);
    let left_out = left_out(&c);
    let author = c.leader_index(2);
    assert_ne!(left_out, byzantine);
    assert_ne!(left_out, author);
    let drop_b2 = move |_: &Cluster, s: &Sent| {
        matches!(&s.message, ConsensusMessage::Proposal(p)
            if p.inner.round == Round(2) && s.to == left_out)
    };
    c.start(&drop_b2);
    let b2 = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(2))
        .map(|p| block_of(&p).clone())
        .expect("B2 proposed");
    // Round 2: the two holders voted B2; nobody can certify it. The
    // validator left out never saw QC1 either.
    let holders: Vec<usize> = c.honest().into_iter().filter(|i| *i != left_out).collect();
    for i in &holders {
        assert_eq!(c.cores[*i].round(), Round(2), "validator {i}");
        assert_eq!(c.cores[*i].high_tip().map(Tip::id), Some(b2.id()));
    }
    assert_eq!(c.cores[left_out].round(), Round(1));
    // Round 2 times out at the holders, which report the tip B2; their
    // timeouts carry QC1 to the validator left out, which then times out
    // round 2 as well.
    c.time_out(&holders, &drop_b2);
    assert_eq!(c.cores[left_out].round(), Round(2));
    c.time_out(&[left_out], &drop_b2);
    for i in c.honest() {
        assert_eq!(c.cores[i].round(), Round(3), "validator {i}");
        let tc = c.cores[i].high_tc.clone().expect("TC2");
        assert_eq!(tc.high_tip().map(Tip::id), Some(b2.id()), "validator {i}");
    }
    // Round 3's leader is silent: round 3 times out too.
    let honest = c.honest();
    c.time_out(&honest, &drop_b2);
    (c, b2, byzantine, left_out)
}

/// Two honest validators voted B2 (f + 1 at n = 4); its QC never formed. The
/// leader of round 4 never received B2: it asks for no-endorsements, the
/// holders refuse, no NEC forms, and the round times out. The leader of round
/// 5 re-proposes B2 unchanged, which is certified in round 5 and committed by
/// its fresh child of round 6.
#[test]
fn a_tip_voted_by_f_plus_one_is_reproposed_and_committed() {
    let (mut c, b2, _byzantine, left_out) = withheld_round_2(|c| c.leader_index(4));
    let leader4 = c.leader_index(4);
    assert_eq!(leader4, left_out);
    // Round 4: the leader could not re-propose a tip it does not hold.
    let recovery = c.sent_by(leader4, |m| matches!(m, ConsensusMessage::RoundRecovery(_)));
    assert_eq!(recovery, 1, "one round recovery from the round-4 leader");
    for i in c.honest() {
        let nes = c.sent_by(i, |m| matches!(m, ConsensusMessage::NoEndorsement(_)));
        assert_eq!(
            nes,
            usize::from(i == left_out),
            "validator {i}: only a non-holder no-endorses"
        );
    }
    assert!(
        c.cores[leader4].nec.is_none(),
        "no NEC against an f+1-voted tip"
    );
    assert!(
        !c.proposals().iter().any(|p| p.round == Round(4)),
        "nothing proposed in round 4"
    );
    // Round 4 times out; the round-5 leader holds B2 and re-proposes it.
    let honest = c.honest();
    c.time_out(&honest, &no_drop);
    let reproposal = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(5))
        .expect("a round-5 proposal");
    assert!(reproposal.is_reproposal());
    assert_eq!(block_of(&reproposal).id(), b2.id(), "B2 unchanged");
    // B2 is certified in round 5 and committed by its round-6 child (the
    // silent validator's rounds time out on the way).
    c.settle(b2.id());
    for i in c.honest() {
        assert!(c.committed(i, b2.id()), "validator {i} committed B2");
        let cert = &c.commits[i]
            .iter()
            .find(|cb| cb.block.id() == b2.id())
            .unwrap()
            .cert;
        assert_eq!(cert.child.parent_qc.round, Round(5), "certified in round 5");
        assert!(crate::verify_commit_cert(&CHAIN, cert, &c.vset));
    }
}

/// The same tip, with the silent validator also sending a no-endorsement for
/// every round recovery it sees (it holds B2 and voted nothing): its one
/// no-endorsement and the non-holder's are short of a quorum.
#[test]
fn byzantine_no_endorsements_cannot_drop_an_f_plus_one_voted_tip() {
    let mut c = Cluster::new();
    let byzantine = c.leader_index(3);
    let left_out = c.leader_index(4);
    let author = c.leader_index(2);
    let drop_b2 = move |_: &Cluster, s: &Sent| {
        matches!(&s.message, ConsensusMessage::Proposal(p)
            if p.inner.round == Round(2) && (s.to == left_out || s.to == byzantine))
    };
    // The Byzantine validator is silent except for its no-endorsements.
    let silent_byzantine = move |_: &Cluster, s: &Sent| {
        s.from == byzantine && !matches!(s.message, ConsensusMessage::NoEndorsement(_))
    };
    let drop = move |c: &Cluster, s: &Sent| drop_b2(c, s) || silent_byzantine(c, s);
    c.start(&drop);
    let honest: Vec<usize> = (0..4).filter(|i| *i != byzantine).collect();
    let holders: Vec<usize> = honest.iter().copied().filter(|i| *i != left_out).collect();
    c.time_out(&holders, &drop);
    c.time_out(&[left_out], &drop);
    c.time_out(&honest, &drop);
    assert_ne!(author, left_out);
    assert_eq!(c.cores[left_out].round(), Round(4));
    // Inject the Byzantine no-endorsement for round 4 (it signs anything).
    let tip_qc_round = c.cores[left_out]
        .round_tc(Round(4))
        .and_then(|tc| tc.high_tip())
        .map(|t| t.block.parent_qc.round)
        .expect("TC3 reports the tip");
    let msg = NoEndorsement {
        epoch: 0,
        round: Round(4),
        tip_qc_round,
    };
    let sig = c.kp(byzantine).sign(
        Domain::NoEndorsement,
        &no_endorsement_digest(&CHAIN, &msg).0,
    );
    let byz_ne = ConsensusMessage::NoEndorsement(Signed {
        inner: NoEndorsementVote {
            msg,
            sender: c.cores[byzantine].me(),
        },
        sig,
    });
    let out = c.cores[left_out].handle(consensus_event(byz_ne), c.now);
    c.run(vec![(left_out, out)], &drop);
    assert!(
        c.cores[left_out].nec.is_none(),
        "2f no-endorsements are not an NEC"
    );
    assert!(!c.proposals().iter().any(|p| p.round == Round(4)));
    c.time_out(&honest, &drop);
    let b2 = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(2))
        .map(|p| block_of(&p).clone())
        .unwrap();
    c.settle_with(b2.id(), &drop);
    for i in honest {
        assert!(c.committed(i, b2.id()), "validator {i} committed B2");
    }
}

/// B2 reaches only its author, so at most one validator (f) voted it. The
/// round-3 leader does not hold it, asks for no-endorsements, and every other
/// validator gives one: with the NEC it proposes a fresh block on B2's parent
/// QC, which is voted and the chain moves on.
#[test]
fn a_tip_voted_by_at_most_f_is_replaced_through_an_nec() {
    let mut c = Cluster::new();
    let author = c.leader_index(2);
    let drop_b2 = move |_: &Cluster, s: &Sent| {
        matches!(&s.message, ConsensusMessage::Proposal(p)
            if p.inner.round == Round(2) && s.to != author)
    };
    c.start(&drop_b2);
    let b2 = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(2))
        .map(|p| block_of(&p).clone())
        .unwrap();
    // The author times out first: its timeout carries QC1 to the validators
    // that never saw it, and its tip is in every TC.
    c.time_out(&[author], &drop_b2);
    let others: Vec<usize> = (0..4).filter(|i| *i != author).collect();
    for i in &others {
        assert_eq!(c.cores[*i].round(), Round(2), "validator {i}");
    }
    c.time_out(&others, &drop_b2);
    let leader3 = c.leader_index(3);
    let fresh = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(3))
        .expect("a round-3 proposal");
    assert!(!fresh.is_reproposal());
    assert!(matches!(
        fresh.tip.fresh.as_deref(),
        Some(FreshCert::Nec(_))
    ));
    assert_eq!(
        block_of(&fresh).parent_qc,
        b2.parent_qc,
        "on the tip's parent QC"
    );
    assert_eq!(block_of(&fresh).author, c.cores[leader3].me());
    // Every validator voted it (the author too: its no-endorsement-free vote
    // is allowed because the proposal's TC names B2), and B2 is not committed.
    let voters = c
        .log
        .iter()
        .filter(|s| {
            matches!(&s.message, ConsensusMessage::Vote(v)
            if v.inner.block_id == block_of(&fresh).id())
        })
        .map(|s| s.from)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(voters.len(), 4);
    assert!(
        c.proposals()
            .iter()
            .any(|p| block_of(p).parent_qc.block_id == block_of(&fresh).id()),
        "the fresh block is certified and extended"
    );
    for i in 0..4 {
        assert!(!c.committed(i, b2.id()));
    }
}

/// Tip votes are a backup QC: every validator voted B2, its QC was withheld,
/// and the votes for B2 carried by their round-2 timeouts certify it.
#[test]
fn tip_votes_in_timeouts_certify_the_tip() {
    let mut c = Cluster::new();
    let leader3 = c.leader_index(3);
    // Every round-2 vote goes only to the round-3 leader, which is silent.
    c.silent.push(leader3);
    let to_leader3_only = move |_: &Cluster, s: &Sent| {
        matches!(&s.message, ConsensusMessage::Vote(v) if v.inner.round == Round(2))
            && s.to != leader3
    };
    c.start(&to_leader3_only);
    let b2 = c
        .proposals()
        .into_iter()
        .find(|p| p.round == Round(2))
        .map(|p| block_of(&p).clone())
        .unwrap();
    let honest = c.honest();
    for i in &honest {
        assert_eq!(c.cores[*i].round(), Round(2), "validator {i}");
    }
    c.time_out(&honest, &no_drop);
    for i in honest {
        let timeout = c
            .log
            .iter()
            .find_map(|s| match &s.message {
                ConsensusMessage::Timeout(t) if s.from == i => Some(t.inner.clone()),
                _ => None,
            })
            .expect("timeout");
        assert!(
            timeout.tip_vote.is_some(),
            "validator {i} attaches its tip vote"
        );
        assert_eq!(c.cores[i].high_qc().block_id, b2.id());
        assert_eq!(c.cores[i].high_qc().round, Round(2));
        assert!(c.cores[i].high_tip().is_none(), "the QC reached the tip");
    }
}

/// A whole-cluster restart in the middle of the tail-fork scenario: after
/// round 3 timed out, every validator restarts from its persisted snapshot and
/// the blocks it held. The holders of B2 report it again, and B2 is still
/// re-proposed and committed.
fn restart_mid_tail_fork(keep_tips: bool) -> (Cluster, Block) {
    let (mut c, b2, byzantine, _left_out) = withheld_round_2(|c| c.leader_index(4));
    let snapshots = c.persisted.clone();
    for i in c.honest() {
        let snapshot = snapshots[i].clone().expect("persisted");
        let mut core = core_restored(&c.vset, i, Some(snapshot.clone()));
        for block in &c.held[i] {
            if block.round <= Round(2) {
                core.restore_uncommitted_block(block).expect("held block");
            }
        }
        let tip = if keep_tips {
            snapshot.high_tip.as_ref()
        } else {
            None
        };
        let restored = core.restore_safety_certificates(
            &snapshot.high_qc,
            snapshot.high_qc_block.as_ref(),
            tip,
        );
        assert_eq!(
            restored.is_ok(),
            keep_tips || snapshot.high_tip.is_none(),
            "validator {i}"
        );
        c.cores[i] = core;
    }
    c.cores[byzantine] = core_as(&c.vset, byzantine);
    c.log.clear();
    let started: Vec<_> = c
        .honest()
        .into_iter()
        .map(|i| (i, c.cores[i].start()))
        .collect();
    c.run(started, &no_drop);
    c.settle(b2.id());
    (c, b2)
}

#[test]
fn a_whole_cluster_restart_mid_tail_fork_keeps_the_tip() {
    let (c, b2) = restart_mid_tail_fork(true);
    for i in c.honest() {
        assert!(
            c.committed(i, b2.id()),
            "validator {i} committed B2 after the restart"
        );
    }
}

/// Without its persisted tip a holder restores below the rank it reported, so
/// it refuses to sign at all (fail-stop) instead of reporting a lower rank.
#[test]
fn a_holder_restarted_without_its_tip_signs_nothing() {
    let (c, b2) = restart_mid_tail_fork(false);
    let holders: Vec<usize> = c
        .honest()
        .into_iter()
        .filter(|i| c.held[*i].iter().any(|b| b.id() == b2.id()))
        .collect();
    assert_eq!(holders.len(), 2);
    for i in holders {
        assert!(c.cores[i].certificates_missing(), "validator {i}");
        assert_eq!(c.sent_by(i, |_| true), 0, "validator {i} sent nothing");
    }
}
