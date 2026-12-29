//! A validator that is down for many timeout periods and then restarts must not
//! leave a validator set that needs it stuck in the round the others are in.

use super::*;
use std::collections::VecDeque;

/// Three validators of stake 1 (seeds 1..=3): the quorum is all three, so no
/// round can end without every one of them (f = 0).
fn three_validators() -> ValidatorSet {
    let kps: Vec<Kp> = (1..=3u64).map(Kp::from_seed).collect();
    vset_from(
        kps.iter()
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    )
}

/// A deterministic network of cores under one logical clock. Every message is
/// delivered in order to every validator that is up (a broadcast also loops back
/// to its sender, as the host does); nothing is delivered to a validator that is
/// down. Leaders never get a payload, so every round can only end by timeout, as
/// on a chain whose proposals are not accepted.
struct Net {
    vset: ValidatorSet,
    cores: Vec<Option<ConsensusCore>>,
    timers: Vec<Option<(Round, u64)>>,
    queue: VecDeque<(usize, ConsensusMessage)>,
    now: u64,
}

impl Net {
    fn new(vset: ValidatorSet) -> Self {
        let n = vset.len();
        let mut net = Net {
            cores: (0..n).map(|i| Some(core_as(&vset, i))).collect(),
            timers: vec![None; n],
            queue: VecDeque::new(),
            now: 0,
            vset,
        };
        for i in 0..n {
            let out = net.cores[i].as_mut().unwrap().start();
            net.apply(i, out);
        }
        net
    }

    fn index_of(&self, id: NodeId) -> usize {
        (0..self.cores.len())
            .find(|i| Kp::from_seed(1 + *i as u64).node_id() == id)
            .expect("member")
    }

    fn round(&self, i: usize) -> Round {
        self.cores[i].as_ref().expect("up").round()
    }

    fn apply(&mut self, from: usize, out: Vec<Command>) {
        for command in out {
            match command {
                Command::SetTimer(round, ms) => self.timers[from] = Some((round, self.now + ms)),
                Command::Broadcast(message) => {
                    for to in 0..self.cores.len() {
                        if self.cores[to].is_some() {
                            self.queue.push_back((to, message.clone()));
                        }
                    }
                }
                Command::Send(to, message) => {
                    let to = self.index_of(to);
                    if self.cores[to].is_some() {
                        self.queue.push_back((to, message));
                    }
                }
                _ => {}
            }
        }
    }

    fn deliver(&mut self) {
        while let Some((to, message)) = self.queue.pop_front() {
            let Some(core) = self.cores[to].as_mut() else {
                continue;
            };
            let event = match message {
                ConsensusMessage::Proposal(p) => Event::Proposal(p),
                ConsensusMessage::Vote(v) => Event::Vote(v),
                ConsensusMessage::Timeout(t) => Event::RemoteTimeout(t),
                ConsensusMessage::RoundRecovery(r) => Event::RoundRecovery(r),
                ConsensusMessage::NoEndorsement(n) => Event::NoEndorsement(n),
            };
            let out = core.handle(event, self.now);
            self.apply(to, out);
        }
    }

    /// Fire the earliest armed timer of a validator that is up, if any fires
    /// by `until`; returns whether one fired.
    fn step(&mut self, until: u64) -> bool {
        self.deliver();
        let next = (0..self.cores.len())
            .filter(|i| self.cores[*i].is_some())
            .filter_map(|i| self.timers[i].map(|(round, at)| (at, i, round)))
            .min();
        let Some((at, i, round)) = next.filter(|(at, ..)| *at <= until) else {
            return false;
        };
        self.now = self.now.max(at);
        self.timers[i] = None;
        let out = self.cores[i]
            .as_mut()
            .unwrap()
            .handle(Event::LocalTimeout(round), self.now);
        self.apply(i, out);
        self.deliver();
        true
    }

    fn run_until(&mut self, until: u64, done: impl Fn(&Net) -> bool) -> bool {
        while !done(self) {
            if !self.step(until) {
                return done(self);
            }
        }
        true
    }

    /// Crash validator `i`: its in-memory state and timer are gone; its
    /// persisted safety snapshot (written before every message that depends on
    /// it) is returned.
    fn crash(&mut self, i: usize) -> SafetySnapshot {
        let core = self.cores[i].take().expect("up");
        self.timers[i] = None;
        self.queue.retain(|(to, _)| *to != i);
        core.safety_snapshot()
    }

    /// Restart validator `i` from its persisted snapshot, as the host does.
    fn restart(&mut self, i: usize, snapshot: &SafetySnapshot) {
        let mut core = core_restored(&self.vset, i, Some(snapshot.clone()));
        core.restore_safety_certificates(
            &snapshot.high_qc,
            snapshot.high_qc_block.as_ref(),
            snapshot.high_tip.as_ref(),
        )
        .expect("certificates restored");
        let out = core.start();
        self.cores[i] = Some(core);
        self.apply(i, out);
    }
}

/// The longest round timer (100 ms base, capped backoff).
const CAP_MS: u64 = 100 << crate::pacemaker::MAX_BACKOFF_DOUBLINGS;

fn stuck_round_rejoin(timed_out_before_crash: bool) {
    let vset = three_validators();
    let mut net = Net::new(vset);
    let down = 2usize;
    // Rounds 1..12 all end by timeout certificate: the restored round (one
    // past the high QC, the genesis QC here) is far below the round the others
    // are in.
    let stuck = Round(13);
    assert!(net.run_until(u64::MAX, |n| (0..3).all(|i| n.round(i) >= stuck)));
    assert!((0..3).all(|i| net.round(i) == stuck));
    if timed_out_before_crash {
        // The validator times out the round and makes its watermark durable,
        // but crashes before its timeout reaches anyone.
        let out = net.cores[down]
            .as_mut()
            .unwrap()
            .handle(Event::LocalTimeout(stuck), net.now);
        assert!(out.iter().any(|c| matches!(c, Command::Persist(_))));
    }
    let snapshot = net.crash(down);
    assert_eq!(
        snapshot.last_voted_round,
        if timed_out_before_crash {
            stuck
        } else {
            Round(stuck.0 - 1)
        }
    );
    // Down for many timeout periods: the others time the round out again and
    // again, reach the capped timer, and cannot leave it.
    let down_until = net.now + 20 * CAP_MS;
    net.run_until(down_until, |_| false);
    assert_eq!((net.round(0), net.round(1)), (stuck, stuck));
    net.now = down_until;

    net.restart(down, &snapshot);
    // Each validator waits out at most a few capped timers before the round
    // ends; it must not stay stuck.
    let deadline = net.now + 4 * CAP_MS;
    let progressed = net.run_until(deadline, |n| (0..3).all(|i| n.round(i) > stuck));
    assert!(
        progressed,
        "the rejoined validator must let the round end within a bounded time: rounds {:?}",
        (0..3).map(|i| net.round(i)).collect::<Vec<_>>()
    );
}

#[test]
fn a_validator_down_for_many_timeouts_rejoins_and_the_round_ends() {
    stuck_round_rejoin(false);
}

#[test]
fn a_validator_that_timed_out_the_round_before_crashing_rejoins_and_the_round_ends() {
    stuck_round_rejoin(true);
}

/// The echo of a round the restored watermark already holds carries no tip
/// vote and changes no persisted state, and it is sent once: further timeouts
/// for that round, including its own echo looped back, are not echoed again.
#[test]
fn a_restored_validator_echoes_its_watermark_round_once() {
    let vset = three_validators();
    let stuck = Round(13);
    let snapshot = SafetySnapshot {
        last_voted_round: stuck,
        ..SafetySnapshot::genesis(0)
    };
    let mut core = core_restored(&vset, 2, Some(snapshot.clone()));
    core.restore_safety_certificates(&snapshot.high_qc, None, None)
        .expect("genesis certificate");
    assert_eq!(core.round(), Round(1));
    let peer_timeout = |seed: u64| {
        let kp = Kp::from_seed(seed);
        sign_timeout(
            &kp,
            &timeout_msg(0, stuck, QuorumCert::genesis(), kp.node_id()),
        )
    };
    let echoes = |out: &[Command]| -> Vec<Signed<Timeout>> {
        out.iter()
            .filter_map(|c| match c {
                Command::Broadcast(ConsensusMessage::Timeout(t)) if t.inner.info.round == stuck => {
                    Some(t.clone())
                }
                _ => None,
            })
            .collect()
    };

    let out = core.handle(Event::RemoteTimeout(peer_timeout(1)), 0);
    let echo = echoes(&out);
    assert_eq!(echo.len(), 1, "the stuck round is echoed: {out:?}");
    assert_eq!(echo[0].inner.sender, core.me());
    assert!(
        echo[0].inner.tip_vote.is_none(),
        "no second vote in the round"
    );
    assert!(
        !out.iter().any(|c| matches!(c, Command::Persist(_))),
        "the watermark already held the round"
    );
    assert_eq!(core.safety_rules().last_voted_round, stuck);

    // Its own echo looped back, and another validator's timeout: no echo.
    let again = core.handle(Event::RemoteTimeout(echo[0].clone()), 0);
    assert!(echoes(&again).is_empty());
    let other = core.handle(Event::RemoteTimeout(peer_timeout(2)), 0);
    assert!(echoes(&other).is_empty());
    // With all three, the round ends here as well.
    assert_eq!(core.round(), Round(stuck.0 + 1));
}

/// Two validators below a round both of them already hold do not echo each
/// other's echoes back and forth.
#[test]
fn restored_validators_do_not_echo_each_others_echoes_in_a_loop() {
    let vset = three_validators();
    let stuck = Round(13);
    let snapshot = SafetySnapshot {
        last_voted_round: stuck,
        ..SafetySnapshot::genesis(0)
    };
    let mut cores: Vec<ConsensusCore> = [1usize, 2]
        .into_iter()
        .map(|i| {
            let mut core = core_restored(&vset, i, Some(snapshot.clone()));
            core.restore_safety_certificates(&snapshot.high_qc, None, None)
                .expect("genesis certificate");
            core
        })
        .collect();
    let kp = Kp::from_seed(1);
    let first = sign_timeout(
        &kp,
        &timeout_msg(0, stuck, QuorumCert::genesis(), kp.node_id()),
    );
    let echo_of = |out: Vec<Command>| {
        out.into_iter().find_map(|c| match c {
            Command::Broadcast(ConsensusMessage::Timeout(t)) if t.inner.info.round == stuck => {
                Some(t)
            }
            _ => None,
        })
    };
    let a = echo_of(cores[0].handle(Event::RemoteTimeout(first.clone()), 0)).expect("echo");
    let b = echo_of(cores[1].handle(Event::RemoteTimeout(a), 0)).expect("echo");
    assert!(
        echo_of(cores[0].handle(Event::RemoteTimeout(b.clone()), 0)).is_none(),
        "an echo is not echoed back"
    );
    assert_eq!(cores[0].round(), Round(1));
    assert!(echo_of(cores[1].handle(Event::RemoteTimeout(first), 0)).is_none());
}
