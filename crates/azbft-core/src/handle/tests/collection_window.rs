//! Bounded collection of votes, timeouts and no-endorsements, and the staging
//! check for execution-derived validator sets.

use super::*;

fn vote(kp: &Kp, round: u64, block: Hash) -> Signed<Vote> {
    sign_vote(
        kp,
        &Vote {
            epoch: 0,
            block_id: block,
            round: Round(round),
            voter: kp.node_id(),
        },
    )
}

fn block_hash(tag: u64) -> Hash {
    blake3_id(&tag.to_le_bytes())
}

fn timeout_from(kp: &Kp, round: u64) -> Signed<Timeout> {
    sign_timeout(
        kp,
        &timeout_msg(0, Round(round), QuorumCert::genesis(), kp.node_id()),
    )
}

fn far_timeout_senders(core: &ConsensusCore) -> Vec<(Round, NodeId)> {
    let from = Round(core.round().0 + 2);
    core.timeouts
        .range(from..)
        .flat_map(|(r, entries)| entries.iter().map(move |e| (*r, e.sig.signer)))
        .collect()
}

#[test]
fn votes_outside_the_collection_window_are_not_kept() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let now = core.round().0;

    // Far ahead, with a block nobody proposed: dropped before any map is touched.
    for (i, round) in [now + VOTE_FUTURE_WINDOW + 1, now + 1000, u64::MAX]
        .into_iter()
        .enumerate()
    {
        let _ = core.handle(Event::Vote(vote(&kps[1], round, block_hash(i as u64))), 0);
    }
    assert!(core.votes.is_empty());
    assert!(core.voted.is_empty());

    // The window's last round is still collected.
    let _ = core.handle(
        Event::Vote(vote(&kps[1], now + VOTE_FUTURE_WINDOW, block_hash(99))),
        0,
    );
    assert_eq!(core.votes.len(), 1);
    assert_eq!(core.voted.len(), 1);
}

#[test]
fn an_equivocating_voter_adds_at_most_one_conflicting_entry_per_round() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let round = core.round().0;

    let _ = core.handle(Event::Vote(vote(&kps[1], round, block_hash(1))), 0);
    let mut proofs = 0;
    for tag in 2..10 {
        let out = core.handle(Event::Vote(vote(&kps[1], round, block_hash(tag))), 0);
        proofs += out
            .iter()
            .filter(|c| matches!(c, Command::Equivocation(_)))
            .count();
    }
    assert_eq!(proofs, 1, "the equivocation is reported once");
    assert_eq!(
        core.votes.len(),
        2,
        "the vote and one conflicting vote are collected, no more"
    );
}

#[test]
fn a_forged_vote_takes_at_most_one_entry_per_claimed_voter_and_round() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let round = core.round().0;

    // kps[2] signs votes that claim kps[1] as the voter: the signatures do not
    // verify. The first is held unverified (optimistic collection); every
    // further block is checked at once and refused.
    for tag in 0..20 {
        let forged = sign_vote(
            &kps[2],
            &Vote {
                epoch: 0,
                block_id: block_hash(tag),
                round: Round(round),
                voter: kps[1].node_id(),
            },
        );
        let _ = core.handle(Event::Vote(forged), 0);
    }
    assert_eq!(core.votes.len(), 1);
}

#[test]
fn rounds_below_the_floor_are_pruned_when_the_round_advances() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let round = core.round().0;
    let _ = core.handle(Event::Vote(vote(&kps[1], round, block_hash(1))), 0);
    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], round)), 0);
    assert!(!core.votes.is_empty());
    assert!(!core.timeouts.is_empty());

    // A certified round far above: the floor rises to min(round - window, high_qc).
    core.high_qc = QuorumCert {
        round: Round(round + 8),
        ..QuorumCert::genesis()
    };
    let mut out = Vec::new();
    core.advance_round(Round(round + 10), RoundExit::Certified, &mut out);
    assert_eq!(core.collection_floor(), Round(round + 8));
    assert!(core.votes.is_empty());
    assert!(core.voted.is_empty());
    assert!(core.timeouts.is_empty());

    // Below the floor nothing is collected any more.
    let _ = core.handle(Event::Vote(vote(&kps[2], round + 7, block_hash(2))), 0);
    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[2], round + 7)), 0);
    assert!(core.votes.is_empty());
    assert!(core.timeouts.is_empty());
}

#[test]
fn the_floor_never_rises_above_high_qc() {
    let (_, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let mut out = Vec::new();
    // Rounds ended by timeouts leave high_qc at genesis: its late votes stay collectable.
    core.advance_round(Round(40), RoundExit::TimedOut, &mut out);
    assert_eq!(core.collection_floor(), Round(0));
}

#[test]
fn far_future_timeouts_keep_one_verified_entry_per_sender() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let now = core.round().0;

    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], now + 10)), 0);
    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], now + 20)), 0);
    // A lower one after a higher one is ignored.
    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], now + 15)), 0);
    assert_eq!(
        far_timeout_senders(&core),
        vec![(Round(now + 20), kps[1].node_id())]
    );
    assert!(core.timeouts.values().flatten().all(|e| e.sig.verified));

    // A forged far-future timeout for another sender is refused, so it cannot
    // take that sender's place.
    let forged = sign_timeout(
        &kps[1],
        &timeout_msg(0, Round(now + 30), QuorumCert::genesis(), kps[2].node_id()),
    );
    let _ = core.handle(Event::RemoteTimeout(forged), 0);
    assert_eq!(far_timeout_senders(&core).len(), 1);
}

#[test]
fn far_future_timeouts_from_f_plus_one_senders_still_echo() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let target = core.round().0 + 20;

    // n = 4, quorum 3: f + 1 = 2 distinct senders at one far round make this
    // lagging node time it out too (the catch-up path).
    let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], target)), 0);
    let out = core.handle(Event::RemoteTimeout(timeout_from(&kps[2], target)), 0);
    assert!(out.iter().any(|c| matches!(
        c,
        Command::Broadcast(ConsensusMessage::Timeout(t)) if t.inner.info.round == Round(target)
    )));
}

#[test]
fn an_inadmissible_execution_set_is_not_staged() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    core.set_execution_reconfig_from(1);

    let _ = core.handle(Event::RequestExecutionReconfig(vset.clone()), 0);
    assert!(core.pending_reconfig.is_some(), "a valid set is staged");

    // A second validator registered with a copy of the first one's BLS key
    // and proof of possession: voters would refuse the set, so it is not staged,
    // and it replaces the set staged before.
    let first = kps[0].member(1);
    let mut copy = kps[3].member(1);
    copy.bls_pubkey = first.bls_pubkey.clone();
    copy.bls_pop = first.bls_pop.clone();
    let duplicate =
        ValidatorSet::new_members(vec![first, kps[1].member(1), kps[2].member(1), copy]);
    let _ = core.handle(Event::RequestExecutionReconfig(duplicate), 0);
    assert!(core.pending_reconfig.is_none());

    // A member whose proof of possession does not verify is refused the same way.
    let mut bad_pop = kps[3].member(1);
    bad_pop.bls_pop = kps[2].member(1).bls_pop;
    let unproven = ValidatorSet::new_members(vec![
        kps[0].member(1),
        kps[1].member(1),
        kps[2].member(1),
        bad_pop,
    ]);
    let _ = core.handle(Event::RequestExecutionReconfig(unproven), 0);
    assert!(core.pending_reconfig.is_none());
}

/// One validator sends votes and timeouts for every round it can name (forged
/// signatures, random blocks, real equivocations). What the core holds stays
/// bounded by the window and the number of validators, not by the number of
/// messages.
#[test]
fn a_flood_from_one_validator_stays_bounded() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();
    let now = core.round().0;
    let n = vset.len() as u64;
    // A decodable signature that verifies for nothing it is attached to.
    let junk = vote(&kps[1], 0, block_hash(u64::MAX)).sig;

    // 200,000 forged votes: random blocks, rounds across the window and far
    // outside it, claiming every validator in turn.
    for i in 0..200_000u64 {
        let round = if i % 50 == 0 {
            now + i % (VOTE_FUTURE_WINDOW + 1)
        } else {
            now + 1_000 + i
        };
        let forged = Signed {
            inner: Vote {
                epoch: 0,
                block_id: block_hash(i),
                round: Round(round),
                voter: kps[(i % n) as usize].node_id(),
            },
            sig: junk.clone(),
        };
        let _ = core.handle(Event::Vote(forged), 0);
    }
    // Real equivocations from the sender's own key, many blocks per round.
    for round in now..now + 8 {
        for tag in 0..20 {
            let _ = core.handle(
                Event::Vote(vote(
                    &kps[1],
                    round,
                    block_hash(1_000_000 + round * 100 + tag),
                )),
                0,
            );
        }
    }
    // Timeouts: its own, signed, for every round up to far ahead, and forged ones
    // claiming the other validators.
    for round in now..now + 300 {
        let _ = core.handle(Event::RemoteTimeout(timeout_from(&kps[1], round)), 0);
        let forged = sign_timeout(
            &kps[1],
            &timeout_msg(0, Round(round), QuorumCert::genesis(), kps[2].node_id()),
        );
        let _ = core.handle(Event::RemoteTimeout(forged), 0);
    }

    let window = COLLECTION_PAST_WINDOW + VOTE_FUTURE_WINDOW + 1;
    let vote_entries: usize = core.votes.values().map(|v| v.len()).sum();
    assert!(
        vote_entries as u64 <= window * n * 2,
        "vote entries {vote_entries}"
    );
    assert!(
        core.voted.len() as u64 <= window * n,
        "voted {}",
        core.voted.len()
    );
    // Near rounds hold one entry per sender each; far rounds one per sender in all.
    let near = core
        .timeouts
        .range(..Round(now + 2))
        .map(|(_, e)| e.len())
        .sum::<usize>() as u64;
    let far = far_timeout_senders(&core).len() as u64;
    assert!(
        near <= (COLLECTION_PAST_WINDOW + 2) * n,
        "near timeouts {near}"
    );
    assert!(far <= n, "far timeouts {far}");
}
