//! Late vote collection and superset parent QCs (az-bft#25).

use super::*;
use crate::ProposalBuildContext;
use azbft_crypto::aggregator::verify_agg;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

fn dummy_block(round: u64, author: NodeId) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: round,
        timestamp_ms: round,
        epoch: 0,
        round: Round(round),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&format!("payload-{round}").into_bytes()),
        author,
        reconfig: None,
    }
}

fn find_create_payload(cmds: &[Command]) -> Option<(Round, QuorumCert)> {
    cmds.iter().find_map(|c| match c {
        Command::CreatePayload { round, parent } => Some((*round, parent.clone())),
        _ => None,
    })
}

fn find_broadcast_proposal(cmds: &[Command]) -> Option<Proposal> {
    cmds.iter().find_map(|c| match c {
        Command::Broadcast(ConsensusMessage::Proposal(sp)) => Some(sp.inner.clone()),
        _ => None,
    })
}

fn has_persist(cmds: &[Command]) -> bool {
    cmds.iter().any(|c| matches!(c, Command::Persist(_)))
}

#[test]
fn late_vote_after_qc_formed_enters_superset_parent_qc_without_extra_persist() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let leader2_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, leader2_idx);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());

    // Pick 3 voters (including leader2 so leader2 is not the missing signer)
    // and leave the 4th voter as the slow/late voter.
    let slow_idx = (0..4).find(|&i| i != leader2_idx).unwrap();
    let fast: Vec<usize> = (0..4).filter(|&i| i != slow_idx).collect();

    let mut create_req = None;
    for &i in &fast {
        let v = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kps[i].node_id(),
        };
        let out = core.handle(Event::Vote(sign_vote(&kps[i], &v)), 10);
        if let Some(req) = find_create_payload(&out) {
            create_req = Some(req);
        }
    }
    let (round, parent_qc_3) = create_req.expect("quorum forms QC and requests payload");
    assert_eq!(round, Round(2));
    assert_eq!(parent_qc_3.agg.signers.count(), 3);
    assert!(!core.parent_votes_complete(&parent_qc_3));

    // Host freezes ProposalBuildContext from the 3-signer parent QC.
    let context = core
        .proposal_build_context(round, &parent_qc_3, 11)
        .expect("context freezes on 3-signer parent");
    assert_eq!(context.parent, parent_qc_3);

    // Late 4th vote arrives after quorum while payload preparation is in flight.
    let late_vote = Vote {
        epoch: 0,
        block_id: b1.id(),
        round: Round(1),
        voter: kps[slow_idx].node_id(),
    };
    let late_out = core.handle(Event::Vote(sign_vote(&kps[slow_idx], &late_vote)), 12);
    assert!(
        late_out.is_empty(),
        "late vote must emit no Persist or duplicate commands; got {late_out:?}"
    );
    assert_eq!(
        core.high_qc().agg.signers.count(),
        3,
        "late vote must not mutate high_qc before proposing"
    );
    assert!(core.parent_votes_complete(&parent_qc_3));

    // Duplicate delivery of the same late vote is a no-op.
    let dup_out = core.handle(Event::Vote(sign_vote(&kps[slow_idx], &late_vote)), 12);
    assert!(dup_out.is_empty());

    // PayloadReady with the original 3-signer context succeeds and emits a
    // proposal carrying the verified 4-signer superset parent QC.
    let prop_out = core.handle(
        Event::PayloadReady {
            context,
            payload: b"txs".to_vec(),
        },
        13,
    );
    let proposal = find_broadcast_proposal(&prop_out).expect("proposal broadcast");
    let block = proposal.block();
    assert_eq!(block.parent_qc.round, Round(1));
    assert_eq!(block.parent_qc.block_id, b1.id());
    assert_eq!(
        block.parent_qc.agg.signers.count(),
        4,
        "superset parent QC must include the late 4th voter"
    );
    assert!(
        verify_agg(
            &block.parent_qc.agg,
            &vote_digest(&CHAIN, 0, &b1.id(), Round(1)),
            Domain::Vote,
            &vset,
        )
        .is_ok(),
        "superset parent QC must verify under fast_aggregate_verify"
    );
    assert_eq!(core.high_qc(), &block.parent_qc);
}

#[test]
fn late_invalid_vote_is_ignored_and_real_late_vote_still_enters_superset_qc() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let leader2_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, leader2_idx);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());

    let slow_idx = (0..4).find(|&i| i != leader2_idx).unwrap();
    let mut parent = None;
    for i in (0..4).filter(|&i| i != slow_idx) {
        let v = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kps[i].node_id(),
        };
        if let Some((_, p)) =
            find_create_payload(&core.handle(Event::Vote(sign_vote(&kps[i], &v)), 10))
        {
            parent = Some(p);
        }
    }
    let parent = parent.unwrap();
    let context = core.proposal_build_context(Round(2), &parent, 11).unwrap();

    // Forged late vote (signed by the wrong key) must be rejected and must not
    // block the real vote from entering the superset QC.
    let late_vote = Vote {
        epoch: 0,
        block_id: b1.id(),
        round: Round(1),
        voter: kps[slow_idx].node_id(),
    };
    let forged = Signed {
        inner: late_vote.clone(),
        sig: sign_vote(&kps[leader2_idx], &late_vote).sig,
    };
    assert!(core.handle(Event::Vote(forged), 12).is_empty());
    assert!(!core.parent_votes_complete(&parent));
    assert_eq!(core.superset_qc(&parent).agg.signers.count(), 3);

    // Real late vote then arrives and completes all 4 signers.
    assert!(core
        .handle(Event::Vote(sign_vote(&kps[slow_idx], &late_vote)), 13)
        .is_empty());
    assert!(core.parent_votes_complete(&parent));
    let out = core.handle(
        Event::PayloadReady {
            context,
            payload: b"ok".to_vec(),
        },
        14,
    );
    let proposal = find_broadcast_proposal(&out).expect("proposal broadcast");
    assert_eq!(proposal.block().parent_qc.agg.signers.count(), 4);
}

#[test]
fn process_qc_upgrades_to_superset_qc_and_never_downgrades() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());

    let msg = vote_digest(&CHAIN, 0, &b1.id(), Round(1));
    let sigs4: Vec<(NodeId, Vec<u8>)> = kps
        .iter()
        .map(|k| (k.node_id(), k.0.sign_bls(Domain::Vote, &msg.0)))
        .collect();
    let qc3 = QuorumCert {
        block_id: b1.id(),
        round: Round(1),
        agg: aggregate(&vset, &sigs4[..3]).unwrap(),
    };
    let qc4 = QuorumCert {
        block_id: b1.id(),
        round: Round(1),
        agg: aggregate(&vset, &sigs4).unwrap(),
    };

    // Adopt 3-signer QC first.
    let mut out = Vec::new();
    assert!(core.process_qc(&qc3, &mut out));
    assert_eq!(core.high_qc().agg.signers.count(), 3);

    // Receiving 4-signer superset QC for the same (round, block_id) upgrades high_qc.
    let mut out = Vec::new();
    assert!(core.process_qc(&qc4, &mut out));
    assert_eq!(core.high_qc(), &qc4);

    // Re-receiving 3-signer QC via SyncApply or timeout must NEVER downgrade high_qc
    // and must not trigger Persist.
    let sync_out = core.handle(
        Event::SyncApply {
            blocks: Vec::new(),
            commit_qc: qc3,
        },
        20,
    );
    assert_eq!(core.high_qc(), &qc4);
    assert!(!has_persist(&sync_out));
}

#[test]
fn peer_delivered_superset_qc_keeps_inflight_payload_ready_valid_while_forged_parent_is_rejected() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let leader2_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, leader2_idx);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());

    let slow_idx = (0..4).find(|&i| i != leader2_idx).unwrap();
    let mut parent3 = None;
    for i in (0..4).filter(|&i| i != slow_idx) {
        let v = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kps[i].node_id(),
        };
        if let Some((_, p)) =
            find_create_payload(&core.handle(Event::Vote(sign_vote(&kps[i], &v)), 10))
        {
            parent3 = Some(p);
        }
    }
    let parent3 = parent3.unwrap();
    let context = core.proposal_build_context(Round(2), &parent3, 11).unwrap();

    // A peer delivers a 4-signer QC for the same (round 1, b1) before PayloadReady lands.
    let msg = vote_digest(&CHAIN, 0, &b1.id(), Round(1));
    let sigs4: Vec<(NodeId, Vec<u8>)> = kps
        .iter()
        .map(|k| (k.node_id(), k.0.sign_bls(Domain::Vote, &msg.0)))
        .collect();
    let qc4 = QuorumCert {
        block_id: b1.id(),
        round: Round(1),
        agg: aggregate(&vset, &sigs4).unwrap(),
    };
    let _ = core.handle(
        Event::SyncApply {
            blocks: Vec::new(),
            commit_qc: qc4.clone(),
        },
        12,
    );
    assert_eq!(core.high_qc(), &qc4);

    // Negative control: a tampered/forged parent QC with matching (round, block_id)
    // is still rejected by on_payload_ready.
    let mut forged_ctx = context.clone();
    forged_ctx.parent.agg.agg_sig[0] ^= 0xff;
    let forged_out = core.handle(
        Event::PayloadReady {
            context: forged_ctx,
            payload: b"bad".to_vec(),
        },
        13,
    );
    assert!(find_broadcast_proposal(&forged_out).is_none());

    // Legitimate in-flight context frozen with parent3 still succeeds and
    // broadcasts a proposal carrying the upgraded 4-signer qc4.
    let ok_out = core.handle(
        Event::PayloadReady {
            context,
            payload: b"good".to_vec(),
        },
        14,
    );
    let proposal = find_broadcast_proposal(&ok_out).expect("in-flight prepare must not be dropped");
    assert_eq!(proposal.block().parent_qc, qc4);
}

#[test]
fn parent_votes_complete_skips_waiting_for_self_after_leaving_round() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let leader2_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, leader2_idx);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());

    // The OTHER 3 validators form QC(b1) before leader2 itself ever voted in round 1.
    let mut parent = None;
    for i in (0..4).filter(|&i| i != leader2_idx) {
        let v = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kps[i].node_id(),
        };
        if let Some((_, p)) =
            find_create_payload(&core.handle(Event::Vote(sign_vote(&kps[i], &v)), 10))
        {
            parent = Some(p);
        }
    }
    let parent = parent.unwrap();
    assert_eq!(core.round(), Round(2));
    assert_eq!(parent.agg.signers.count(), 3);
    // Only self is missing, and self already left round 1 without voting for b1:
    // no further vote will ever arrive, so waiting would be wasted latency.
    assert!(core.parent_votes_complete(&parent));
}

#[test]
fn late_vote_after_qc_formed_still_detects_equivocation() {
    let (kps, vset) = validators();
    let leader2 = vset.leader(Round(2));
    let leader2_idx = kps.iter().position(|k| k.node_id() == leader2).unwrap();
    let mut core = core_as(&vset, leader2_idx);
    let _ = core.start();

    let b1 = dummy_block(1, vset.leader(Round(1)));
    core.tree_insert_for_test(b1.clone());
    let slow_idx = (0..4).find(|&i| i != leader2_idx).unwrap();

    for i in (0..4).filter(|&i| i != slow_idx) {
        let v = Vote {
            epoch: 0,
            block_id: b1.id(),
            round: Round(1),
            voter: kps[i].node_id(),
        };
        let _ = core.handle(Event::Vote(sign_vote(&kps[i], &v)), 10);
    }

    // Valid late vote enters superset pool...
    let v_a = Vote {
        epoch: 0,
        block_id: b1.id(),
        round: Round(1),
        voter: kps[slow_idx].node_id(),
    };
    assert!(core
        .handle(Event::Vote(sign_vote(&kps[slow_idx], &v_a)), 11)
        .is_empty());

    // ...and a conflicting vote from the same slow voter still emits Equivocation.
    let v_b = Vote {
        epoch: 0,
        block_id: blake3_id(&b"conflicting-block".to_vec()),
        round: Round(1),
        voter: kps[slow_idx].node_id(),
    };
    let out = core.handle(Event::Vote(sign_vote(&kps[slow_idx], &v_b)), 12);
    assert!(
        out.iter().any(|c| matches!(c, Command::Equivocation(_))),
        "equivocation after late vote must still be detected; got {out:?}"
    );
}

#[derive(Clone, Debug)]
enum SimEvent {
    Msg(Box<ConsensusMessage>),
    Timeout(Round),
    PayloadGrace {
        context: Box<ProposalBuildContext>,
        payload: Vec<u8>,
    },
}

#[derive(Default)]
struct SlowVoterSimResult {
    author_counts: BTreeMap<NodeId, usize>,
    base_turns: BTreeMap<NodeId, usize>,
    missed_turns: BTreeMap<NodeId, usize>,
    four_signer_qcs: usize,
    total_non_genesis_qcs: usize,
    timed_out_rounds: std::collections::BTreeSet<Round>,
}

/// Deterministic 4-validator timed cluster exercising
/// `StakeWeightedSkipAbsentParent` where `slow_node` takes `slow_vote_delay_ms`
/// longer than the other 3 validators to emit its vote, and hosts optionally
/// hold `PayloadReady` for up to `qc_vote_grace_ms` (exiting immediately once
/// `parent_votes_complete` is true).
fn run_slow_voter_sim(
    target_blocks: usize,
    slow_node: usize,
    slow_vote_delay_ms: u64,
    offline_node: Option<usize>,
    qc_vote_grace_ms: u64,
) -> SlowVoterSimResult {
    let (kps, vset) = validators();
    let mut cores: Vec<ConsensusCore> = (0..4)
        .map(|i| {
            let mut c = core_as(&vset, i);
            c.set_leader_mode(LeaderSchedule::StakeWeightedSkipAbsentParent);
            c
        })
        .collect();

    // (deliver_at_ms, seq, target_node_idx, event)
    let mut seq = 0u64;
    let mut queue: BinaryHeap<Reverse<(u64, u64, usize, usize)>> = BinaryHeap::new();
    let mut events: Vec<SimEvent> = Vec::new();
    let mut push = |at: u64, to: usize, ev: SimEvent, q: &mut BinaryHeap<_>, store: &mut Vec<_>| {
        let id = store.len();
        store.push(ev);
        seq += 1;
        q.push(Reverse((at, seq, to, id)));
    };

    // Per-node held payload waiting for either all votes or grace deadline.
    let mut held_grace: Vec<Option<(ProposalBuildContext, Vec<u8>, u64)>> = vec![None; 4];
    let mut committed: Vec<Vec<Block>> = vec![Vec::new(); 4];
    let mut timed_out_rounds = std::collections::BTreeSet::new();

    let mut route = |from: usize,
                     now: u64,
                     cmds: Vec<Command>,
                     cores: &[ConsensusCore],
                     held: &mut [Option<(ProposalBuildContext, Vec<u8>, u64)>],
                     committed: &mut [Vec<Block>],
                     q: &mut BinaryHeap<_>,
                     store: &mut Vec<_>| {
        if offline_node == Some(from) {
            return;
        }
        let vote_extra = if from == slow_node {
            slow_vote_delay_ms
        } else {
            0
        };
        for cmd in cmds {
            match cmd {
                Command::Broadcast(msg) => {
                    let net_delay = 1;
                    for to in 0..4 {
                        if offline_node == Some(to) {
                            continue;
                        }
                        let d = if to == from { 0 } else { net_delay };
                        push(now + d, to, SimEvent::Msg(Box::new(msg.clone())), q, store);
                    }
                }
                Command::Send(target, msg) => {
                    let to = cores.iter().position(|c| c.me() == target).unwrap();
                    if offline_node == Some(to) {
                        continue;
                    }
                    let extra = if matches!(msg, ConsensusMessage::Vote(_)) {
                        vote_extra
                    } else {
                        0
                    };
                    let net = if to == from { 0 } else { 1 };
                    push(
                        now + net + extra,
                        to,
                        SimEvent::Msg(Box::new(msg)),
                        q,
                        store,
                    );
                }
                Command::SetTimer(r, d) => {
                    push(now + d, from, SimEvent::Timeout(r), q, store);
                }
                Command::CreatePayload { round, parent } => {
                    let Some(context) = cores[from].proposal_build_context(round, &parent, now)
                    else {
                        continue;
                    };
                    let payload = round.0.to_le_bytes().to_vec();
                    let consecutive = parent.round.0 != 0 && parent.round.0 + 1 == round.0;
                    if qc_vote_grace_ms > 0
                        && consecutive
                        && !cores[from].parent_votes_complete(&parent)
                    {
                        let deadline = now + qc_vote_grace_ms;
                        held[from] = Some((context.clone(), payload.clone(), deadline));
                        push(
                            deadline,
                            from,
                            SimEvent::PayloadGrace {
                                context: Box::new(context),
                                payload,
                            },
                            q,
                            store,
                        );
                    } else {
                        push(
                            now,
                            from,
                            SimEvent::PayloadGrace {
                                context: Box::new(context),
                                payload,
                            },
                            q,
                            store,
                        );
                    }
                }
                Command::Commit(c) => {
                    committed[from].push(c.block);
                }
                _ => {}
            }
        }
    };

    for i in 0..4 {
        let out = cores[i].start();
        route(
            i,
            1_000,
            out,
            &cores,
            &mut held_grace,
            &mut committed,
            &mut queue,
            &mut events,
        );
    }

    let mut steps = 0usize;
    let observer = if offline_node == Some(0) { 1 } else { 0 };
    while let Some(Reverse((now, _, node, ev_id))) = queue.pop() {
        if committed[observer].len() >= target_blocks || steps > 200_000 {
            break;
        }
        steps += 1;
        if offline_node == Some(node) {
            continue;
        }
        let ev = events[ev_id].clone();
        let out = match ev {
            SimEvent::Msg(m) => {
                let m = *m;
                let is_vote = matches!(m, ConsensusMessage::Vote(_));
                let mut cmds = cores[node].handle(consensus_event(m), now);
                // Early exit: as soon as all remaining votes arrive, release
                // the held payload immediately without waiting for the deadline.
                if is_vote {
                    if let Some((ctx, _, _)) = held_grace[node].as_ref() {
                        if ctx.round == cores[node].round()
                            && cores[node].parent_votes_complete(&ctx.parent)
                        {
                            let (ctx, payload, _) = held_grace[node].take().unwrap();
                            cmds.extend(cores[node].handle(
                                Event::PayloadReady {
                                    context: ctx,
                                    payload,
                                },
                                now,
                            ));
                        }
                    }
                }
                cmds
            }
            SimEvent::Timeout(r) => {
                if r == cores[node].round() {
                    timed_out_rounds.insert(r);
                }
                cores[node].handle(Event::LocalTimeout(r), now)
            }
            SimEvent::PayloadGrace { context, payload } => {
                let context = *context;
                if let Some((held_ctx, _, _)) = &held_grace[node] {
                    if held_ctx.round == context.round && held_ctx.parent == context.parent {
                        held_grace[node] = None;
                    }
                }
                cores[node].handle(Event::PayloadReady { context, payload }, now)
            }
        };
        route(
            node,
            now,
            out,
            &cores,
            &mut held_grace,
            &mut committed,
            &mut queue,
            &mut events,
        );
    }

    // All online nodes must agree on the committed prefix.
    let prefix_len = (0..4)
        .filter(|&i| offline_node != Some(i))
        .map(|i| committed[i].len())
        .min()
        .unwrap();
    assert!(
        prefix_len >= target_blocks.min(10),
        "cluster failed to finalize enough blocks: prefix_len={prefix_len}"
    );
    let reference = committed[observer][..prefix_len].to_vec();
    for (i, chain) in committed.iter().enumerate() {
        if offline_node == Some(i) {
            continue;
        }
        assert_eq!(
            &chain[..prefix_len],
            reference.as_slice(),
            "safety violation: validator {i} diverged"
        );
    }

    let mut res = SlowVoterSimResult {
        timed_out_rounds,
        ..Default::default()
    };
    let mut prev_round = 0u64;
    for b in &reference {
        *res.author_counts.entry(b.author).or_default() += 1;
        if b.parent_qc.round.0 != 0 {
            res.total_non_genesis_qcs += 1;
            if b.parent_qc.agg.signers.count() == 4 {
                res.four_signer_qcs += 1;
            }
        }
        for r in (prev_round + 1)..=b.round.0 {
            let base =
                vset.leader_with_mode(Round(r), LeaderSchedule::StakeWeightedSkipAbsentParent);
            *res.base_turns.entry(base).or_default() += 1;
            if r < b.round.0 || b.author != base {
                *res.missed_turns.entry(base).or_default() += 1;
            }
        }
        prev_round = b.round.0;
    }
    let _ = kps;
    res
}

/// Regression for az-bft#25: under `StakeWeightedSkipAbsentParent`, a healthy
/// validator that is consistently 2 ms slower to vote loses ~30-45% of its base
/// turns when leaders build 3-of-4 QCs immediately, whereas a 3 ms vote-grace
/// window with superset QCs restores equal leader share and ~0% missed turns,
/// while still skipping a genuinely offline validator without timeouts.
#[test]
fn slow_voter_keeps_fair_leader_share_with_vote_grace_under_skip_absent_parent() {
    let (kps, vset) = validators();
    let slow_id = kps[0].node_id();

    // 1. Negative control (no grace): slow validator misses a large fraction of
    //    its base turns and almost no QC has 4 signers.
    let no_grace = run_slow_voter_sim(200, 0, 2, None, 0);
    let slow_turns_no_grace = *no_grace.base_turns.get(&slow_id).unwrap_or(&0);
    let slow_missed_no_grace = *no_grace.missed_turns.get(&slow_id).unwrap_or(&0);
    assert!(
        slow_missed_no_grace * 100 >= slow_turns_no_grace * 20,
        "positive control: without grace, slow validator should lose >=20% of its turns; got {slow_missed_no_grace}/{slow_turns_no_grace}"
    );

    // 2. With 3 ms vote grace + superset QC: slow validator's votes enter the
    //    parent QC, missed turns drop to 0, and timeouts stay 0.
    let with_grace = run_slow_voter_sim(200, 0, 2, None, 3);
    assert!(with_grace.timed_out_rounds.is_empty());
    for m in vset.members() {
        let missed = *with_grace.missed_turns.get(&m.node_id).unwrap_or(&0);
        assert_eq!(
            missed, 0,
            "with vote grace + superset QC, healthy validator {:?} must miss 0 turns (got {missed})",
            m.node_id
        );
    }
    assert!(
        with_grace.four_signer_qcs * 10 >= with_grace.total_non_genesis_qcs * 6,
        "expected most non-genesis QCs to capture all 4 signers; got {}/{}",
        with_grace.four_signer_qcs,
        with_grace.total_non_genesis_qcs
    );

    // 3. Offline validator (f=1) with 3 ms vote grace: once a non-genesis
    //    liveness QC exists (after the initial bootstrap rounds), the crashed
    //    validator is excluded after 3 ms and skipped with zero further timeouts.
    let with_offline = run_slow_voter_sim(80, 0, 0, Some(3), 3);
    assert!(
        with_offline.timed_out_rounds.iter().all(|r| r.0 <= 3),
        "an offline validator must be skipped once a liveness QC exists; timed_out_rounds={:?}",
        with_offline.timed_out_rounds
    );
    let offline_id = kps[3].node_id();
    assert_eq!(
        *with_offline.author_counts.get(&offline_id).unwrap_or(&0),
        0
    );
}
