//! Pending admission, the fill path, the connect cascade and the safety halt.

use super::*;
use crate::blocktree::BlockState;
use crate::command::{ConnectFault, FillFault, FillRequest};
use crate::pending::FillOutcome;

/// A certified chain `b1..=bn`: block `i` has round and height `i`, extends
/// the previous one through a QC of the previous round, and is authored by its
/// round-robin leader.
fn certified_chain(kps: &[Kp], vset: &ValidatorSet, n: u64) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    for i in 1..=n {
        let parent_qc = blocks
            .last()
            .map_or_else(QuorumCert::genesis, |p| qc_over(p.id(), p.round, kps));
        blocks.push(Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: i,
            timestamp_ms: i * 10,
            epoch: 0,
            round: Round(i),
            parent_qc,
            payload_hash: blake3_id(&(b"fill".to_vec(), i)),
            author: vset.leader(Round(i)),
            reconfig: None,
        });
    }
    blocks
}

fn proposal(kps: &[Kp], block: &Block) -> Signed<Proposal> {
    sign_proposal(kp_of(kps, block.author), &prop_of(block.clone(), None))
}

fn qc_of(kps: &[Kp], block: &Block) -> QuorumCert {
    qc_over(block.id(), block.round, kps)
}

#[test]
fn sync_page_and_certificate_are_admitted_as_one_unit() {
    let (kps, vset) = validators();
    let mut core = core_as(&vset, 0);
    let chain = certified_chain(&kps, &vset, 3);
    let tip = &chain[2];
    // A stale page boundary must leave the entire prefix available for a clean retry.
    let before = core.high_qc().clone();
    let out = core.handle(
        Event::SyncApply {
            blocks: chain.clone(),
            commit_qc: qc_of(&kps, &chain[1]),
        },
        0,
    );
    assert!(out.is_empty());
    assert_eq!(core.high_qc(), &before);
    assert!(chain.iter().all(|b| !core.contains_block(&b.id())));

    let out = core.handle(
        Event::SyncApply {
            blocks: chain.clone(),
            commit_qc: qc_of(&kps, tip),
        },
        1,
    );
    assert!(out.iter().any(|c| matches!(c, Command::Commit(_))));
    assert_eq!(core.high_qc().block_id, tip.id());
}

#[test]
fn sync_requires_a_certificate_for_each_link_before_insertion() {
    let (kps, vset) = validators();
    for terminal in [false, true] {
        let mut core = core_as(&vset, 0);
        let mut blocks = certified_chain(&kps, &vset, 2);
        if !terminal {
            blocks[1].parent_qc.agg = QuorumCert::genesis().agg;
        }
        let mut commit_qc = qc_of(&kps, &blocks[1]);
        if terminal {
            commit_qc.agg = QuorumCert::genesis().agg;
        }
        let first = blocks[0].id();
        let out = core.handle(Event::SyncApply { blocks, commit_qc }, 0);
        assert!(!core.contains_block(&first));
        assert!(out.is_empty());
        assert_eq!(core.high_qc(), &QuorumCert::genesis());
    }
}

/// `blocks[to]` down to `blocks[from]`, child first.
fn page(blocks: &[Block], to: usize, from: usize) -> Vec<Block> {
    blocks[from..=to].iter().rev().cloned().collect()
}

fn fetched(core: &mut ConsensusCore, blocks: Vec<Block>) -> Vec<Command> {
    core.handle(Event::AncestorsFetched { blocks }, 100)
}

fn fills(out: &[Command]) -> Vec<FillRequest> {
    out.iter()
        .filter_map(|c| match c {
            Command::Fill(request) => Some(*request),
            _ => None,
        })
        .collect()
}

fn faults(out: &[Command]) -> Vec<FillFault> {
    out.iter()
        .filter_map(|c| match c {
            Command::PeerFault(fault) => Some(*fault),
            _ => None,
        })
        .collect()
}

fn connected(out: &[Command]) -> Vec<Hash> {
    out.iter()
        .filter_map(|c| match c {
            Command::Connected(ids) => Some(ids.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn commits(out: &[Command]) -> Vec<CommittedBlock> {
    out.iter()
        .filter_map(|c| match c {
            Command::Commit(cb) => Some((**cb).clone()),
            _ => None,
        })
        .collect()
}

fn halted_reason(out: &[Command]) -> Option<ConnectFault> {
    out.iter().find_map(|c| match c {
        Command::SafetyHalt(halt) => Some(halt.reason),
        _ => None,
    })
}

/// A replica that is not the author of `avoid`.
fn replica(kps: &[Kp], vset: &ValidatorSet, avoid: &[NodeId]) -> ConsensusCore {
    let me = (0..kps.len())
        .find(|i| !avoid.contains(&kps[*i].node_id()))
        .expect("a replica");
    core_as(vset, me)
}

fn deliver(core: &mut ConsensusCore, kps: &[Kp], blocks: &[Block]) -> Vec<Command> {
    blocks
        .iter()
        .flat_map(|b| core.handle(Event::Proposal(proposal(kps, b)), 100))
        .collect()
}

// ---- admission ----

/// A proposal on an unknown parent is held pending, never voted, absorbs its
/// parent QC (the round advances, nothing commits), and asks for the parent.
/// The fetched parent connects both; the cascade commits through the normal
/// rule with linked certificates; delivered again, the proposal is voted in
/// its still-current round.
#[test]
fn a_pending_proposal_connects_when_its_parent_is_fetched_and_is_voted_late() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut core = replica(&kps, &vset, &[chain[3].author]);
    deliver(&mut core, &kps, &chain[..2]);
    let out = deliver(&mut core, &kps, &chain[3..4]);
    let b4 = chain[3].id();
    assert_eq!(core.block_state(&b4), Some(BlockState::Pending));
    assert!(!has_vote(&out), "a pending block is never voted");
    assert!(commits(&out).is_empty());
    assert_eq!(core.round(), Round(4), "its parent QC advanced the round");
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[2].id(),
            height_hint: None,
            count: 3,
        }],
        "an uncertified proposal's height names no height to peers"
    );
    assert!(!core.contains_block(&b4));

    let out = fetched(&mut core, page(&chain, 2, 0));
    assert!(faults(&out).is_empty(), "{out:?}");
    assert_eq!(connected(&out), vec![chain[2].id(), b4]);
    let committed = commits(&out);
    assert_eq!(
        committed.iter().map(|c| c.block.id()).collect::<Vec<_>>(),
        vec![chain[0].id(), chain[1].id()]
    );
    let tail = committed.last().unwrap();
    assert!(tail.two_chain);
    assert!(crate::verify_commit_cert(&CHAIN, &tail.cert, &vset));
    assert_eq!(committed[0].cert.child.id(), chain[1].id());
    assert_eq!(committed[0].cert.commit_qc, chain[2].parent_qc);
    assert!(core.contains_block(&b4));
    assert!(fills(&out).is_empty());
    assert_eq!(core.fill_request(), None);

    let out = deliver(&mut core, &kps, &chain[3..4]);
    assert!(voted_for(&out, &chain[3]), "late vote in round 4: {out:?}");
}

#[test]
fn a_late_connect_is_not_voted_once_its_round_passed_or_was_timed_out() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    // The round passed: a QC for b4 moved the core on.
    let mut core = replica(&kps, &vset, &[chain[3].author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, &chain[3..4]);
    let mut out = Vec::new();
    assert!(core.process_qc(&qc_of(&kps, &chain[3]), &mut out));
    assert_eq!(core.round(), Round(5));
    fetched(&mut core, page(&chain, 2, 0));
    assert!(core.contains_block(&chain[3].id()));
    assert!(!has_vote(&deliver(&mut core, &kps, &chain[3..4])));

    // The round was timed out: last_voted_round already covers it.
    let mut core = replica(&kps, &vset, &[chain[3].author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, &chain[3..4]);
    core.handle(Event::LocalTimeout(Round(4)), 100);
    fetched(&mut core, page(&chain, 2, 0));
    assert!(core.contains_block(&chain[3].id()));
    assert!(!has_vote(&deliver(&mut core, &kps, &chain[3..4])));
}

#[test]
fn admission_refuses_a_forged_parent_certificate_a_past_round_and_another_epoch() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 10);
    let fresh = || {
        let mut core = replica(&kps, &vset, &[]);
        deliver(&mut core, &kps, &chain[..2]);
        core
    };
    // Forged parent certificate, in the window (round 3 while in round 2),
    // naming an unknown parent.
    let mut core = fresh();
    let mut forged = chain[2].clone();
    forged.parent_qc = qc_over(Hash([0x5e; 32]), Round(2), &kps);
    forged.parent_qc.agg = qc_of(&kps, &chain[0]).agg;
    let out = deliver(&mut core, &kps, &[forged.clone()]);
    assert_eq!(core.block_state(&forged.id()), None);
    assert!(fills(&out).is_empty());
    assert_eq!(core.round(), Round(2), "nothing absorbed");
    // The same block with a valid certificate is held.
    let mut genuine = forged.clone();
    genuine.parent_qc = qc_over(Hash([0x5e; 32]), Round(2), &kps);
    deliver(&mut core, &kps, &[genuine.clone()]);
    assert_eq!(core.block_state(&genuine.id()), Some(BlockState::Pending));
    // A proposal for a round the core has left.
    let mut core = fresh();
    let mut out = Vec::new();
    core.process_qc(&qc_of(&kps, &chain[8]), &mut out);
    assert_eq!(core.round(), Round(10));
    deliver(&mut core, &kps, &chain[4..5]);
    assert_eq!(core.block_state(&chain[4].id()), None, "outside the window");
    // Within the window it is held.
    deliver(&mut core, &kps, &chain[9..10]);
    assert_eq!(core.block_state(&chain[9].id()), Some(BlockState::Pending));
    // Another epoch.
    let mut core = fresh();
    let mut other = chain[3].clone();
    other.epoch = 1;
    deliver(&mut core, &kps, &[other.clone()]);
    assert_eq!(core.block_state(&other.id()), None);
}

/// Under a skip-absent schedule the leader of a round is unknown until the
/// parent is: a pending fresh proposal must be signed by its author, and a
/// second block of the same round and author is kept out and reported.
#[test]
fn a_second_pending_block_of_a_round_and_author_is_reported_not_stored() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut core = replica(&kps, &vset, &[chain[3].author]);
    core.set_leader_mode(LeaderSchedule::RoundRobinSkipAbsent);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, &chain[3..4]);
    let mut twin = chain[3].clone();
    twin.payload_hash = blake3_id(&b"twin".to_vec());
    let out = deliver(&mut core, &kps, &[twin.clone()]);
    assert_eq!(core.block_state(&twin.id()), None);
    let proof = out
        .iter()
        .find_map(|c| match c {
            Command::TipEquivocation(p) => Some((**p).clone()),
            _ => None,
        })
        .expect("evidence");
    assert!(crate::verify_tip_equivocation(&CHAIN, &proof, &vset));
    // Signed by someone other than the block's author.
    let mut stranger = chain[3].clone();
    stranger.payload_hash = blake3_id(&b"stranger".to_vec());
    let other = kps.iter().find(|k| k.node_id() != stranger.author).unwrap();
    let mut prop = prop_of(stranger.clone(), None);
    prop.tip.author_sig = kp_of(&kps, stranger.author)
        .sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 0, &stranger.id()));
    let signed = sign_proposal(other, &prop);
    core.handle(Event::Proposal(signed), 100);
    assert_eq!(core.block_state(&stranger.id()), None);
}

// ---- the fill request ----

#[test]
fn the_fill_request_counts_down_to_the_root_and_pages_by_64() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 70);
    // Gap of one and two above a committed root (b3).
    let mut core = replica(&kps, &vset, &[]);
    deliver(&mut core, &kps, &chain[..5]);
    assert_eq!(core.root_height(), 3);
    let out = deliver(&mut core, &kps, &chain[6..7]);
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[5].id(),
            height_hint: None,
            count: 3,
        }]
    );
    let mut core = replica(&kps, &vset, &[]);
    deliver(&mut core, &kps, &chain[..5]);
    let out = deliver(&mut core, &kps, &chain[7..8]);
    assert_eq!(fills(&out)[0].target, chain[6].id());
    assert_eq!(fills(&out)[0].count, 4);

    // 69 missing blocks: a full page, then the rest.
    let mut core = replica(&kps, &vset, &[]);
    let out = deliver(&mut core, &kps, &chain[69..70]);
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[68].id(),
            height_hint: None,
            count: 64,
        }]
    );
    let out = fetched(&mut core, page(&chain, 68, 5));
    assert!(connected(&out).is_empty());
    assert_eq!(core.block_tree().pending_certified(), 64);
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[4].id(),
            height_hint: Some(5),
            count: 5,
        }]
    );
    let out = fetched(&mut core, page(&chain, 4, 0));
    assert_eq!(connected(&out).len(), 70);
    assert_eq!(commits(&out).len(), 68);
    assert_eq!(core.block_tree().pending_certified(), 0);
}

#[test]
fn a_gap_above_the_live_fill_limit_asks_for_committed_sync() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 12);
    let at = |n: usize| {
        let mut core = replica(&kps, &vset, &[]);
        core.set_live_fill_limit(8);
        let out = deliver(&mut core, &kps, &chain[n - 1..n]);
        (core, out)
    };
    let certify = |core: &mut ConsensusCore, n: usize| {
        let mut out = Vec::new();
        core.process_qc(&qc_of(&kps, &chain[n - 1]), &mut out);
    };
    let (mut core, _) = at(8);
    certify(&mut core, 8);
    assert!(
        matches!(core.fill_request(), Some(FillOutcome::Fetch(_))),
        "height 8 is within the limit"
    );
    // A live proposal's own height is not evidence: it is fetched first.
    let (mut core, out) = at(9);
    assert!(!out.iter().any(|c| matches!(c, Command::FillTooFar { .. })));
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[7].id(),
            height_hint: None,
            count: 8,
        }]
    );
    // Once the block is certified, so is the height.
    certify(&mut core, 9);
    assert_eq!(
        core.fill_request(),
        Some(FillOutcome::TooFar {
            target: chain[7].id(),
            height: 9,
            certified: true,
        })
    );
    // Emitted when it changes, and only then.
    let out = core.handle(Event::LocalTimeout(Round(1)), 100);
    assert!(out.contains(&Command::FillTooFar {
        target: chain[7].id(),
        height: 9,
        certified: true,
    }));
    let out = core.handle(Event::LocalTimeout(Round(1)), 100);
    assert!(!out.iter().any(|c| matches!(c, Command::FillTooFar { .. })));
}

/// The high QC alone (no block above it) starts the fill with no height.
/// Before its block connects the leader of the next round does not propose;
/// once it connects it asks for a payload.
#[test]
fn a_high_qc_on_a_missing_block_is_filled_before_the_leader_proposes() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let leader = vset.leader(Round(5));
    let me = kps.iter().position(|k| k.node_id() == leader).unwrap();
    let mut core = core_as(&vset, me);
    core.start();
    deliver(&mut core, &kps, &chain[..3]);
    let sender = kps.iter().find(|k| k.node_id() != leader).unwrap();
    let timeout = sign_timeout(
        sender,
        &timeout_msg(0, Round(4), qc_of(&kps, &chain[3]), sender.node_id()),
    );
    let out = core.handle(Event::RemoteTimeout(timeout), 100);
    assert_eq!(core.round(), Round(5));
    assert!(commits(&out).is_empty());
    assert!(
        !out.iter()
            .any(|c| matches!(c, Command::CreatePayload { .. })),
        "no proposal on an unconnected high QC"
    );
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[3].id(),
            height_hint: None,
            count: 64,
        }]
    );
    let out = fetched(&mut core, page(&chain, 3, 0));
    assert!(out
        .iter()
        .any(|c| matches!(c, Command::CreatePayload { round, .. } if *round == Round(5))));
    assert_eq!(
        commits(&out).last().map(|c| c.block.id()),
        Some(chain[2].id())
    );
}

/// The timeout certificate's tip is a reference too: its parent is fetched.
#[test]
fn the_fill_starts_from_the_timeout_certificates_tip() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut core = replica(&kps, &vset, &[]);
    deliver(&mut core, &kps, &chain[..2]);
    let author_sig = kp_of(&kps, chain[3].author)
        .sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 0, &chain[3].id()));
    let tip = Tip {
        block: chain[3].clone(),
        author_sig,
        fresh: None,
    };
    let reports: Vec<HighExtend> = (0..3)
        .map(|_| HighExtend::Tip(Box::new(tip.clone())))
        .collect();
    let entries: Vec<(NodeId, TimeoutInfo, Vec<u8>)> = kps
        .iter()
        .zip(&reports)
        .map(|(k, he)| {
            let rank = he.rank();
            let info = TimeoutInfo {
                epoch: 0,
                round: Round(4),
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
    let tc = aggregate_timeout_cert(&vset, 0, Round(4), &entries, reports[0].clone()).unwrap();
    let mut out = Vec::new();
    assert!(core.tc_verified(&tc));
    core.process_tc(&tc, &mut out);
    let mut emitted = Vec::new();
    core.emit_fill(&mut emitted);
    assert_eq!(
        fills(&emitted),
        vec![FillRequest {
            target: chain[2].id(),
            height_hint: None,
            count: 3,
        }]
    );
}

// ---- fetched pages ----

#[test]
fn malformed_pages_are_reported_and_only_a_linked_prefix_is_kept() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 8);
    let fresh = || {
        let mut core = replica(&kps, &vset, &[]);
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, &chain[7..8]);
        core
    };
    // Not requested.
    let mut core = fresh();
    let out = fetched(&mut core, page(&chain, 5, 4));
    assert_eq!(faults(&out), vec![FillFault::NotRequested]);
    assert_eq!(core.block_tree().pending_certified(), 0);
    // Oversized.
    let out = fetched(&mut core, vec![chain[6].clone(); 65]);
    assert_eq!(faults(&out), vec![FillFault::Oversized]);
    assert_eq!(core.block_state(&chain[6].id()), None);
    // Unlinked after a valid prefix.
    let mut junk = chain[5].clone();
    junk.payload_hash = blake3_id(&b"junk".to_vec());
    let out = fetched(&mut core, vec![chain[6].clone(), junk.clone()]);
    assert_eq!(faults(&out), vec![FillFault::Unlinked]);
    assert_eq!(core.block_state(&chain[6].id()), Some(BlockState::Pending));
    assert_eq!(core.block_state(&junk.id()), None);
    // An empty page is not a fault; a stale page (already held) neither.
    assert!(faults(&fetched(&mut core, Vec::new())).is_empty());
    assert!(faults(&fetched(&mut core, vec![chain[6].clone()])).is_empty());
    // The rest completes the fill.
    let out = fetched(&mut core, page(&chain, 5, 2));
    assert!(faults(&out).is_empty());
    assert!(core.contains_block(&chain[7].id()));
    // A late answer for blocks committed since is stale, not a fault.
    assert!(core.root_height() >= 3);
    assert!(faults(&fetched(&mut core, page(&chain, 1, 0))).is_empty());
}

/// A block a quorum certified that fails validation against its parent stops
/// the core with evidence; it then handles nothing.
#[test]
fn a_certified_block_with_an_invalid_header_halts_the_core() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut bad = chain[2].clone();
    bad.height = 7;
    let child = Block {
        parent_qc: qc_of(&kps, &bad),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[child.author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, std::slice::from_ref(&child));
    let out = fetched(&mut core, vec![bad.clone()]);
    assert!(matches!(
        halted_reason(&out),
        Some(ConnectFault::Header(
            BlockHeaderV2Error::HeightMismatch { .. }
        ))
    ));
    assert_eq!(out.len(), 1, "a halt is emitted alone");
    let halt = core.safety_halt().expect("halted").clone();
    assert_eq!(halt.block, bad);
    assert_eq!(halt.certificate, Some(child.parent_qc.clone()));
    assert!(core
        .handle(Event::LocalTimeout(core.round()), 100)
        .is_empty());
    assert!(core.start().is_empty());
}

#[test]
fn a_certified_block_with_a_forged_parent_certificate_halts_the_core() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut bad = chain[2].clone();
    bad.parent_qc = qc_over(chain[1].id(), Round(2), &kps[1..]);
    bad.parent_qc.agg = qc_of(&kps, &chain[0]).agg;
    let child = Block {
        parent_qc: qc_of(&kps, &bad),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[child.author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, &[child]);
    let out = fetched(&mut core, vec![bad]);
    assert_eq!(halted_reason(&out), Some(ConnectFault::ParentCertificate));
}

#[cfg(feature = "operator-reconfig")]
#[test]
fn a_certified_block_with_an_unauthorized_reconfiguration_halts_the_core() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let reconfig = |signer: &Kp| Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(signer.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    };
    let run = |signer: &Kp| {
        let mut b3 = chain[2].clone();
        b3.reconfig = Some(reconfig(signer));
        let b4 = Block {
            parent_qc: qc_of(&kps, &b3),
            ..chain[3].clone()
        };
        let mut core = replica(&kps, &vset, &[b4.author]);
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, std::slice::from_ref(&b4));
        let out = fetched(&mut core, vec![b3]);
        (core, out, b4)
    };
    let (_, out, _) = run(&kps[0]);
    assert_eq!(halted_reason(&out), Some(ConnectFault::Reconfig));
    let (core, out, b4) = run(&Kp::from_seed(999_999));
    assert_eq!(halted_reason(&out), None, "operator-signed: {out:?}");
    assert!(core.contains_block(&b4.id()));
}

/// An uncertified live proposal that fails validation when its parent
/// connects is dropped; the core goes on.
#[test]
fn an_uncertified_block_failing_validation_is_dropped_not_halted() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut bad = chain[3].clone();
    bad.height = 9;
    let mut core = replica(&kps, &vset, &[bad.author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, &[bad.clone()]);
    assert_eq!(core.block_state(&bad.id()), Some(BlockState::Pending));
    let out = fetched(&mut core, vec![chain[2].clone()]);
    assert_eq!(halted_reason(&out), None);
    assert!(core.safety_halt().is_none());
    assert_eq!(core.block_state(&bad.id()), None);
    assert_eq!(connected(&out), vec![chain[2].id()]);
}

/// The cascade commits a re-proposed ancestor (certified above its own round)
/// with linked certificates that verify on certifying rounds.
#[test]
fn cascade_commits_a_reproposed_ancestor_with_linked_certificates() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 3);
    let (b1, b2, b3) = (&chain[0], &chain[1], &chain[2]);
    let qc3_late = qc_over(b3.id(), Round(4), &kps);
    let b5 = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 40,
        epoch: 0,
        round: Round(5),
        parent_qc: qc3_late.clone(),
        payload_hash: blake3_id(&b"b5".to_vec()),
        author: vset.leader(Round(5)),
        reconfig: None,
    };
    let b6 = Block {
        height: 5,
        timestamp_ms: 50,
        round: Round(6),
        parent_qc: qc_over(b5.id(), Round(5), &kps),
        payload_hash: blake3_id(&b"b6".to_vec()),
        author: vset.leader(Round(6)),
        ..b5.clone()
    };
    let mut core = replica(&kps, &vset, &[b6.author]);
    deliver(&mut core, &kps, std::slice::from_ref(&b6));
    let out = fetched(
        &mut core,
        vec![b5.clone(), b3.clone(), b2.clone(), b1.clone()],
    );
    let committed = commits(&out);
    assert_eq!(
        committed.iter().map(|c| c.block.id()).collect::<Vec<_>>(),
        vec![b1.id(), b2.id(), b3.id()]
    );
    let tail = committed.last().unwrap();
    assert_eq!(tail.cert.child, b5);
    assert_eq!(tail.cert.commit_qc, b6.parent_qc);
    assert!(tail.two_chain);
    assert!(crate::verify_commit_cert(&CHAIN, &tail.cert, &vset));
    let middle = &committed[1];
    assert_eq!(middle.cert.child, *b3);
    assert_eq!(middle.cert.commit_qc, qc3_late);
}

/// After a restart the durable tip is the root and the persisted high QC's
/// block is held without its parent: the first fill reconnects them without
/// committed synchronization.
#[test]
fn a_restart_reconnects_the_persisted_high_qc_through_the_fill() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 5);
    let mut core = core_restored(&vset, 0, Some(watermarks(Round(5), Round(4))))
        .with_chain_anchor(ChainAnchorV2::from_block(&chain[0]));
    core.restore_committed_tip(&CommitCert {
        block: chain[0].clone(),
        child: chain[1].clone(),
        commit_qc: qc_of(&kps, &chain[1]),
    })
    .unwrap();
    let high_qc = qc_of(&kps, &chain[4]);
    core.restore_safety_certificates(&high_qc, Some(&chain[4]), None)
        .unwrap();
    assert_eq!(core.block_state(&chain[4].id()), Some(BlockState::Pending));
    assert!(core.high_qc_block().is_none());
    let out = core.start();
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[3].id(),
            height_hint: Some(4),
            count: 3,
        }]
    );
    let out = fetched(&mut core, page(&chain, 3, 1));
    assert_eq!(connected(&out).len(), 3);
    assert_eq!(core.high_qc_block(), Some(chain[4].clone()));
}

/// A synchronized committed segment connects through the same checks. A
/// certified block whose author fails this core's configured leader schedule
/// (a local check) still connects: the quorum that certified it decides.
#[test]
fn a_synchronized_segment_with_a_wrong_author_connects_over_the_local_schedule() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 3);
    let mut b2 = chain[1].clone();
    b2.author = vset.leader(Round(3));
    let b3 = Block {
        parent_qc: qc_of(&kps, &b2),
        ..chain[2].clone()
    };
    let mut core = replica(&kps, &vset, &[]);
    let out = core.handle(
        Event::SyncApply {
            blocks: vec![chain[0].clone(), b2.clone(), b3.clone()],
            commit_qc: qc_of(&kps, &b3),
        },
        100,
    );
    assert_eq!(halted_reason(&out), None, "{out:?}");
    assert!(core.contains_block(&b3.id()));
    assert_eq!(core.local_check_overrides(), 1);
}

/// A halt replaces the whole batch: a fault already reported for the same
/// page does not leave with it.
#[test]
fn a_halt_replaces_everything_else_the_event_produced() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut bad = chain[2].clone();
    bad.height = 7;
    let child = Block {
        parent_qc: qc_of(&kps, &bad),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[child.author]);
    deliver(&mut core, &kps, &chain[..1]);
    deliver(&mut core, &kps, std::slice::from_ref(&child));
    // Linked down to b2 (whose parent b1 is connected), then an unlinked
    // block: reported as a fault, and the linked prefix connects up to the
    // invalid block.
    let out = fetched(&mut core, vec![bad, chain[1].clone(), chain[3].clone()]);
    assert!(halted_reason(&out).is_some(), "{out:?}");
    assert_eq!(out.len(), 1, "a halt is emitted alone: {out:?}");
}

/// A certified block whose round does not exceed its parent certificate's
/// round fails the connect checks and stops the core.
#[test]
fn a_certified_block_not_above_its_parent_round_halts_the_core() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut bad = chain[2].clone();
    bad.round = Round(2);
    bad.author = vset.leader(Round(2));
    let child = Block {
        parent_qc: qc_over(bad.id(), Round(3), &kps),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[child.author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, std::slice::from_ref(&child));
    let out = fetched(&mut core, vec![bad]);
    assert_eq!(halted_reason(&out), Some(ConnectFault::Round));
}

/// Pending admission checks what does not need the parent: a round that is
/// neither consecutive to its parent certificate nor justified by a timeout
/// certificate is refused, and a fresh block must be signed by its author,
/// also when the schedule names a leader without the parent (fresh slots, so
/// the one-per-(round, author) rule is not what refuses them).
#[test]
fn pending_admission_refuses_an_unjustified_round_and_a_foreign_signer() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 2);
    let unknown = Hash([0x5e; 32]);
    let fresh = |mode: LeaderSchedule| {
        let mut core = replica(&kps, &vset, &[]);
        core.set_leader_mode(mode);
        deliver(&mut core, &kps, &chain[..2]);
        core
    };
    let block_at = |round: u64, author: NodeId, tag: &[u8]| Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 4,
        timestamp_ms: 40,
        epoch: 0,
        round: Round(round),
        parent_qc: qc_over(unknown, Round(2), &kps),
        payload_hash: blake3_id(&tag.to_vec()),
        author,
        reconfig: None,
    };
    let signed = |block: &Block, outer: &Kp| {
        let mut prop = prop_of(block.clone(), None);
        prop.tip.author_sig =
            kp_of(&kps, block.author).sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 0, &block.id()));
        sign_proposal(outer, &prop)
    };
    // Round 4 on a round-2 parent certificate with no timeout certificate.
    let mut core = fresh(LeaderSchedule::RoundRobinSkipAbsent);
    let author = vset.leader(Round(4));
    let unjustified = block_at(4, author, b"unjustified");
    core.handle(
        Event::Proposal(signed(&unjustified, kp_of(&kps, author))),
        100,
    );
    assert_eq!(
        core.block_state(&unjustified.id()),
        None,
        "unjustified round"
    );
    // The control: the same parent at the consecutive round is held.
    let mut core = fresh(LeaderSchedule::RoundRobinSkipAbsent);
    let author3 = vset.leader(Round(3));
    let justified = block_at(3, author3, b"justified");
    core.handle(
        Event::Proposal(signed(&justified, kp_of(&kps, author3))),
        100,
    );
    assert_eq!(core.block_state(&justified.id()), Some(BlockState::Pending));
    // Skip-absent: the outer signature of a fresh block must be its author's.
    let mut core = fresh(LeaderSchedule::RoundRobinSkipAbsent);
    let other = kps.iter().find(|k| k.node_id() != author3).unwrap();
    let foreign = block_at(3, author3, b"foreign");
    core.handle(Event::Proposal(signed(&foreign, other)), 100);
    assert_eq!(
        core.block_state(&foreign.id()),
        None,
        "outer signature by another member"
    );
    // Round robin names the leader: a block by another author, signed outside
    // by the leader, is refused.
    let mut core = fresh(LeaderSchedule::RoundRobin);
    let leader = kp_of(&kps, vset.leader(Round(3)));
    let not_leader = kps
        .iter()
        .map(|k| k.node_id())
        .find(|id| *id != leader.node_id())
        .unwrap();
    let usurped = block_at(3, not_leader, b"usurped");
    core.handle(Event::Proposal(signed(&usurped, leader)), 100);
    assert_eq!(
        core.block_state(&usurped.id()),
        None,
        "author is not the leader"
    );
}

/// An uncertified pending proposal is dropped once its round has passed
/// without a certificate naming it; a certified one stays.
#[test]
fn an_uncertified_pending_proposal_is_dropped_when_its_round_passes() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut core = replica(&kps, &vset, &[chain[2].author]);
    deliver(&mut core, &kps, &chain[..1]);
    deliver(&mut core, &kps, &chain[2..3]);
    assert_eq!(core.round(), Round(3));
    assert_eq!(core.block_state(&chain[2].id()), Some(BlockState::Pending));
    let tc = tc_from(&kps, &vset, 0, Round(3), &chain[2].parent_qc, 3);
    let mut out = Vec::new();
    core.process_tc(&tc, &mut out);
    assert_eq!(core.round(), Round(4));
    assert_eq!(core.block_state(&chain[2].id()), None);
    assert_eq!(core.block_tree().evictions().stale, 1);
    // Certified by the next block's parent QC, it is kept.
    let mut core = replica(&kps, &vset, &[chain[2].author]);
    deliver(&mut core, &kps, &chain[..1]);
    deliver(&mut core, &kps, &chain[2..4]);
    assert_eq!(core.round(), Round(4));
    assert_eq!(core.block_state(&chain[2].id()), Some(BlockState::Pending));
    assert!(core.block_tree().is_certified(&chain[2].id()));
}

/// A certificate over a pending reconfiguration block raises the high QC but
/// locks nothing: the transition is locked when the block has connected (and
/// passed its checks), through the cascade.
#[test]
fn a_pending_reconfiguration_locks_the_transition_only_once_connected() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut b3 = chain[2].clone();
    b3.reconfig = Some(Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: cfg!(feature = "operator-reconfig").then(|| {
            Kp::from_seed(999_999).sign(
                Domain::Reconfig,
                &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
            )
        }),
        jail: None,
    });
    let b4 = Block {
        parent_qc: qc_of(&kps, &b3),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[b4.author]);
    deliver(&mut core, &kps, &chain[..1]);
    fetched(&mut core, Vec::new());
    deliver(&mut core, &kps, std::slice::from_ref(&b4));
    let mut out = Vec::new();
    core.process_qc(&qc_of(&kps, &b4), &mut out);
    fetched(&mut core, vec![b3.clone()]);
    assert_eq!(core.block_state(&b3.id()), Some(BlockState::Pending));
    let mut out = Vec::new();
    assert!(core.process_qc(&b4.parent_qc, &mut out));
    assert!(
        core.locked_reconfig().is_none(),
        "nothing locked while pending"
    );
    let out = fetched(&mut core, vec![chain[1].clone()]);
    assert!(core.safety_halt().is_none(), "{out:?}");
    assert!(core.contains_block(&b4.id()));
    assert_eq!(core.locked_reconfig(), b3.reconfig.as_ref());
}

/// A leader can sign a proposal whose parent QC verifies but whose own height
/// is inflated (the QC signs only the parent's id and round). That height
/// never hands over to committed synchronization and is never sent to peers.
#[test]
fn an_inflated_live_height_neither_hands_over_nor_names_a_height() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut inflated = chain[3].clone();
    inflated.height = 1_000_000;
    let mut core = replica(&kps, &vset, &[inflated.author]);
    core.set_live_fill_limit(8);
    deliver(&mut core, &kps, &chain[..2]);
    let out = deliver(&mut core, &kps, std::slice::from_ref(&inflated));
    assert!(!out.iter().any(|c| matches!(c, Command::FillTooFar { .. })));
    assert_eq!(
        fills(&out),
        vec![FillRequest {
            target: chain[2].id(),
            height_hint: None,
            count: 64,
        }]
    );
}

/// A timeout certificate's tip whose parent was committed over (an abandoned
/// branch) names nothing to fetch: its parent cannot descend from the root.
#[test]
fn a_stale_timeout_tip_on_a_committed_over_parent_asks_for_nothing() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 6);
    let mut core = replica(&kps, &vset, &[]);
    deliver(&mut core, &kps, &chain[..6]);
    assert!(core.root_height() >= 3);
    // A tip of round 7 on b2, which is below the root now.
    let fork = Block {
        height: 3,
        timestamp_ms: 25,
        round: Round(7),
        parent_qc: qc_of(&kps, &chain[1]),
        payload_hash: blake3_id(&b"fork".to_vec()),
        author: vset.leader(Round(7)),
        ..chain[2].clone()
    };
    let author_sig =
        kp_of(&kps, fork.author).sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 0, &fork.id()));
    let mut stale = fork.clone();
    stale.parent_qc.block_id = Hash([0x77; 32]);
    let tip = Tip {
        block: stale,
        author_sig,
        fresh: None,
    };
    core.high_tc = Some(TimeoutCert {
        epoch: 0,
        round: Round(7),
        groups: Vec::new(),
        agg_sig: [0; BLS_SIGNATURE_BYTES],
        high_extend: HighExtend::Tip(Box::new(tip)),
    });
    assert_eq!(core.fill_request(), None);
}

/// A replica under the default, execution-derived authority, whatever the
/// build's features.
fn execution_replica(kps: &[Kp], vset: &ValidatorSet, avoid: &[NodeId]) -> ConsensusCore {
    replica(kps, vset, avoid)
        .with_reconfig_authority(crate::reconfig::ReconfigAuthority::ExecutionDerived)
}

/// Execution-derived (C7): the handover is genesis, a chain constant every
/// node knows. A certified execution-shaped reconfiguration connects with no
/// override, whatever the host passed to `set_execution_reconfig_from`, and
/// before the host staged anything (staging is a vote rule, not a connect
/// rule). A certified reconfiguration carrying an operator signature,
/// evidence or a jail record is invalid on the chain's own terms and stops
/// the core.
#[test]
fn execution_derived_classifies_certified_reconfigurations_by_the_chain() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let offender = &kps[3];
    let next = vset.without(&offender.node_id());
    let plain = Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let signed = Reconfig {
        operator_sig: Some(Kp::from_seed(999_999).sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        ..plain.clone()
    };
    let removal = Reconfig {
        evidence: vec![super::make_equivocation_proof(offender)],
        ..plain.clone()
    };
    let jailed = Reconfig {
        jail: Some(JailRecord {
            offender: offender.node_id(),
            until_epoch: 2,
        }),
        ..plain.clone()
    };
    let run = |rc: &Reconfig, handover: Option<u64>| {
        let mut b3 = chain[2].clone();
        b3.reconfig = Some(rc.clone());
        let b4 = Block {
            parent_qc: qc_of(&kps, &b3),
            ..chain[3].clone()
        };
        let mut core = execution_replica(&kps, &vset, &[b4.author, offender.node_id()]);
        if let Some(from) = handover {
            core.set_execution_reconfig_from(from);
        }
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, std::slice::from_ref(&b4));
        let out = fetched(&mut core, vec![b3.clone()]);
        (
            halted_reason(&out),
            core.contains_block(&b3.id()),
            core.local_check_overrides(),
        )
    };
    for handover in [None, Some(10)] {
        assert_eq!(
            run(&plain, handover),
            (None, true, 0),
            "handover {handover:?}"
        );
    }
    for (name, rc) in [
        ("operator", &signed),
        ("evidence", &removal),
        ("jail", &jailed),
    ] {
        assert_eq!(
            run(rc, None).0,
            Some(ConnectFault::Reconfig),
            "{name} under the execution-derived authority"
        );
    }
}

/// A certified block carrying an execution-owned reconfiguration reaches a
/// core whose host has not set the execution handover yet (a lagging or
/// restarted node: exactly the one that fills). The handover is host
/// configuration, not chain state: the block connects, and the override is
/// counted. With the handover set it connects with no override; with a known
/// handover above the block, an unsigned, evidence-free set is invalid on the
/// chain's own terms and stops the core.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_certified_execution_reconfiguration_connects_before_the_host_knows_the_handover() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut b3 = chain[2].clone();
    b3.reconfig = Some(Reconfig {
        next_set: next,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    });
    let b4 = Block {
        parent_qc: qc_of(&kps, &b3),
        ..chain[3].clone()
    };
    let run = |handover: Option<u64>| {
        let mut core = replica(&kps, &vset, &[b4.author]);
        if let Some(from) = handover {
            core.set_execution_reconfig_from(from);
        }
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, std::slice::from_ref(&b4));
        let out = fetched(&mut core, vec![b3.clone()]);
        (
            halted_reason(&out),
            core.contains_block(&b3.id()),
            core.local_check_overrides(),
        )
    };
    assert_eq!(run(Some(1)), (None, true, 0), "handover known");
    assert_eq!(run(None), (None, true, 1), "handover unknown");
    assert_eq!(
        run(Some(10)).0,
        Some(ConnectFault::Reconfig),
        "below a known handover"
    );
}

/// An operator-signed reconfiguration past a known execution handover, not the
/// locked retry of a transition certified before it: the vote rule refuses it,
/// but whether a transition is locked is local state, so a certified one
/// connects as a counted local override. Below the handover it is an ordinary
/// operator transition.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_certified_operator_reconfiguration_past_the_handover_is_a_local_override() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut b3 = chain[2].clone();
    b3.reconfig = Some(Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(Kp::from_seed(999_999).sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    });
    let b4 = Block {
        parent_qc: qc_of(&kps, &b3),
        ..chain[3].clone()
    };
    let run = |handover: u64| {
        let mut core = replica(&kps, &vset, &[b4.author]);
        core.set_execution_reconfig_from(handover);
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, std::slice::from_ref(&b4));
        let out = fetched(&mut core, vec![b3.clone()]);
        (
            halted_reason(&out),
            core.contains_block(&b3.id()),
            core.local_check_overrides(),
        )
    };
    assert_eq!(run(1), (None, true, 1), "past the handover");
    assert_eq!(run(10), (None, true, 0), "below the handover");
}

/// An operator reconfiguration returning a member this core does not know as
/// jailed (a checkpoint joiner carries no jailed set): a local check, so the
/// certified block connects; the same block with a forged operator signature
/// still stops the core.
#[cfg(feature = "operator-reconfig")]
#[test]
fn a_certified_return_of_a_member_unknown_as_jailed_connects() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let returning = Kp::from_seed(9);
    let next = vset_from(
        kps.iter()
            .chain(std::iter::once(&returning))
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let reconfig = |signer: &Kp| Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(signer.sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    };
    let run = |signer: &Kp| {
        let mut b3 = chain[2].clone();
        b3.reconfig = Some(reconfig(signer));
        let b4 = Block {
            parent_qc: qc_of(&kps, &b3),
            ..chain[3].clone()
        };
        let mut core = replica(&kps, &vset, &[b4.author]);
        deliver(&mut core, &kps, &chain[..2]);
        deliver(&mut core, &kps, std::slice::from_ref(&b4));
        let out = fetched(&mut core, vec![b3.clone()]);
        (
            halted_reason(&out),
            core.contains_block(&b3.id()),
            core.local_check_overrides(),
        )
    };
    assert_eq!(run(&Kp::from_seed(999_999)), (None, true, 1));
    assert_eq!(run(&kps[0]).0, Some(ConnectFault::Reconfig));
}

/// A certified block whose author is not the leader under this core's
/// configured schedule (a host that set the wrong leader mode): the schedule
/// is configuration, so the block connects; an uncertified one is dropped.
#[test]
fn a_certified_block_off_the_local_schedule_connects_and_an_uncertified_one_is_dropped() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let mut b3 = chain[2].clone();
    b3.author = vset.leader(Round(4));
    let b4 = Block {
        parent_qc: qc_of(&kps, &b3),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[b4.author]);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, std::slice::from_ref(&b4));
    let out = fetched(&mut core, vec![b3.clone()]);
    assert_eq!(halted_reason(&out), None, "{out:?}");
    assert!(core.contains_block(&b3.id()));
    assert_eq!(core.local_check_overrides(), 1);
    // Uncertified: a live proposal by the wrong author, pending on a parent
    // that then connects, is dropped.
    let chain = certified_chain(&kps, &vset, 4);
    let mut off = chain[3].clone();
    off.author = vset.leader(Round(5));
    let mut core = replica(&kps, &vset, &[off.author]);
    core.set_leader_mode(LeaderSchedule::RoundRobinSkipAbsent);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, std::slice::from_ref(&off));
    assert_eq!(core.block_state(&off.id()), Some(BlockState::Pending));
    core.set_leader_mode(LeaderSchedule::RoundRobin);
    let out = fetched(&mut core, vec![chain[2].clone()]);
    assert_eq!(halted_reason(&out), None);
    assert_eq!(core.block_state(&off.id()), None);
    assert_eq!(core.local_check_overrides(), 0);
}

/// Every path to "connected" runs the same checks: a voted block restored from
/// a host's store with a forged reconfiguration authorization or an invalid
/// header is refused, and one whose author fails only the configured leader
/// schedule (a local check) is restored.
#[test]
fn a_restored_block_passes_the_connect_checks() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 3);
    let restored = |block: &Block| {
        let mut core = replica(&kps, &vset, &[]);
        core.restore_uncommitted_block(&chain[0]).unwrap();
        core.restore_uncommitted_block(&chain[1]).unwrap();
        core.restore_uncommitted_block(block)
    };
    assert_eq!(restored(&chain[2]), Ok(()));
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut forged = chain[2].clone();
    forged.reconfig = Some(Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: Some(kps[0].sign(
            Domain::Reconfig,
            &azbft_types::reconfig_signing_bytes(&CHAIN, &next, 0),
        )),
        jail: None,
    });
    assert!(restored(&forged).is_err(), "forged reconfiguration");
    let mut bad = chain[2].clone();
    bad.height = 9;
    assert!(restored(&bad).is_err(), "invalid header");
    let mut off = chain[2].clone();
    off.author = vset.leader(Round(4));
    assert_eq!(restored(&off), Ok(()), "off the configured schedule");
}

/// Members' proofs of possession are chain-determined: a certified
/// execution-owned reconfiguration (handover known) whose next set carries a
/// swapped proof stops the core, whatever the local state.
#[test]
fn a_certified_reconfiguration_with_a_bad_proof_of_possession_halts_the_core() {
    let (kps, vset) = validators();
    let chain = certified_chain(&kps, &vset, 4);
    let next = vset_from(
        kps.iter()
            .take(3)
            .map(|k| (k.node_id(), k.pubkey_bytes(), 1u64))
            .collect(),
    );
    let mut members = next.members().to_vec();
    let pop = members[0].bls_pop.clone();
    members[0].bls_pop = members[1].bls_pop.clone();
    members[1].bls_pop = pop;
    let mut b3 = chain[2].clone();
    b3.reconfig = Some(Reconfig {
        next_set: ValidatorSet::new_members(members),
        evidence: vec![],
        operator_sig: None,
        jail: None,
    });
    let b4 = Block {
        parent_qc: qc_of(&kps, &b3),
        ..chain[3].clone()
    };
    let mut core = replica(&kps, &vset, &[b4.author]);
    core.set_execution_reconfig_from(1);
    deliver(&mut core, &kps, &chain[..2]);
    deliver(&mut core, &kps, std::slice::from_ref(&b4));
    let out = fetched(&mut core, vec![b3]);
    assert_eq!(halted_reason(&out), Some(ConnectFault::Reconfig));
}
