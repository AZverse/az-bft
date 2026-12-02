//! The fill path under faults: a validator that misses proposals fetches the
//! missing blocks from its peers and rejoins without committed
//! synchronization, while faulty members flood it with pending blocks or
//! answer its fills with junk.

use azbft_devnet::{run_devnet_report, DevnetConfig, DevnetFault, DevnetReport};
use azbft_types::{LeaderSchedule, Round};

fn run(blocks: u64, seed: u64, fault: DevnetFault, schedule: LeaderSchedule) -> DevnetReport {
    run_devnet_report(
        DevnetConfig {
            validators: 4,
            blocks,
            seed,
        },
        fault.clone(),
        schedule,
    )
    .unwrap_or_else(|e| panic!("seed {seed} {fault:?}: {e}"))
}

/// The first round at or after `from` in which `node` voted.
fn first_vote_from(report: &DevnetReport, node: usize, from: u64) -> Option<u64> {
    report
        .votes
        .get(&node)?
        .range(Round(from)..)
        .next()
        .map(|r| r.0)
}

/// One missed proposal: the node fills it with one request, commits the same
/// log as everyone, never synchronizes committed history, and votes again
/// within one fill round trip (two network hops, at most 8 ticks here) plus
/// one block: by the third round after the one it missed.
#[test]
fn a_missed_proposal_is_filled_in_one_request() {
    let mut on_time = 0;
    for seed in 0..12 {
        for node in 0..4 {
            let report = run(
                12,
                seed,
                DevnetFault::DropProposalTo { node, rounds: 5..6 },
                LeaderSchedule::RoundRobin,
            );
            let fill = &report.fill;
            assert_eq!(fill.syncs, 0, "seed {seed} node {node}: {fill:?}");
            assert_eq!(fill.too_far, 0, "seed {seed} node {node}");
            assert_eq!(fill.halts, 0, "seed {seed} node {node}");
            assert_eq!(fill.peer_faults, 0, "seed {seed} node {node}");
            // The proposer of the dropped round keeps its own proposal.
            let proposer = report
                .votes
                .get(&node)
                .is_some_and(|v| v.contains(&Round(5)));
            assert!(
                (1..=2).contains(&fill.requests) || (proposer && fill.requests == 0),
                "seed {seed} node {node}: {fill:?}"
            );
            let back = first_vote_from(&report, node, 6).expect("the node votes again");
            assert!(
                back <= 8,
                "seed {seed} node {node}: first vote back in round {back}"
            );
            if back == 6 {
                on_time += 1;
            }
        }
    }
    assert!(
        on_time > 0,
        "a fill within the round lets the node vote late in it"
    );
}

/// The node is cut off for a window of rounds, then heals. However many
/// blocks it missed, it fills them page by page from its peers' trees and
/// commit logs without committed synchronization, and votes again right
/// after the fill.
#[test]
fn a_healed_isolation_is_filled_page_by_page() {
    for (window, seed) in [(1u64, 1u64), (8, 2), (64, 3), (65, 4), (110, 5)] {
        let report = run(
            window + 16,
            seed,
            DevnetFault::Isolated {
                node: 2,
                rounds: 4..4 + window,
            },
            LeaderSchedule::RoundRobinSkipAbsent,
        );
        let fill = &report.fill;
        assert_eq!(fill.syncs, 0, "window {window}: {fill:?}");
        assert_eq!(fill.too_far, 0, "window {window}: {fill:?}");
        assert_eq!(fill.halts, 0, "window {window}");
        assert!(fill.max_page <= 64, "window {window}: {fill:?}");
        assert!(
            fill.max_pending_certified <= azbft_core::LIVE_FILL_LIMIT as usize,
            "window {window}: {fill:?}"
        );
        if window >= 100 {
            assert!(
                fill.pages >= 2 && fill.max_page == 64,
                "window {window}: {fill:?}"
            );
        }
        let last = report.votes.get(&2).and_then(|v| v.last()).copied();
        assert!(
            last.is_some_and(|r| r.0 >= 4 + window),
            "window {window}: the node votes after the heal ({last:?})"
        );
    }
}

/// More missed blocks than the live fill limit: the core asks for committed
/// synchronization instead, and the node still agrees with the others.
#[test]
fn a_gap_beyond_the_live_fill_limit_falls_back_to_committed_sync() {
    let window = azbft_core::LIVE_FILL_LIMIT + 40;
    let report = run(
        window + 8,
        3,
        DevnetFault::Isolated {
            node: 1,
            rounds: 3..3 + window,
        },
        LeaderSchedule::RoundRobinSkipAbsent,
    );
    let fill = &report.fill;
    assert!(fill.too_far >= 1, "{fill:?}");
    assert!(fill.syncs >= 1, "{fill:?}");
    assert_eq!(fill.halts, 0);
    assert!(fill.max_pending_certified <= azbft_core::LIVE_FILL_LIMIT as usize);
}

/// Faulty members answer every proposal with blocks of their own on the same
/// parent. Where the victim lacks that parent, it admits one of each
/// member's blocks per round as pending, reports the others as evidence,
/// stays within its caps, and every validator finalizes.
#[test]
fn a_pending_flood_stays_within_caps_and_does_not_stall_progress() {
    for seed in 0..6 {
        let report = run(
            16,
            seed,
            DevnetFault::PendingFlood {
                byzantine: vec![0],
                victim: 2,
                every: 3,
                copies: 4,
            },
            LeaderSchedule::RoundRobinSkipAbsent,
        );
        let fill = &report.fill;
        assert_eq!(fill.halts, 0, "seed {seed}");
        assert_eq!(fill.syncs, 0, "seed {seed}: {fill:?}");
        assert!(
            fill.max_pending_uncertified <= 2 * 4,
            "seed {seed}: {fill:?}"
        );
        assert!(fill.tip_equivocations > 0, "seed {seed}: {fill:?}");
    }
}

/// Faulty members answer fills with junk; the node reports them, asks other
/// peers, and completes the fill without committed synchronization.
#[test]
fn junk_ancestry_pages_are_refused_and_the_fill_completes() {
    let mut faults = 0;
    for seed in 0..8 {
        let report = run(
            16,
            seed,
            DevnetFault::JunkAncestry {
                byzantine: vec![0, 3],
                victim: 1,
                every: 4,
            },
            LeaderSchedule::RoundRobin,
        );
        let fill = &report.fill;
        assert_eq!(fill.syncs, 0, "seed {seed}: {fill:?}");
        assert_eq!(fill.halts, 0, "seed {seed}");
        faults += fill.peer_faults;
    }
    assert!(faults > 0, "the junk pages are seen and refused");
}
