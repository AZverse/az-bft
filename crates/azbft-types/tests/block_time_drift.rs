//! Block time against wall clocks (docs/block-time.md): the live window at its exact bounds, the
//! proposer's clamp, and multi-block runs in which one validator's clock drifts or one proposer
//! stamps the extreme legal value every turn. Chain time must stay inside the window of the honest
//! clocks and must not accumulate drift.

use azbft_types::{
    validate_block_header_v2, validate_reproposed_block_header_v2, Block, BlockHeaderV2Error,
    ChainAnchorV2, Hash, NodeId, QuorumCert, Round, BLOCK_HEADER_VERSION_V2,
    MAX_BLOCK_TIME_STEP_MS, MAX_FUTURE_DRIFT_MS, MAX_PAST_DRIFT_MS,
};

const T0: u64 = 1_800_000_000_000;

fn block(height: u64, timestamp_ms: u64) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms,
        epoch: 0,
        round: Round(height),
        parent_qc: QuorumCert::genesis(),
        payload_hash: Hash([0x5a; 32]),
        author: NodeId([0x11; 20]),
        reconfig: None,
    }
}

fn anchor(height: u64, timestamp_ms: u64) -> ChainAnchorV2 {
    ChainAnchorV2 {
        height,
        timestamp_ms,
    }
}

fn live(block: &Block, parent: ChainAnchorV2, clock: u64) -> Result<(), BlockHeaderV2Error> {
    validate_block_header_v2(block, parent, Some(clock))
}

#[test]
fn a_voter_ahead_of_the_proposer_accepts_up_to_the_past_bound() {
    // An honest proposer stamps its clock, T0; the parent is a normal block interval earlier.
    let parent = anchor(10, T0 - 500);
    let proposal = block(11, T0);
    assert_eq!(live(&proposal, parent, T0 + MAX_PAST_DRIFT_MS), Ok(()));
    assert_eq!(
        live(&proposal, parent, T0 + MAX_PAST_DRIFT_MS + 1),
        Err(BlockHeaderV2Error::PastTimestamp {
            timestamp_ms: T0,
            minimum_timestamp_ms: T0 + 1,
            local_wall_clock_ms: T0 + MAX_PAST_DRIFT_MS + 1,
        }),
        "a voter more than 30 s ahead refuses an on-time proposal"
    );
}

#[test]
fn a_voter_behind_the_proposer_accepts_up_to_the_future_bound() {
    let parent = anchor(10, T0 - 500);
    let proposal = block(11, T0);
    assert_eq!(live(&proposal, parent, T0 - MAX_FUTURE_DRIFT_MS), Ok(()));
    assert_eq!(
        live(&proposal, parent, T0 - MAX_FUTURE_DRIFT_MS - 1),
        Err(BlockHeaderV2Error::FutureTimestamp {
            timestamp_ms: T0,
            local_wall_clock_ms: T0 - MAX_FUTURE_DRIFT_MS - 1,
        }),
        "a voter more than 5 s behind refuses an on-time proposal"
    );
}

#[test]
fn a_reproposal_has_the_same_future_bound_and_no_past_bound() {
    let parent = anchor(10, T0 - 500);
    let tip = block(11, T0);
    assert_eq!(
        validate_reproposed_block_header_v2(&tip, parent, T0 - MAX_FUTURE_DRIFT_MS),
        Ok(())
    );
    assert!(matches!(
        validate_reproposed_block_header_v2(&tip, parent, T0 - MAX_FUTURE_DRIFT_MS - 1),
        Err(BlockHeaderV2Error::FutureTimestamp { .. })
    ));
    // Re-proposed after backed-off rounds, long after its author stamped it.
    assert_eq!(
        validate_reproposed_block_header_v2(&tip, parent, T0 + 10 * MAX_PAST_DRIFT_MS),
        Ok(())
    );
}

#[test]
fn catching_up_after_a_stall_is_bounded_by_one_step_per_block() {
    // The parent is 100 s old: the past bound yields to parent + one full step.
    let parent = anchor(10, T0 - 100_000);
    let full_step = T0 - 100_000 + MAX_BLOCK_TIME_STEP_MS;
    assert_eq!(live(&block(11, full_step), parent, T0), Ok(()));
    assert!(matches!(
        live(&block(11, full_step - 1), parent, T0),
        Err(BlockHeaderV2Error::PastTimestamp {
            minimum_timestamp_ms,
            ..
        }) if minimum_timestamp_ms == full_step
    ));
    assert!(matches!(
        live(&block(11, full_step + 1), parent, T0),
        Err(BlockHeaderV2Error::TimestampStepTooLarge { .. })
    ));

    // The proposer's clamp walks the chain back to the wall clock one step a block.
    let mut parent = anchor(10, T0 - 10 * 60_000 - 1);
    let mut now = T0;
    let mut blocks = 0;
    while parent.timestamp_ms + MAX_PAST_DRIFT_MS < now {
        let next = parent.next_for_proposal(now).unwrap();
        assert_eq!(
            next.timestamp_ms - parent.timestamp_ms,
            MAX_BLOCK_TIME_STEP_MS
        );
        assert_eq!(
            live(&block(next.height, next.timestamp_ms), parent, now),
            Ok(())
        );
        parent = next;
        now += 500;
        blocks += 1;
    }
    assert_eq!(blocks, 10, "ten minutes behind closes in ten full steps");
    let next = parent.next_for_proposal(now).unwrap();
    assert_eq!(
        next.timestamp_ms, now,
        "caught up, the proposer stamps its clock"
    );
}

#[test]
fn a_proposer_abstains_exactly_when_its_parent_is_beyond_its_future_bound() {
    let parent = anchor(10, T0);
    // parent + 1 ms is the earliest legal timestamp; it is within the future bound of this clock.
    let clock = T0 + 1 - MAX_FUTURE_DRIFT_MS;
    assert_eq!(parent.next_for_proposal(clock), Ok(anchor(11, T0 + 1)));
    assert_eq!(
        parent.next_for_proposal(clock - 1),
        Err(BlockHeaderV2Error::ClockBehind {
            proposed_timestamp_ms: T0 + 1,
            local_wall_clock_ms: clock - 1,
        })
    );
}

#[test]
fn a_proposer_ahead_is_refused_by_an_on_time_voter_past_the_future_bound() {
    let parent = anchor(10, T0 - 500);
    for (skew, accepted) in [
        (MAX_FUTURE_DRIFT_MS - 1, true),
        (MAX_FUTURE_DRIFT_MS, true),
        (MAX_FUTURE_DRIFT_MS + 1, false),
        (10_000, false),
    ] {
        let next = parent.next_for_proposal(T0 + skew).unwrap();
        assert_eq!(next.timestamp_ms, T0 + skew, "it stamps its own clock");
        assert_eq!(
            live(&block(11, next.timestamp_ms), parent, T0).is_ok(),
            accepted,
            "proposer {skew} ms ahead"
        );
    }
}

#[test]
fn replay_accepts_history_recorded_under_any_clock() {
    // A chain stamped while every clock was far from today's, replayed on a host whose clock is
    // a day off either way: replay passes no clock, so only the chain checks apply.
    let mut parent = anchor(0, T0);
    let mut history = Vec::new();
    for height in 1..=50 {
        let child = block(
            height,
            parent.timestamp_ms + 1 + height * 997 % MAX_BLOCK_TIME_STEP_MS,
        );
        history.push((parent, child.clone()));
        parent = ChainAnchorV2::from_block(&child);
    }
    for (parent, child) in &history {
        assert_eq!(validate_block_header_v2(child, *parent, None), Ok(()));
        // The same blocks against a live clock a day away would be refused.
        assert!(live(child, *parent, T0 + 86_400_000).is_err());
        assert!(live(child, *parent, T0 - 86_400_000).is_err());
    }
}

/// A four-validator chain under a piecewise clock model. Each round the round-robin leader proposes
/// what `stamp` gives it; the block is certified when a quorum (three of four) accepts it on their
/// own clocks. A certified block advances true time by one block interval, a failed round by one
/// round timeout.
struct Run {
    /// (true time at certification, chain timestamp) of each certified block.
    certified: Vec<(u64, u64)>,
    /// The leader of each certified block.
    leaders: Vec<usize>,
    /// Certified blocks per leader.
    led: [u64; 4],
    /// Rounds in which the leader abstained (`ClockBehind`).
    abstained: [u64; 4],
    /// Proposals a validator refused, per validator.
    refused: [u64; 4],
}

const BLOCK_INTERVAL_MS: u64 = 400;
const ROUND_TIMEOUT_MS: u64 = 1_000;

fn run_chain(
    rounds: u64,
    start_lag_ms: u64,
    clock: impl Fn(usize, u64) -> u64,
    stamp: impl Fn(usize, ChainAnchorV2, u64, u64) -> Option<u64>,
) -> Run {
    let mut parent = anchor(0, T0);
    let mut now = T0 + start_lag_ms;
    let mut run = Run {
        certified: Vec::new(),
        leaders: Vec::new(),
        led: [0; 4],
        abstained: [0; 4],
        refused: [0; 4],
    };
    for round in 0..rounds {
        let leader = (round % 4) as usize;
        let Some(timestamp_ms) = stamp(leader, parent, clock(leader, now), now) else {
            run.abstained[leader] += 1;
            now += ROUND_TIMEOUT_MS;
            continue;
        };
        let candidate = block(parent.height + 1, timestamp_ms);
        // Votes are cast a network hop after the proposal.
        let vote_time = now + 20;
        let mut votes = 0;
        for voter in 0..4 {
            if live(&candidate, parent, clock(voter, vote_time)).is_ok() {
                votes += 1;
            } else {
                run.refused[voter] += 1;
            }
        }
        if votes >= 3 {
            parent = ChainAnchorV2::from_block(&candidate);
            now += BLOCK_INTERVAL_MS;
            run.certified.push((now, timestamp_ms));
            run.leaders.push(leader);
            run.led[leader] += 1;
        } else {
            now += ROUND_TIMEOUT_MS;
        }
    }
    run
}

/// The honest proposer: [`ChainAnchorV2::next_for_proposal`] on its own clock.
fn honest(_: usize, parent: ChainAnchorV2, clock: u64, _: u64) -> Option<u64> {
    parent.next_for_proposal(clock).ok().map(|a| a.timestamp_ms)
}

/// Linear interpolation over `(true time offset from T0, skew)` points, constant outside them.
fn skew_at(points: &[(u64, i64)], now: u64) -> i64 {
    let t = now - T0;
    let Some(last) = points.last() else {
        return 0;
    };
    if t <= points[0].0 {
        return points[0].1;
    }
    if t >= last.0 {
        return last.1;
    }
    let i = points.iter().position(|(at, _)| *at >= t).unwrap();
    let ((t0, s0), (t1, s1)) = (points[i - 1], points[i]);
    s0 + (s1 - s0) * (t - t0) as i64 / (t1 - t0) as i64
}

fn shifted(now: u64, skew: i64) -> u64 {
    now.checked_add_signed(skew).unwrap()
}

#[test]
fn one_validators_clock_drifting_ahead_and_behind_never_drags_chain_time() {
    // Validator 0 drifts to 45 s ahead over 15 minutes, swings to 45 s behind, then is corrected.
    let ramp = [
        (0, 0),
        (900_000, 45_000),
        (2_700_000, -45_000),
        (3_600_000, 0),
    ];
    let clock = |v: usize, now: u64| {
        if v == 0 {
            shifted(now, skew_at(&ramp, now))
        } else {
            now
        }
    };
    let run = run_chain(16_000, 0, clock, honest);
    let last = *run.certified.last().unwrap();
    assert!(last.0 - T0 > 3_700_000, "the run covers the whole ramp");

    for &(now, timestamp_ms) in &run.certified {
        // An honest quorum member accepted every block, so chain time is never more than the
        // future bound ahead of true time, nor more than the past bound behind it.
        assert!(
            timestamp_ms <= now + MAX_FUTURE_DRIFT_MS,
            "{timestamp_ms} at {now}"
        );
        assert!(
            timestamp_ms + MAX_PAST_DRIFT_MS >= now,
            "{timestamp_ms} at {now}"
        );
    }
    // Once the clock is corrected nothing is left over: chain time is back on true time.
    let tail: Vec<_> = run
        .certified
        .iter()
        .filter(|(now, _)| now - T0 > 3_610_000)
        .collect();
    assert!(!tail.is_empty());
    for (now, timestamp_ms) in tail {
        assert!(
            now.abs_diff(*timestamp_ms) <= BLOCK_INTERVAL_MS,
            "{timestamp_ms} at {now}"
        );
    }
    // The drifting validator lost turns (refused while ahead, abstaining while behind); the rest
    // kept the chain live throughout.
    assert!(run.abstained[0] > 0);
    // While its skew is past the window (from 100 s into the ramp until 100 s before its end, but
    // for the 200 s around the zero crossing) its turns fail.
    let led_while_skewed = |v: usize| {
        run.certified
            .iter()
            .zip(&run.leaders)
            .filter(|((now, _), leader)| {
                let t = now - T0;
                **leader == v && (100_000..3_500_000).contains(&t)
            })
            .count()
    };
    assert!(
        led_while_skewed(0) * 8 < led_while_skewed(1),
        "{} vs {}",
        led_while_skewed(0),
        led_while_skewed(1)
    );
    for (v, (abstained, led)) in run.abstained.iter().zip(run.led).enumerate().skip(1) {
        assert_eq!(*abstained, 0, "validator {v}");
        assert!(led > 3_000, "validator {v} led {led}");
    }
    assert!(
        run.refused[0] > 0,
        "the drifting voter refused on-time proposals"
    );
}

#[test]
fn a_proposer_stamping_the_latest_legal_time_every_turn_cannot_accumulate_drift() {
    // Validator 0 stamps as far ahead as an on-time voter allows; the rest are honest.
    let stamp = |leader: usize, parent: ChainAnchorV2, clock: u64, now: u64| {
        if leader == 0 {
            let latest =
                (now + 20 + MAX_FUTURE_DRIFT_MS).min(parent.timestamp_ms + MAX_BLOCK_TIME_STEP_MS);
            Some(latest.max(parent.timestamp_ms + 1))
        } else {
            honest(leader, parent, clock, now)
        }
    };
    let run = run_chain(20_000, 0, |_, now| now, stamp);
    assert_eq!(
        run.led[0], 5_000,
        "every early stamp is legal and certified"
    );
    let mut worst = 0;
    for &(now, timestamp_ms) in &run.certified {
        assert!(timestamp_ms <= now + MAX_FUTURE_DRIFT_MS + 20);
        worst = worst.max(timestamp_ms.saturating_sub(now));
    }
    assert!(
        worst >= MAX_FUTURE_DRIFT_MS - BLOCK_INTERVAL_MS,
        "the early stamp is visible"
    );
    // Honest proposers stamp parent + 1 ms until their clocks pass it, so the lead never grows
    // past the future bound however many times the early proposer leads.
    let late_half = &run.certified[run.certified.len() / 2..];
    assert!(late_half
        .iter()
        .all(|(now, timestamp_ms)| *timestamp_ms <= now + MAX_FUTURE_DRIFT_MS + 20));
}

#[test]
fn a_proposer_stamping_the_earliest_legal_time_every_turn_cannot_hold_chain_time_back() {
    // Validator 0 stamps as far back as an on-time voter allows; the rest are honest. The chain
    // starts ten minutes behind the clocks, so the first blocks are a catch-up.
    let earliest = |leader: usize, parent: ChainAnchorV2, clock: u64, now: u64| {
        if leader == 0 {
            let earliest = (now + 20)
                .saturating_sub(MAX_PAST_DRIFT_MS)
                .min(parent.timestamp_ms + MAX_BLOCK_TIME_STEP_MS);
            Some(earliest.max(parent.timestamp_ms + 1))
        } else {
            honest(leader, parent, clock, now)
        }
    };
    let start_lag = 10 * 60_000;
    let run = run_chain(20_000, start_lag, |_, now| now, earliest);
    let baseline = run_chain(20_000, start_lag, |_, now| now, honest);
    assert_eq!(run.led[0], 5_000, "every late stamp is legal and certified");

    // The catch-up is not slowed: a late stamp during it is still a full step.
    let caught_up = |run: &Run| {
        run.certified
            .iter()
            .position(|(now, timestamp_ms)| timestamp_ms + MAX_PAST_DRIFT_MS >= *now)
            .unwrap()
    };
    assert_eq!(caught_up(&run), caught_up(&baseline));
    assert_eq!(
        caught_up(&run),
        9,
        "ten minutes behind closes in ten full steps"
    );
    for pair in run.certified[..10].windows(2) {
        assert_eq!(pair[1].1 - pair[0].1, MAX_BLOCK_TIME_STEP_MS);
    }
    // Afterwards a late stamp holds chain time back by at most its parent's age, and the next
    // honest block is back on true time: the lag never grows.
    for &(now, timestamp_ms) in &run.certified[10..] {
        assert!(
            timestamp_ms + MAX_PAST_DRIFT_MS >= now,
            "{timestamp_ms} at {now}"
        );
        assert!(
            now - timestamp_ms < 2 * BLOCK_INTERVAL_MS,
            "{timestamp_ms} at {now}"
        );
    }
}

/// Validators 0 and 1 run `behind_ms` behind true time for the first ten minutes.
fn half_behind(behind_ms: u64) -> (Run, u64) {
    let fixed_at = 600_000;
    let clock = move |v: usize, now: u64| {
        if v < 2 && now - T0 < fixed_at {
            now - behind_ms
        } else {
            now
        }
    };
    (run_chain(4_000, 0, clock, honest), T0 + fixed_at)
}

#[test]
fn half_the_stake_behind_inside_the_past_window_sets_chain_time_until_corrected() {
    // Two of four 10 s behind: their proposals are inside the accurate voters' past window, while
    // the accurate leaders' proposals are past the future bound of the slow voters. With half the
    // stake on each side the chain follows the slow pair and the accurate validators miss their
    // turns: clock agreement is relative to the quorum.
    let (run, fixed) = half_behind(10_000);
    let skewed: Vec<_> = run
        .certified
        .iter()
        .zip(&run.leaders)
        .filter(|((now, _), _)| *now < fixed)
        .collect();
    assert!(skewed.len() > 100);
    for ((now, timestamp_ms), leader) in &skewed {
        assert!(
            **leader < 2,
            "an accurate leader's block was certified at {now}"
        );
        assert!(timestamp_ms + 5_000 <= *now, "{timestamp_ms} at {now}");
        assert!(
            timestamp_ms + MAX_PAST_DRIFT_MS >= *now,
            "{timestamp_ms} at {now}"
        );
    }
    let after: Vec<_> = run
        .certified
        .iter()
        .filter(|(now, _)| *now >= fixed)
        .collect();
    assert!(after.len() > 1_000);
    for (now, timestamp_ms) in after.iter().skip(1) {
        assert!(
            now.abs_diff(*timestamp_ms) <= BLOCK_INTERVAL_MS,
            "{timestamp_ms} at {now}"
        );
    }
}

#[test]
fn half_the_stake_outside_the_window_crawls_by_full_steps_and_recovers_when_corrected() {
    // Two of four 40 s behind: no proposal at a clock reading is inside every quorum member's
    // window, so normal-rate progress stops. A full step from an old enough parent is inside
    // every window, so the chain advances one step at a time, about one block a step's worth of
    // true time, with chain time 35 s behind true time (the slow clocks plus the future bound).
    let (run, fixed) = half_behind(40_000);
    let skewed: Vec<_> = run
        .certified
        .iter()
        .filter(|(now, _)| *now < fixed)
        .collect();
    assert!(
        (5..=10).contains(&skewed.len()),
        "certified while skewed: {}",
        skewed.len()
    );
    let mut parent_ms = T0;
    for (now, timestamp_ms) in &skewed {
        assert_eq!(
            timestamp_ms - parent_ms,
            MAX_BLOCK_TIME_STEP_MS,
            "a full step"
        );
        assert!(timestamp_ms + 35_000 <= *now, "{timestamp_ms} at {now}");
        assert!(
            timestamp_ms + 40_000 + MAX_BLOCK_TIME_STEP_MS >= *now,
            "{timestamp_ms} at {now}"
        );
        parent_ms = *timestamp_ms;
    }
    // Corrected, the chain is back on true time within a block or two and runs at full rate.
    let after: Vec<_> = run
        .certified
        .iter()
        .filter(|(now, _)| *now >= fixed)
        .collect();
    assert!(after.len() > 1_000);
    for (now, timestamp_ms) in after.iter().skip(2) {
        assert!(
            now.abs_diff(*timestamp_ms) <= BLOCK_INTERVAL_MS,
            "{timestamp_ms} at {now}"
        );
    }
}
