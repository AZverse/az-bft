# Block time and wall clocks

Every block header carries `timestamp_ms`, the chain's notion of time. This
document states how chain time relates to the validators' wall clocks, what
the core assumes about those clocks, what happens when they disagree, and which
parts are consensus rules and which are host operations.

## Rules

| Constant | Value | Meaning |
|---|---|---|
| `MAX_BLOCK_TIME_STEP_MS` | 60,000 | Largest step from a parent's timestamp to its child's |
| `MAX_FUTURE_DRIFT_MS` | 5,000 | How far ahead of a voter's clock a proposal may be |
| `MAX_PAST_DRIFT_MS` | 30,000 | How far behind a voter's clock a fresh proposal may be |

**Chain checks** (`validate_block_header_v2(block, parent, None)`) apply on
every path, live or not: header version 2, `height = parent.height + 1`, and
`parent.timestamp_ms < timestamp_ms <= parent.timestamp_ms + 60,000`.

**Live checks** apply only when a validator decides whether to vote for a
proposal, against `now`, the wall-clock reading in milliseconds the host passes
with the transition:

- a fresh block: `timestamp_ms <= now + 5,000`, and
  `timestamp_ms >= min(now - 30,000, parent.timestamp_ms + 60,000)`
  (`minimum_live_timestamp_ms`). The second term is the catch-up allowance: a
  block one full step after its parent is never too early, so a chain that
  fell behind the clocks can always advance.
- a re-proposed block (`validate_reproposed_block_header_v2`): only
  `timestamp_ms <= now + 5,000`. It keeps the timestamp its author chose,
  possibly several backed-off rounds earlier.

**Proposer.** The leader stamps
`clamp(now, parent.timestamp_ms + 1, parent.timestamp_ms + 60,000)`
(`ChainAnchorV2::next_for_proposal`). If that is more than 5,000 ms ahead of
its own clock (`ClockBehind`), it does not propose in that round. It checks the
header against its clock again when it signs the block.

**Replay.** Synchronized, filled, restored and recovered blocks are checked
with the chain checks only. No path that accepts certified history reads the
clock.

## Clock assumption

The core assumes that validators holding more than two thirds of the stake run
clocks that agree with each other to within `MAX_FUTURE_DRIFT_MS` (5 s). A host
meets this by keeping each clock within 2.5 s of a common reference (UTC): any
two such clocks then differ by less than 5 s, so a correct leader's timestamp
is never in the future for a correct voter.

A validator whose clock is outside that agreement behaves, for liveness, like a
faulty validator: it counts against the `f` of `n >= 3f + 1`. Safety does not
depend on clocks. The voting, locking and commit rules never read time, so
validators with any clocks never commit conflicting blocks.

## Chain time against wall-clock time

Under the assumption:

1. **Upper bound.** A quorum certificate carries votes from more than a third
   of the stake held by correct validators with agreeing clocks. Each checked
   `timestamp_ms <= now + 5,000` on its own clock when it voted, so chain time
   is never more than 5 s ahead of a correct clock.
2. **Lower bound.** Each correct voter also checked
   `timestamp_ms >= min(now - 30,000, parent + 60,000)`. Outside a catch-up,
   a fresh block is never more than 30 s behind a correct clock.
3. **No accumulation.** Both bounds are taken against the voters' clocks at
   each block, not against earlier blocks, so the difference between chain time
   and wall-clock time stays within `[-30 s, +5 s]` however many blocks pass
   and however leaders choose their timestamps within the rules. A leader that
   stamps 5 s ahead leaves the next leaders stamping `parent + 1 ms` until their
   clocks pass it; a leader that stamps the earliest legal value holds chain
   time back by at most its parent's age, and the next correct leader stamps its
   clock again.
4. **Catch-up.** After a stall, or from a genesis timestamp in the past, chain
   time advances one full step (60 s) per block until it is within 30 s of the
   clocks, and every correct voter accepts those blocks. A chain ten minutes
   behind closes the gap in ten blocks.
5. **Re-proposals.** A re-proposed block may be older than 30 s. The next fresh
   block is held to the lower bound again, so a re-proposal delays chain time
   only by the rounds it took.

## When clocks disagree

The table assumes validators of equal stake; "skew" is a validator's clock
minus the others'.

| Situation | Effect |
|---|---|
| One validator ahead by at most 5 s | No effect. Its blocks may run up to its skew ahead; later leaders stamp `parent + 1 ms` until their clocks catch up. |
| One validator ahead by more than 5 s | Correct voters refuse its proposals (`FutureTimestamp`); its rounds time out and the next leader proposes. It still votes for correct proposals while its skew is at most 30 s; past that it also refuses them (`PastTimestamp`) unless they are catch-up steps. |
| One validator behind by more than 5 s | It refuses correct proposals (`FutureTimestamp`), and as leader it does not propose (`ClockBehind`): the parent is already past its future bound. It is absent from quorum certificates. |
| Validators with a third of the stake or more out of agreement | Outside the assumption: liveness changes, safety does not. See below. |

A validator whose clock is out of agreement loses its turns as leader. Leader
schedules that skip members absent from the previous quorum certificate stop
giving a validator that no longer votes its turns; any penalty for missed turns
is the host's.

**A third of the stake or more.** Which proposals pass depends on how far the
groups' clocks are apart:

- If one group's timestamps fall inside every other validator's window, the
  chain follows that group. With half the stake 10 s behind, its proposals are
  inside the accurate validators' 30 s past window while the accurate
  validators' proposals are past the slow group's 5 s future bound: chain time
  runs about 10 s behind UTC and the accurate validators miss their turns.
  Agreement is relative to the quorum, not to UTC.
- If no clock reading is inside the window of a whole quorum (the clocks are
  more than 35 s apart), normal progress stops. A full step from an old enough
  parent is inside every window, because the past bound yields to
  `parent + 60,000` and the future bound admits it once every quorum member's
  clock reaches `parent + 55,000`. The chain then advances by about one block
  per minute, with chain time near the slowest blocking clocks plus 5 s.
- When the clocks agree again, normal progress resumes with no intervention.
  If chain time is behind, it catches up at one full step per block.

## View changes

Round timers are local and independent of chain time. A timeout does not change
any block's timestamp. A leader that re-proposes the highest tip of a timeout
certificate keeps the tip's timestamp, and voters apply only the future bound
to it (above). A fresh block justified by a no-endorsement certificate is a
fresh block and gets the full window.

A leader re-proposes a tip only if the tip is within the future bound of its
own clock, the bound it would apply as a voter. A tip stamped further ahead,
by a proposer whose clock was ahead, was refused by the validators whose clocks
agree, and they would refuse its re-proposal too, in this round and in every
later one whose certificate still names it, until wall-clock time reaches it.
The leader asks for no-endorsements instead. The validators that did not vote
the tip send them, and the leader proposes a fresh block in the same round.

## Restart and replay

Live checks need the clock; nothing else does. Committed history, blocks
fetched by the fill path, committed synchronization and restored uncommitted or
pending blocks are validated with the chain checks alone, so a node replays and
synchronizes the same history whatever its clock reads, including a clock far
from the time the blocks were made. A wrong clock affects only that node's live
votes and proposals. A certified block stays valid for every node: its window
was checked once, by the validators that voted for it.

The host requirement is in the [host interface](../spec/v0.1.0-alpha/host-interface.md):
pass the wall clock in milliseconds as the logical time of live transitions,
and never feed a clock into replay validation.

## Consensus rules and operations

- **Consensus rules.** The chain checks are block validity: every node applies
  them on every path. The live window and the proposer clamp are voting and
  proposing rules: they decide what correct validators sign, not whether a
  certified block is valid. All three constants are protocol constants; a
  change to any of them changes which proposals correct validators vote for and
  needs a coordinated upgrade.
- **Operations.** Keeping clocks synchronized, checking a clock at startup,
  and monitoring clock offset and block-time skew are host responsibilities.
  The core neither measures clocks nor reacts to measurements. A host should
  keep each validator within 2.5 s of UTC, alert when any validator leaves that
  bound, and treat skew on a third of the stake as an outage. A genesis
  timestamp should be close to the real start time; an older one is caught up
  at one full step per block.

## Tests

- `crates/azbft-types/tests/block_time_drift.rs`: every bound to the
  millisecond, the proposer's clamp and `ClockBehind`, catch-up, replay
  without a clock, and multi-block runs: one clock drifting 45 s ahead and
  behind, a proposer stamping the latest or the earliest legal time every turn,
  and half the stake 10 s or 40 s behind, then corrected.
- `crates/azbft-types/tests/block_header_v2.rs`: the header rules.
- `crates/azbft-core/tests/chain_anchor_v2.rs`: the same bounds through the
  core: proposal building, proposal acceptance and a stalled chain resuming.
- `crates/azbft-core/src/handle/tests/tail_fork_rules.rs`: re-proposals after
  a view change against a voter clock behind or far ahead, and a leader that
  declines a tip past its future bound and proposes with a no-endorsement
  certificate instead.
