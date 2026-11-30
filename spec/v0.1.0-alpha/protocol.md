# Consensus Protocol

## Epochs and validator weight

Consensus runs within an epoch identified by `u64`. A validator member contains
its `NodeId`, secp256k1 public key, optional BLS12-381 public key and
proof-of-possession, and `u64` stake. Members are sorted by `NodeId` and
deduplicated. The quorum threshold is:

```text
quorum(W) = floor(2 * W / 3) + 1
```

All vote, timeout and certificate aggregation counts distinct validator stake,
not signature count. Unknown, duplicate, malformed or below-quorum signers
invalidate an aggregate.

## Leader selection

The leader schedule is a chain constant committed by genesis.

- `round_robin` selects `members[round mod member_count]`.
- `stake_weighted` hashes the round to an integer point in `[0, W)` and selects
  the corresponding cumulative-stake bucket. It uses integer arithmetic only.
- `round_robin_skip_absent` and `stake_weighted_skip_absent` (genesis values 2
  and 3) start from the base schedule above and move the rounds of validators
  that are missing from the *liveness QC*; their `_parent` forms (4 and 5) also
  count the parent block's author as present (below).

The liveness QC of a proposal at round `r` is the parent QC carried by the block
the proposal extends (the grandparent certificate). Let `E` be the members of
the epoch's set named as signers of that QC. If there is no liveness QC (the
proposal extends genesis or a block carrying the genesis QC), or `E` is empty,
the base leader leads. Otherwise:

- if the base leader is in `E`, it leads;
- under `round_robin_skip_absent`, the first `members[(r + k) mod n]`,
  `k = 1, 2, ...`, that is in `E` leads;
- under `stake_weighted_skip_absent`, the same round point is taken modulo the
  total stake of `E` and mapped over the cumulative stakes of `E`'s members in
  `NodeId` order.

The leader of a round therefore depends on the branch being extended. A
receiver checks a proposal's author against the leader computed from its own
parent block; a validator that does not hold that block cannot compute it and
does not vote until the block is recovered. The base schedules ignore the
liveness QC.

A validator that signs QCs slowly can lose rounds under a skip-absent schedule,
because a QC needs only a quorum and need not name every live validator.

`round_robin_skip_absent_parent` and `stake_weighted_skip_absent_parent`
(genesis values 4 and 5) are the skip-absent schedules with one change: when `E`
is not empty, the author of the block the proposal extends is added to `E`. That
author has just proposed, but its own vote on the block before usually reaches
the quorum last, so the QC its block carries leaves it out. Counted absent, it
lost every round it was the base leader of, and a single hand-over kept the
whole schedule one place off. An empty `E` stays empty, so the schedule at
genesis and at an epoch start is unchanged. A host may switch a chain from a
skip-absent schedule to its `_parent` form at an epoch start that every
validator agrees on; within an epoch the schedule does not change.

Every validator in an epoch MUST use the same schedule and validator set.

## Rounds and proposals

Rounds are monotonically increasing `u64` values within an epoch. On entering a
round, the core arms a logical timer. If the local validator is leader, it asks
the Host for a payload. The eventual `PayloadReady` event is accepted only when
its epoch, round, parent QC, height, timestamp and proposer still match the
current build context.

A proposal contains a block and an optional timeout certificate (TC) for the
previous round. The leader signs the canonical bytes of the entire proposal.
A receiver MUST reject a proposal when any of these checks fails:

1. epoch and author match the current epoch and scheduled leader;
2. the proposal signature is valid;
3. the parent QC is valid, except for the fixed genesis QC;
4. height increments the known parent by one;
5. timestamp is monotonic, advances at most 60,000 ms, and is not more than
   5,000 ms ahead of the receiver wall clock on the live path;
6. the proposal is round-justified;
7. its reconfiguration, if any, is authorized and deterministic;
8. the local safety rules permit a vote.

A consecutive proposal has `block.round = parent_qc.round + 1` and carries no
TC. A non-consecutive proposal MUST carry a valid TC of the current epoch for
`block.round - 1`, and its `parent_qc.round` MUST be at least the TC's
`high_qc.round`, which is the highest `high_qc_round` any of the TC's signers
signed. This is the safety rule for a non-consecutive proposal: every honest
validator that voted the consecutive child of a finalized block holds a QC at
least that block's round from then on (its persisted lock certificate carries
it across restarts) and reports it, signed, in its timeouts; any TC has an
honest signer among those voters, so a TC-justified proposal extends a QC at
least the finalized block's round.

## Voting and safety rules

A vote binds epoch, block identifier, round and voter. A validator votes only
when:

```text
block.round > last_voted_round
and (block.parent_qc.round >= preferred_round
     or the proposal is TC-justified and block.parent_qc.round >= tc.high_qc.round)
```

`preferred_round` (the lock) is the highest round of any verified QC the
validator has processed. The second clause lets a validator that learned a
round's QC only after the others timed out of that round vote the next
proposal; votes under these rules are a subset of those allowed by Jolteon's
two-chain voting rule. Before emitting the vote, the core advances
`last_voted_round` and emits the new safety snapshot for durable persistence.

The vote is sent to the leader of `block.round + 1` extending this block, and
also to the block's author when that is a different validator. Any validator
that collects a quorum of votes forms the QC. If the next leader is down, the
author still certifies its block and carries the QC as `high_qc` in its timeout,
so the timeout certificate extends the block instead of discarding it. Processing
a verified QC raises `preferred_round` monotonically to that QC's round.

A local timeout also advances `last_voted_round` to the timed-out round before
the timeout message is emitted. An honest validator therefore does not both
time out and later vote in that same round.

## Quorum certificates

A QC contains `block_id`, `round` and a BLS12-381 aggregate of quorum vote
signatures over a signer bitmap. The signed vote digest binds the genesis hash,
the epoch, `block_id` and `round`; relabelling a QC to a different round
invalidates it. Every member of a validator set MUST carry a BLS key with a
valid proof of possession; a core initialized over a set that does not, or
whose vote key is not its registered key, emits no vote, timeout or proposal.

Collectors may verify vote and timeout signatures optimistically: collected
signatures are verified together when their stake reaches a threshold, and
invalid ones are dropped. Only verified signatures count toward a threshold or
enter a certificate.

A verified QC may update `high_qc`, raise the safety lock, finalize blocks and
advance the local round to at least `qc.round + 1`. An unverified QC MUST have no
such effects.

## Two-chain finality

Let `P` be a block and `B` its child. `P` is finalized when:

1. `B.parent_qc` is a valid QC for `P`;
2. a valid QC certifies `B`;
3. `B.round = P.round + 1`.

The core emits newly finalized blocks in ancestor-first order. Each
`Command::Commit` carries the block and a linked commit certificate so the Host
does not reconstruct proof state from a later `high_qc`.

Finality is independent of execution. Execution failure or lag does not revert
an AZBFT finality decision.

## Timeout and view change

On local timeout the validator signs, with its BLS vote key,
`TimeoutInfo { epoch, round, high_qc_round = high_qc.round, high_tip_round = 0 }`
in the timeout domain, includes its `high_qc`, broadcasts the timeout, and backs
off the next timer
exponentially. The first timeout after a certified round leaves the timer at
base; each further consecutive timeout doubles it. The backoff resets only on a
certified round — one carried by a QC. Leaving a round by timeout certificate is
not progress and carries the backoff over, so the timer keeps growing while
rounds keep expiring. The timer stops growing after six doublings, at 64 times
the base, which also bounds how long recovery waits once rounds stop expiring.

The first timeout is left unbacked because one crashed validator expires its
own round on every pass of the round-robin schedule, and that round must run on
the base timer.

A timeout is collected only when its statement matches its carried QC
(`high_qc_round = high_qc.round < round`). Verified timeouts are deduplicated
by sender and weighted by stake. Weight exceeding the maximum Byzantine weight
causes an honest validator that is behind that future round to relay its own
timeout after persisting its voting watermark. Quorum timeout weight forms a
TC: signers are grouped by signed statement, one aggregate covers all groups,
and the TC carries the highest reported QC. It advances to the next round and
justifies the next non-consecutive proposal.

## Epoch boundary

A reconfiguration proposal does not end an epoch merely by being proposed. Once
its block receives a valid QC, the core permits only its direct child as the
adjacent-round commit vehicle and does not vote further in the old epoch.
Applying the resulting epoch-change certificate and starting the next epoch is
a Host lifecycle action described in the recovery specification.

A Host may hand reconfiguration authority to its execution from a block height
`h`. A reconfiguration in a block at height `h` or above is then authorized only
when it carries no operator signature, no evidence and no jail record, and
names a non-empty set whose BLS keys all have valid proofs of possession; it may
admit validators outside the current set. Which heights carry a reconfiguration
and which set it names are execution's decision, checked by the Host before the
proposal reaches the core. Below `h` the operator and evidence rules apply
unchanged. A transition certified below `h` is retried under the rules it was
certified under, at any height, until it commits; any other operator or
evidence reconfiguration staged before `h` is dropped from blocks at `h` or
above.
