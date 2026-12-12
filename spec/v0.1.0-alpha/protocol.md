# Consensus Protocol

## Epochs and validator weight

Consensus runs within an epoch identified by `u64`. A validator member contains
its `NodeId`, secp256k1 public key, optional BLS12-381 public key and
proof-of-possession, and `u64` stake. Members are sorted by `NodeId` and
deduplicated. The encoded member list must already be in strictly increasing
order. Its total stake `W` must fit in `u64`; the sum is checked at set
construction and decoding and is not a separate serialized field. The quorum
threshold is:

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

## Rounds, tips and ranks

Rounds are monotonically increasing `u64` values within an epoch. On entering a
round, the core arms a logical timer, and the round's leader proposes (below).

A **tip** is a block header as proposed, signed by its author with its
identity key in the Tip domain, together with the certificate that justified
its round when that round does not follow its parent QC (a *fresh
certificate*: a no-endorsement certificate or a no-tip certificate, below).
`block.round` is always the round the block was **first** proposed in. A
block may later be **re-proposed** unchanged in a higher round; a QC's `round`
is the round its votes were cast in, so it can be above the round of the block
it certifies.

A validator's **high tip** is the tip it last voted for, kept only while its
round is above the validator's high QC round. Its **high extension** is its
high tip when it has one, otherwise its high QC. The **rank** of an extension
is `Qc(q.round)` for a QC and `Tip(t.block.round, t.block.parent_qc.round)` for
a tip, ordered as MonadBFT orders them:

```text
Qc(a)        vs Qc(b)         : a vs b
Tip(t, q)    vs Tip(t', q')   : (t, q) vs (t', q') lexicographically
Qc(a)        vs Tip(t, _)     : a vs t, and the QC wins a tie
```

A valid tip satisfies (stateless): its author is a member and signed it; its
round is above its parent QC's round; its parent QC verifies (or is the
genesis QC); and its fresh certificate matches the round gap — none when the
round follows the parent QC, otherwise a no-endorsement certificate for
`(epoch, block.round, parent_qc.round)` or a no-tip certificate for
`block.round - 1` whose high QC is the parent QC. Whether the author was the
leader of its round needs the parent block (skip-absent schedules) and is
checked before any vote on it.

## Proposals

A proposal for round `r` carries its epoch, `r`, a tip and an optional timeout
certificate (TC) for `r - 1`. The leader signs the canonical bytes of the
entire proposal with its identity key. It is a **fresh** proposal when
`tip.block.round = r` and a **re-proposal** when `tip.block.round < r`.

A receiver accepts a proposal only when all of the following hold:

- **P1.** Epoch matches, and the signer is the leader of `r` after the
  proposed block's parent QC.
- **P2.** The tip is valid and `r >= tip.block.round`.
- **P3.** A fresh block in the round after its parent QC carries no TC.
- **P4.** Otherwise a valid TC of the current epoch for `r - 1` is attached,
  and:
  - if the TC's high extension is a QC `q`: the proposal is fresh, on exactly
    `q`;
  - if it is a tip `T`: the proposal re-proposes `T` unchanged (same block
    id), or it is fresh, carries a no-endorsement certificate, and is on the
    same parent QC as `T`.

In every case the parent QC that decides the leader of `r` is the QC the TC
reports (the QC itself, or the tip's parent QC), so every validator knows the
leader before knowing which branch it takes.

### The leader's decision

The leader of `r` decides once per round, re-evaluating as certificates,
blocks and payloads arrive:

1. `r` follows its high QC: a fresh proposal on it, without a TC.
2. The TC's high extension is a QC: a fresh proposal on it, with the TC
   attached and also carried in the tip as its no-tip certificate.
3. It is a tip and the leader holds a no-endorsement certificate for `r`: a
   fresh proposal on the tip's parent QC, carrying that certificate.
4. It is a tip the leader can re-propose — it holds its payload, knows its
   parent, its header is valid against the parent, its timestamp is within
   the future bound of the leader's clock, its author led its round, its
   reconfiguration is admissible and it passes the epoch gate at `r`:
   re-propose it unchanged with the TC.
5. Otherwise: broadcast a `RoundRecovery { epoch, r, tc }` (once per round)
   and wait for a no-endorsement certificate or for the tip's parent or
   payload.

A leader proposes at most once per round, and never in a round it voted or
timed out in; `last_proposed_round` is persisted. Fresh proposals use the
payload request flow; re-proposals reuse the block, its payload and its
author's timestamp.

## Voting rules

There is no lock gating votes. After processing the proposal's parent QC and
TC, a validator votes for an accepted proposal of round `r` only when:

- **V1.** `r` is its current round and above `last_voted_round`.
- **V2.** If it sent a no-endorsement in round `r`, the proposal's TC names
  that same tip (a re-proposal of it, or a fresh block with a no-endorsement
  certificate). No validator contributes to both a no-endorsement certificate
  and a QC for another block in one round.
- **V3.** The block's parent is known and its header is valid against it:
  height, monotonic timestamp and step bound always; for a fresh block the
  live window (not more than 5,000 ms ahead of, nor more than 30,000 ms
  behind, the voter's clock, except that one full step after the parent is
  never too early); for a re-proposal only the future bound, because it keeps
  its author's timestamp across backed-off rounds. Clocks and chain time are
  described in `docs/block-time.md`.
- **V4.** The block's author was the leader of the block's own round after its
  parent, and its reconfiguration is authorized and admissible.
- **V5.** The epoch-ending gate, evaluated at the proposal round `r`.

The vote binds `(chain, epoch, block_id, r)`. It is sent to the proposer of
`r` and to the leader of `r + 1` after the voted block. The voted tip becomes
the validator's high tip when its round is above the high QC; the core then
advances `last_voted_round` and emits the new safety snapshot for durable
persistence before the vote leaves.

A validator keeps `preferred_round`, the two-chain lock (the parent-QC round of
the highest certified block it has seen), only as a monitor: it counts votes
below it and never refuses a vote because of it.

## Quorum certificates

A QC contains `block_id`, `round` and a BLS12-381 aggregate of quorum vote
signatures over a signer bitmap. The signed vote digest binds the genesis hash,
the epoch, `block_id` and `round`; relabelling a QC to a different round
invalidates it. Every member of a validator set MUST carry a BLS key with a
valid proof of possession; a core initialized over a set that does not, or
whose vote key is not its registered key, emits no vote, timeout or proposal.

Collectors may verify vote, timeout and no-endorsement signatures
optimistically: collected signatures are verified together when their stake
reaches a threshold, and invalid ones are dropped. Only verified signatures
count toward a threshold or enter a certificate. A different no-endorsement
signature for the same sender and statement can replace an unsettled entry
only after individual verification. Each sender still counts at most once.

A verified QC may update `high_qc` (dropping a high tip it reaches), finalize
blocks and advance the local round to at least `qc.round + 1`. An unverified
QC MUST have no such effects.

## Two-chain finality

A QC of round `q` certifying a known block `B` finalizes `B`'s parent `P`, with
all of `P`'s unfinalized ancestors, when `q = B.parent_qc.round + 1`: the two
QCs are in consecutive rounds. `B` is then necessarily a fresh block of round
`q`; `P` may have been re-proposed and certified above its own round. The
commit certificate of `P` is `(P, B, QC_q)` with `QC_q` certifying `B` in
`B`'s own round, `B.parent_qc` certifying `P` in a round at least `P.round`,
and `B.round = B.parent_qc.round + 1`.

The core emits newly finalized blocks in ancestor-first order. Each
`Command::Commit` carries the block and a linked commit certificate so the Host
does not reconstruct proof state from a later `high_qc`. Certificates of
middle blocks of one commit batch only link (`commit_qc` certifies the child,
the child's parent QC certifies the block), with QC rounds at least the
certified blocks' rounds.

Finality is independent of execution. Execution failure or lag does not revert
an AZBFT finality decision.

## Timeout and view change

On local timeout of round `r` the validator signs, with its BLS vote key,
`TimeoutInfo { epoch, r, high_qc_round, high_tip_round }`, the rank of its high
extension (`high_tip_round = 0` for a QC rank; for a tip rank
`high_qc_round` is the tip's parent-QC round). The timeout carries the high
extension itself and, when it is a tip and this is the validator's one vote of
round `r` (it did not vote in `r`, or voted that same tip; and it sent no
no-endorsement in `r`, unless the tip is of round `r`), a BLS vote for the tip
at round `r`. Such *tip votes* are collected like votes: a quorum certifies
the tip at round `r` (MonadBFT's backup QC). `last_voted_round` advances to
`r` before the timeout leaves.

The timer backs off exponentially. The first timeout after a certified round
leaves the timer at base; each further consecutive timeout doubles it. The
backoff resets only on a certified round — one carried by a QC. Leaving a round
by timeout certificate is not progress and carries the backoff over. The timer
stops growing after six doublings, at 64 times the base. The first timeout is
left unbacked because one crashed validator expires its own round on every
pass of the round-robin schedule, and that round must run on the base timer.

A timeout is collected only when its statement is well formed
(`high_qc_round < round`; a tip round, when non-zero, above `high_qc_round` and
not above `round`) and its rank equals its carried extension's rank, which
verifies. Verified timeouts are deduplicated by sender and weighted by stake.
Weight exceeding the maximum Byzantine weight causes an honest validator
behind that future round to relay its own timeout. Quorum timeout weight forms
a TC: signers are grouped by signed statement, one aggregate covers all
groups, and the TC carries an extension of exactly the highest reported rank
(between distinct tips of equal rank, a former prefers one it could re-propose,
then the smallest block id). A TC advances the round and justifies the next
proposal. A validator that has left a round answers a timeout for it (once,
while itself stuck, within two rounds) with its current rank, never a lower
one, and no tip vote.

## No-endorsement

On a valid `RoundRecovery { epoch, r, tc }` signed by the leader of `r` after
the TC's tip's parent QC, a validator absorbs the TC and, unless its own rank
equals the tip's rank, sends that leader
`NoEndorsement { epoch, r, tip_qc_round = tip.block.parent_qc.round }`, signed
with its BLS key, once: only if it has not voted, timed out or sent a
no-endorsement in `r`. The mark `(r, tip id)` is persisted first. A rank equal
to the tip's means it voted that tip, or another tip of the same round on the
same parent round (an equivocating leader's other block, or a tip signed by a
member that did not lead the round), which a no-endorsement must not help
displace. A tip it would refuse at `r` under the epoch gate is no-endorsed even
then, so a certified reconfiguration's timed-out child cannot stall the epoch.

The leader forms a no-endorsement certificate (NEC) from quorum stake of
matching no-endorsements for its current round and proposes a fresh block on
the tip's parent QC with it.

## Safety and tail-fork resistance

The rule set is MonadBFT's (arXiv 2502.20692), per epoch: every certificate and
message binds `(chain, epoch)`, rounds restart per epoch, and the epoch ends
only by a finalized epoch-change certificate. Write `n = 3f + 1` by stake.

| Paper | Mechanism here |
|---|---|
| Lemma 1 (one vote per view) | `last_voted_round` advances on every vote, timeout (and its tip vote) and relay, is persisted before any of them leaves, and a tip vote is sent only as the round's one vote (or the same vote again). |
| Lemma 2 (one QC per view) | Lemma 1, quorum `floor(2W/3) + 1` of stake, and the vote digest binding `(chain, epoch, block_id, round)`. |
| Lemma 3 (a fresh vote makes that block the tip) | On a vote the voted tip becomes the high tip (while above the high QC); it is persisted with the vote. |
| Lemma 4 (`f + 1` correct votes for a view-`v+1` proposal on `QC_v` bind every later proposal to extend its parent) | Signed ranks in every timeout; a TC whose high extension has exactly the highest signed rank; proposal validity P4; a valid tip carries the certificate that justified its round. |
| Theorem 0.A.1 (safety) | The commit rule of consecutive QC rounds above. |
| Theorem 0.A.2 (tail-fork resistance) | Leaders must re-propose the highest tip; a fresh block past it needs `2f + 1` no-endorsements, which its `f + 1` correct voters withhold. As in the paper, not for an equivocating leader's blocks. |
| Theorem 0.A.3 (liveness) | Timers with backoff, the `f + 1` relay, stale answers, no-endorsements from every correct validator that did not vote the tip, tip votes, the re-proposal timestamp rule, and the host's block and payload recovery. |

**Safety.** Let `P` be finalized by `QC_q` over its child `B` (fresh at `q`,
`B.parent_qc` of round `q - 1` certifying `P`). At least `f + 1` correct
validators voted `B` in round `q`; each then held the tip `B` or a QC of round
at least `q`, so its rank was at least `R* = Tip(q, q - 1)`. The claim, by
induction on rounds `r >= q`, is: (a) every correct validator that voted `B`
reports a rank of at least `R*` in every later timeout; (b) every TC for a
round `r >= q` has a highest rank of at least `R*`; (c) every QC of a round at
least `q` and every valid proposal (fresh tip) of a round above `q` is on a
chain through `P`.

- (b) follows from (a): a TC has `2f + 1` signers, so one of them is a correct
  voter of `B`, and the TC's signed groups make its highest rank at least that
  signer's.
- An extension of rank at least `R*` is on a chain through `P`: a QC rank
  `Qc(a)` with `a >= q` by (c); a tip of round `q` with parent round `q - 1` is
  on the unique `QC_{q-1}` (Lemma 2), which certifies `P`; a tip of a round
  above `q` is a valid proposal of that round, so by (c). A tip of round `q`
  with a lower parent round has a smaller rank than `R*`, which is why the
  tip's parent round is part of the rank.
- (c) for a proposal of round `r > q`: P3 builds on `QC_{r-1}` (by (c)); P4
  builds on, or re-proposes, the TC's high extension, of rank at least `R*` by
  (b); a fresh block with an NEC builds on a QC of the round its NEC names,
  which is the parent round of the highest tip of some TC for `r - 1`, at least
  `q - 1`, and every QC of a round at least `q - 1` is on a chain through `P`.
  A tip's own fresh certificate is verified, so a tip in a timeout is a valid
  proposal of its round. For QCs: a QC of round `r` certifies a block correct
  validators voted (or tip-voted) in `r`, which is valid by the above.
- (a): after voting `B`, a correct validator's rank changes only by a higher QC
  (rank grows), a fresh vote at a higher round (rank grows), or a vote for a
  re-proposal in round `r > q`, whose tip is the high extension of a TC for
  `r - 1` and has rank at least `R*` by (b). Across a crash the rank is kept by
  the persisted high QC and high tip; a restarted core whose restored
  certificates fall below the persisted rank emits nothing (see the recovery
  specification).

So every block finalized later is on a chain through `P`, and two conflicting
blocks are never both finalized.

**Tail-fork resistance.** If `f + 1` correct validators voted a block `B` of a
non-equivocating leader in its round and keep it as their highest vote, every
TC for a later round reports a rank of at least `B`'s, so its leader must
re-propose `B` or a block extending it; a fresh block past `B` needs `2f + 1`
no-endorsements, and those `f + 1` validators withhold theirs (their rank
equals `B`'s), so at most `2f` exist.

### Deviations from MonadBFT

| | Deviation | Why it is safe |
|---|---|---|
| D1 | Rounds reset per epoch; every signature binds epoch and chain. | Certificates of different epochs never mix; the only cross-epoch state is the finalized tip. |
| D2 | No-endorsement rule: withheld when the validator's rank equals the tip's (the paper: "did not vote for the tip"; Monad's code: "tip is coherent"). | The paper's rule plus the same-rank case, which only arises from leader equivocation or a tip signed by a member that did not lead its round; it can only withhold more no-endorsements, which affects liveness, not safety. |
| D3 | A tip's author schedule is checked when its parent is known, not statelessly. | Validity of later proposals depends only on ranks and QCs. Such a tip is refused at the vote and preferred against at TC formation, and D2 keeps it from displacing a same-rank tip. |
| D4 | The epoch-ending gate (evaluated at the proposal round) and no-endorsement of gated tips. | It only refuses votes and only adds no-endorsements. |
| D5 | Votes go to the proposer and the next leader; timeouts are relayed at `f + 1`; stale timeouts are answered. | Extra deliveries of messages the rules already allow. |
| D6 | Optimistic batch verification. | No unverified signature reaches a certificate or a threshold decision. |
| D7 | No last-round certificate inside timeouts. | Liveness only; the relay, stale answers and the no-tip certificates carried in tips propagate rounds. |
| D8 | No lock gate (`preferred_round` is a monitor). | The paper's rule set; the argument above does not use a lock. |
| D9 | A leader re-proposes only a tip whose payload it holds. | It only withholds proposals; without it a payload withheld everywhere could stall every round. |
| D10 | A leader re-proposes only a tip within the future bound of its own clock. | It only withholds re-proposals, as D9 does. A tip stamped past the bound is refused by every voter whose clock agrees with the leader's, so re-proposing it would only waste the round; the no-endorsement path proposes a fresh block instead. |

## Epoch boundary

A reconfiguration proposal does not end an epoch merely by being proposed. Once
its block receives a valid QC in round `r0` (its certifying round, above its own
round when it was re-proposed), the core votes in a round above `r0 + 1` only
for blocks carrying the exact certified transition: the fresh child in round
`r0 + 1` is the adjacent commit vehicle, and later rounds retry the transition.
Applying the resulting epoch-change certificate and starting the next epoch is
a Host lifecycle action described in the recovery specification.

Under the default `ExecutionDerived` authority execution owns every height
from genesis (`h = 0`), and no other `h` can be set. Under `Operator`
(`operator-reconfig` feature) a Host may hand reconfiguration authority to its
execution from a block height `h`. A reconfiguration in a block at height `h` or above is then authorized only
when it carries no operator signature, no evidence and no jail record, and
names a non-empty set whose BLS keys all have valid proofs of possession; it may
admit validators outside the current set. Which heights carry a reconfiguration
and which set it names are execution's decision. The Host stages the set its
own execution derived, and the core votes a reconfiguration only when it equals
that staged set or the transition the epoch already certified. Below `h` the operator and evidence rules apply
unchanged. A transition certified below `h` is retried under the rules it was
certified under, at any height, until it commits; any other operator or
evidence reconfiguration staged before `h` is dropped from blocks at `h` or
above.
