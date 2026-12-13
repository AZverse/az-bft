# Recovery, Checkpoints and Reconfiguration

## Crash-safety state

Before any dependent outbound effect, the Host durably persists:

```text
SafetySnapshot {
    epoch,
    last_voted_round,     // votes, timeouts, tip votes
    last_proposed_round,  // proposals and re-proposals
    no_endorse,           // the last no-endorsement sent: (round, tip id)
    high_qc,              // the highest verified QC (genesis at the start)
    high_qc_block,        // the block high_qc certifies, when held
    high_tip,             // the tip last voted for, while above high_qc
}
```

The core emits `Persist` whenever any of these change, before the vote,
timeout, no-endorsement or proposal that depends on them. After restart, the
core restores the watermarks only when the snapshot epoch matches the
initialized epoch. They prevent a second vote, proposal or no-endorsement in a
round across crashes. The Host MUST use an atomic replacement and
force-to-durable-storage procedure appropriate to its platform. The record is
bounded by the size of a tip and a block, each of which may carry a
reconfiguration: a Host MUST provide room for both (with a validator set of
100 members, under 64 KiB). It may drop `high_qc_block`, which only spares a
fetch, but never `high_tip`.

The high QC and high tip are restored with `restore_safety_certificates`,
after the durable tip and the uncommitted blocks. They are what keeps every
validator that voted the certified child of a finalized block reporting at
least that child's rank in its timeouts after a restart, which the safety
argument requires. The restored QC must verify and becomes `high_qc` when at
least as high; the round moves past it. The tip must verify; it is kept while
above the high QC. A durable tip whose commit QC reaches the snapshot's rank
supplies the certificate instead. The Host MUST stop when the certificates
cannot be restored: until the core holds certificates of at least the
snapshot's rank it emits no vote, timeout, proposal, no-endorsement or safety
snapshot.

A Host SHOULD durably keep every block it votes for, with its uncommitted
ancestors and their bodies, before the vote leaves, until the block is
finalized, and hand those blocks back with `restore_uncommitted_block` (parents
first) between `restore_committed_tip` and `restore_safety_certificates`. A
restored high-QC block whose parent was not restored is held pending and
reconnected through the fill path.
Otherwise, when every validator restarts, no validator may hold the blocks
needed to extend the high QC or to re-propose a tip. Every certified block,
and every tip that `f + 1` correct validators voted, is then restored by at
least `f + 1` correct validators, which serve it to the others. Restored blocks
count as blocks whose payload the Host holds.

## Synchronization

Missing ancestors of live blocks are fetched through the fill path: the core
names the first missing block (`Fill`), the Host fetches it with its ancestors
(`AncestorsFetched`), and the core connects and commits them through the
normal rules. When the gap above the committed root exceeds the live fill
limit, the core asks for committed synchronization instead (`FillTooFar`).

`SyncApply` ingests an ordered block segment and a commit QC. A compatible Host
must obtain all missing blocks and validate canonical decoding before delivery.
The core rejects wrong-epoch, non-contiguous or uncertified input without
partially accepting an invalid finality claim, and connects the segment
through the same checks as fetched blocks. A certified block that fails them
stops the core (`SafetyHalt`).

A catching-up node must synchronize finalized consensus state before voting. It
may execute the ordered backlog asynchronously, subject to the private chain's
backpressure and admission policy, but it must not vote from unverified state.
The public core does not define network catch-up or validator admission.

## Genesis-anchored checkpoints

A checkpoint contains a finalized commit certificate, chain anchor, active
validator set and epoch. Verification starts from the configured genesis
validator set and consumes exactly one epoch-change certificate for every prior
epoch, in order and without gaps. Each handoff is verified under the preceding
validator set, and any adopted BLS keys require valid proofs of possession.

The checkpoint's height and chain anchor must equal its certified block. The
final validator set must equal the set derived by the epoch-change chain. A
failure at any step rejects the checkpoint; it does not create a new trust root.

For a boundary checkpoint the commit certificate must equal the final
epoch-change certificate's block, child and QC. A checkpoint without a
handoff is restricted to epoch zero: both certified blocks are in epoch
zero and the committed block does not reconfigure. The first committed
reconfiguration belongs to the epoch-one checkpoint.

## Reconfiguration

The core runs under one reconfiguration authority, a chain constant.

Under `ExecutionDerived`, the default, every reconfiguration from genesis names
the set the Host's execution derived and nothing else: no operator signature,
no evidence and no jail record. It may admit validators outside the current
set, and every BLS key it brings in needs a valid proof of possession. Which
heights carry a reconfiguration and which set it names are execution's
decision. The Host stages the set its own execution derived
(`RequestExecutionReconfig`), and the core votes a reconfiguration only when
it equals that staged set or the transition the epoch already certified; a
validator whose Host staged nothing does not vote. The operator, evidence and
jail paths below do not exist under this authority: their requests are not
staged and a block carrying one is not voted.

Under `Operator`, available only with the `operator-reconfig` feature and
meant for tests, simulations and development networks, a block may carry a next validator set through one of two authorization paths:

1. an operator authorization over canonical reconfiguration bytes; or
2. verified equivocation evidence that exactly covers each removed or
   stake-reduced validator and introduces no new member.

An equivocation proof contains two canonically ordered, validly signed votes
from the same validator, epoch and round for different block identifiers.
Committed evidence acts are consumed and cannot be reused for a second
punishment.

A temporary jail reconfiguration records the offender and earliest return
epoch. A return is accepted only through operator authorization, after the
minimum epoch, and for a validator already recorded as jailed.

A reconfiguration block changes lifecycle only after certification. A fresh
child in the round after its certifying round supplies the adjacent two-chain
commit; the reconfiguration block itself may have been re-proposed and
certified above its own round. A block of an earlier epoch is never
re-proposed in a later one. The Host then verifies and applies
the epoch-change certificate and initializes the new epoch with its validator
set and reset round state while retaining required durable history.

## Alpha limitations

Jailed-validator state is not encoded in checkpoints in `v0.1.0-alpha`. A node
that did not replay the jail transition may reject a later valid return. A Host
using jailing MUST replay the necessary finalized history and restore jailed
state separately until a later checkpoint version carries it.

Consumed-evidence and equivocation retention also require Host persistence and
replay. These limitations are release-visible and must not be hidden by Host
integration claims.
