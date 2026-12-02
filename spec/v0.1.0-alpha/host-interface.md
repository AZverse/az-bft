# Host Interface

## Deterministic transition

The public consensus boundary is:

```text
handle(Event, logical_time) -> Vec<Command>
```

For identical initialized state, event order and logical time, compatible
implementations MUST produce equivalent state transitions and command order.
The core performs no file, socket, process, wall-clock or execution-client I/O.

## Initialization

The Host constructs a core with the chain's 32-byte genesis hash, the epoch,
its validator set and a `Signer`. The genesis hash is bound into every vote,
timeout, proposal and operator-reconfiguration signature. The `Signer` holds the
validator's secp256k1 identity key and its BLS12-381 vote key; the Host MUST
apply `verify_vset_pops` to every validator set it adopts, and a core whose set
fails that check, or whose vote key differs from its registered key, emits no
signed output.

## Events

The Host may deliver:

- `Proposal`, `Vote`, `RemoteTimeout`, `RoundRecovery` and `NoEndorsement`:
  signed consensus messages;
- `LocalTimeout(round)`: expiry of a timer previously requested by the core;
- `PayloadReady { context, payload }`: result of an earlier payload request;
- `RequestExecutionReconfig`: the next validator set the Host's execution
  derived;
- `RequestReconfig`: operator-authorized next validator set (`Operator`
  authority only);
- `RequestRemoval`: evidence-authorized validator removal (`Operator`
  authority only);
- `RequestJail`: operator-authorized temporary removal with a return epoch
  (`Operator` authority only);
- `SyncApply { blocks, commit_qc }`: an already validated synchronization
  segment and its commit QC;
- `AncestorsFetched { blocks }`: a page of ancestors fetched for a `Fill`,
  child first;
- `PayloadAvailable(block_id)`: the Host now holds that block's payload.

`PayloadAvailable` lets a leader that must re-propose a tip, but lacked its
payload, re-evaluate. The Host delivers a `Proposal` only once it holds
the proposed block's payload (and, for a re-proposal, has obtained the
original payload, which it validates as it would the fresh block), so every
proposed block the core has seen counts as one whose payload is held.

The Host MUST preserve message bytes until decoding and signature verification.
It MUST use the logical time supplied to the transition for live timestamp
validation. Replay validation omits local wall-clock drift checks but retains
canonical chain checks.

## Commands and order

The core may return:

- `Persist(snapshot)`: durably store safety state;
- `Broadcast(message)` or `Send(node, message)`: hand a signed message to the
  transport owned by the Host;
- `SetTimer(round, duration)` and `CancelTimer`;
- `CreatePayload { round, parent }`: begin deterministic payload preparation;
- `Commit(committed_block)`: append one finalized block and its linked proof;
- `Equivocation(proof)`: retain or forward verified double-sign evidence;
- `TipEquivocation(proof)`: retain or forward two blocks one member signed for
  the same round;
- `Fill(request)`: fetch the named block and its ancestors from peers and
  deliver them with `AncestorsFetched`; retry other peers while
  `fill_request` still names the target;
- `FillTooFar { target, height, certified }`: synchronize committed history
  instead; the gap is measured from certified heights only, and `certified`
  is false only for a full fill window whose target height is unknown
  (`height` is then 0);
- `Connected(block_ids)`: pending blocks connected; deliver again any held
  proposal of one of them;
- `PeerFault(fault)`: the last `AncestorsFetched` was malformed; attribute it
  to the peer that sent it;
- `SafetyHalt(evidence)`: a block certified by a quorum failed a
  chain-determined check against its parent (see
  `ConnectFault::chain_determined`). The core handles no further event; the
  Host MUST keep the evidence, raise an alarm and stop.

The Host MUST process commands in vector order. When handling an event changes
the safety snapshot (watermarks, high QC or high tip), `Persist` is placed
before messages or commits that depend on that state. The Host MUST atomically persist and force
that snapshot before continuing with later commands in the batch.

The Host MUST treat stale timers and stale payload results as discardable. It
MUST NOT reuse a payload whose build context no longer exactly matches the
current epoch, round and parent certificate.

## Ordered, finalized and executed pipeline

AZBFT can finalize ahead of execution. The intended flow is:

```text
proposal/certification -> Command::Commit -> durable ordered queue -> execution
```

`Command::Commit` is the consensus finality boundary. The Host appends commit
commands in their emitted ancestor-first order. It may execute them
asynchronously and may have multiple pending finalized blocks, but execution
MUST preserve that order and MUST be deterministic for the same block sequence.

Execution results, state roots, receipts, mempool policy and proposal payload
selection are opaque Host data. They are not consensus-core types in this
release.

## Payload and proposal responsibilities

`CreatePayload` requests data; it does not authorize a proposal by itself. The
Host prepares bytes under its local policy and returns `PayloadReady` with the
immutable build context. The core hashes the payload and constructs/signs the
proposal only if the context remains current.

Payload availability and semantic validation are Host responsibilities. Every
validator must apply deterministic admission rules if those rules affect
voting. The public core does not prescribe transaction ordering or expose an
execution endpoint.

## Pending blocks and the fill path

A proposal whose parent is not connected is admitted as a pending block (see
`docs/pending-block-tree.md`). The Host delivers every authenticated proposal
to the core and keeps the full proposal while its block is pending, within a
bound of its choosing, to deliver it again on `Connected`. The core never votes,
proposes on or commits a pending block. The Host serves peers' fills from
`ancestor_page` and, below the root, from its commit log; it keeps at least
the live fill limit of committed blocks below its tip for that purpose. A
`FillRequest` carries a height hint only when a verified certificate names a
block whose height it is derived from.

Before it delivers any `AncestorsFetched` or `SyncApply` event, and before it
restores voted blocks, the Host MUST give the core the configuration the
connect checks read: the leader mode and, when execution owns
reconfiguration, the execution handover height (`set_execution_reconfig_from`),
together with any jailed set and consumed evidence it holds. A certified block
that fails only such a check still connects (`local_check_overrides` counts
it), so a missing value does not stop the node, but it does mean the node
cannot check that part of the block itself.

A pending fresh proposal must carry the outer signature of the round's leader
when the core can compute the leader without the parent, and of the block's
author otherwise. A pending re-proposal whose leader cannot be computed
without the parent is admitted without an outer signature check: its tip
(author signature, parent certificate) and its timeout certificate verify, so
only real tips can be replayed, and the outer signature is checked when the
proposal is delivered again after its parent connects. The Host's per-peer
gossip rate limits bound such replays.

Because of that, the Host MUST NOT let the first copy of a pending proposal it
holds displace another copy of the same proposal that differs in its outer
signature: it keeps every signature variant (within its bound), or holds a
copy only after the core accepted it. Otherwise a copy with a junk signature
that arrives first is the one delivered again on `Connected`; it fails the
signature check then, and the genuine proposal's late vote is lost.

## Evidence responsibility

The core detects verified double votes and emits `Equivocation` before any
co-emitted quorum-dependent output. The Host is responsible for durable
evidence retention or forwarding. The deterministic devnet intentionally
acknowledges this effect without durable storage.
