# Pending block tree and the fill path

The core's block tree holds the committed root, the blocks *connected* to it,
and *pending* blocks whose ancestry is not held yet. A block connects when its
parent is the root or a connected block and it passes validation against that
parent. Only connected blocks are voted, proposed on, re-proposed or
committed.

## Admission

A proposal whose parent is not connected is admitted as a pending block once
the checks that do not need the parent pass: the epoch, the proposal signature
(by the round's leader when the schedule names it without the parent,
otherwise by the block's author for a fresh block), the tip (author signature,
parent certificate, the certificate justifying its round), and the timeout
certificate a non-consecutive round requires. Its certificates are absorbed at
once: they may raise the high QC and advance the round, but nothing commits
until the block connects.

An uncertified pending block is kept only while its proposal round is the
current round or the next, and only one per `(round, author)`; a second block
of the same round and author is reported with `Command::TipEquivocation` and
not stored. A pending block referenced by a verified certificate is
*certified*. Capacity is bounded: certified pending blocks by the live fill
limit (`LIVE_FILL_LIMIT`, 1024 by default), uncertified ones by twice the
validator count, and all pending blocks by 16 MiB of encoded headers. When
the byte budget is full, uncertified blocks are evicted first, lowest round
first, then from the author holding the most.

## The fill path

`ConsensusCore::fill_request` walks from the highest-ranked reference the core
holds (the high QC, the tip reported by the highest timeout certificate, the
highest uncertified pending proposal) down the parent links to the first block
that is not held, and returns it with the number of blocks to fetch below it
(at most 64, down to the committed root). The core emits `Command::Fill` once
for each new target. When the gap above the root exceeds the live fill limit,
or the certified window is full, it emits `Command::FillTooFar` instead and the
host synchronizes committed history.

Heights are evidence only when a verified certificate names the block: an
uncertified proposal's height is its leader's claim, which its parent
certificate does not sign. The gap is measured to the highest certified block
held, and a request names a height to peers only from a certified block; a
claimed height may only shorten the page. A reference certified no later than
the root (a stale timeout certificate's tip on a branch committed over, say)
names nothing to fetch, and a late page for blocks committed since is stale,
not a fault.

The host fetches the page from peers and delivers it with
`Event::AncestorsFetched`, child first. The first block must be one a held
certificate names and each next block the parent the previous block names;
otherwise the page is refused with `Command::PeerFault` (only a linked prefix
is kept). A page longer than 64 blocks is refused whole. Peers serve pages with
`ConsensusCore::ancestor_page`, continued from their commit log below their
root.

## Connect cascade

When a block connects, each pending child is checked against it: epoch, round
above its parent certificate, header continuity, the parent certificate
itself, the author schedule after the parent, and reconfiguration
authorization. A child that passes connects and the cascade continues below
it. Then the parent certificates of the newly connected blocks are absorbed in
ascending order, and the high QC after them, so commits fire through the
normal two-chain rule and leave as ordinary `Command::Commit`s with linked
certificates. `Command::Connected` lists the newly connected blocks; a host
holding the full proposal of one of them delivers it again, and the core votes
it if its round is still current.

Not every check is decided by the chain alone. Epoch, round, header, parent
certificate, members' proofs of possession, and operator or evidence
authorization (against the genesis operator set and this epoch's set) are.
The author schedule depends on the leader mode the host configured, and part
of reconfiguration authorization on local state or configuration: whether the
execution handover height (`set_execution_reconfig_from`) is known yet, whether
an operator transition past it is the locked retry, the jailed set, and the
consumed evidence. An unsigned, evidence-free set below a known handover is
invalid on the chain's own terms. A lagging or restarted node, exactly the one that
fills, may not have that state yet (a checkpoint carries no jailed set, for
example). `ConnectFault::chain_determined` tells the two classes apart.

A certified block that fails a chain-determined check means a quorum certified
an invalid block. The core emits `Command::SafetyHalt` with the block, a
certificate naming it, and the failed check, and handles no further event. A
certified block that fails only a local-state check connects: the quorum that
certified it decides, and `local_check_overrides` counts the occurrence so a
host can spot a node whose state lags the chain. An uncertified block that
fails any check is dropped.

## Synchronization and restart

`SyncApply` connects a committed segment through the same checks and the same
classification (the host has verified its certificates). Blocks restored from
a host's voted-chain store (`restore_uncommitted_block`) pass the same checks;
a local-state failure does not refuse a block this node voted for. After a restart the durable tip becomes the root;
a persisted high-QC block whose parent is not restored is held as a certified
pending block, so the first fill request reconnects it.
