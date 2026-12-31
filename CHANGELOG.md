# Changelog

All notable user-visible changes to AZBFT are documented here. The project uses
Semantic Versioning for source releases, including prerelease identifiers.

## [Unreleased]

### Hybrid BLS + ML-DSA-65 long-range certificates (AZ L1 PQ M6, additive)

- New types (`azbft-types::hybrid`): `HybridQuorumCertV1` (the layout of the AZ
  `algorithm-identifiers.md` §4.5), `HybridAppHashCertV1`, `HybridSignatureV1`,
  `HybridAppHashVoteV1`, `HybridEpochVoteV1`, `HybridEpochChangeCertV1` (the
  BLS `EpochChangeCert` plus a hybrid QC over its child block),
  `AppHashCertificate` and `AppHashCertResponseV2`. No existing type, encoding
  or hash changes.
- `hybrid_required(set)`: every member carries an ML-DSA-65 (0x0102) key. For
  such a set only hybrid epoch-change certificates are valid:
  `verify_epoch_change_cert` and the BLS-only checkpoint-chain functions
  return false. For any other set nothing changes, and hybrid certificates are
  refused (`NotRequired`).
- AppHash certificates are hybrid only at AppHash checkpoint heights:
  `is_app_hash_checkpoint(height, interval)` (a positive multiple of the
  chain's `app_hash_interval`) and `app_hash_cert_requires_hybrid(set, height,
  interval)`. `AppHashCertScope` gains `checkpoint_interval`. At a checkpoint
  height of a hybrid set `verify_app_hash_cert_v1` returns `HybridRequired`;
  at any other height the BLS-only form is the valid one and a hybrid
  certificate returns `HybridNotExpected`.
- `azbft-crypto::hybrid`: the message representative `M'`, the hybrid BLS DST
  `AZ_HYBRID_V1_BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, verification of
  single hybrid signatures and certificates (AND composition), aggregation, and
  the `PqVerifier` trait: ML-DSA is supplied by the host (`NoPqVerifier`
  refuses everything). `ml-dsa =0.1.3` is a dev-dependency only.
- `azbft-core`: `verify_epoch_transition`, `verify_hybrid_epoch_change_cert`,
  `verify_epoch_change_cert_classical` and
  `verify_checkpoint_epoch_chain_classical` (a host's own fully verified
  records), and `*_hybrid` variants of the checkpoint-chain functions taking
  the chain's hybrid QCs.
- Golden vectors: `fixtures/pq-m6/hybrid_certs_v1.json`.

### Restarted validator rejoins a stuck round (liveness fix)

- The f+1 timeout echo now also covers the round a restarted validator's
  persisted vote watermark already holds (it voted or timed out there before
  the crash). The round itself is not persisted, so the restart put the
  validator back one round past its high QC; when the others were more than
  `STALE_ANSWER_WINDOW` rounds ahead, neither side's timeouts could finish a
  certificate, and a validator set that needed it (f = 0) stayed stuck in
  that round. The echo carries no tip vote and moves no watermark, and each
  round is echoed at most once (`timeout_relayed`), so two such validators
  do not echo each other's echoes.

### Dependencies

- `ecdsa` 0.17.0 -> 0.17.1 in `Cargo.lock` (RUSTSEC-2026-0675, P-521 prehash
  signing). AZBFT reaches `ecdsa` only through `k256` and does not use P-521.

### Bounded message collection and execution-set staging (behaviour change)

- Votes, timeouts and no-endorsements are collected only from
  `collection_floor()` up: `COLLECTION_PAST_WINDOW` (2) rounds below the
  current round, or `high_qc.round` if lower. Advancing the round drops
  collected entries below the floor. Previously these maps were kept for the
  whole epoch.
- A vote more than `VOTE_FUTURE_WINDOW` (64) rounds above the current round
  is not collected.
- Per voter and round, the vote and one conflicting vote (the one reported as
  equivocation) are collected. Further conflicting votes in that round are
  dropped.
- A timeout more than one round ahead is still accepted at any distance, so
  the f+1 catch-up is unchanged. It is verified on arrival, and only the
  highest such timeout per sender is kept.
- `Event::RequestExecutionReconfig` stages a set only if it is non-empty and
  passes `verify_vset_pops` (every key decodes with a valid proof of
  possession and no BLS key repeats), the check voters already apply.
  Otherwise nothing is staged and any earlier staged set is dropped, so a set
  that cannot be certified is never proposed.

### Retry, checkpoint, stake-total and sync-segment invariants (behaviour change; additive API)

- No-endorsement collection keeps one entry per signer, as votes do. A second,
  different message from a signer whose entry is still unverified is verified
  on arrival and replaces the entry only when valid, so an unverified entry
  cannot hold a signer's slot against its own valid retry.
- `verify_checkpoint_recovery_state` accepts an epoch-zero proof only when both
  certified blocks are in epoch 0 and the certified block carries no
  reconfiguration, i.e. before the first handoff. Later checkpoints must use the
  authenticated epoch-change chain.
- `ValidatorSet` checks that the total stake fits `Stake` at construction and
  when decoding, and caches it, so quorum and weighted leader selection use the
  same representable sum. Decoding also refuses members that are not strictly
  ordered by `NodeId` (duplicates included) instead of reordering a signed
  bitmap's indices. The cached total is not on the wire: canonical encodings are
  unchanged. Added `ValidatorSet::try_new_members` for externally supplied
  members; `new_members` now panics on a total above `Stake::MAX`.
- `Event::SyncApply` checks the segment itself before inserting any block: all
  blocks in the current epoch, one contiguous chain whose last block is the one
  `commit_qc` certifies, every parent QC and `commit_qc` verified. An empty
  segment still delivers only the QC. Hosts that already verify segments are
  unaffected; a malformed segment is refused without changing core state.

### Late vote collection and superset parent QCs (behaviour change; additive API)

- `ConsensusCore::on_vote` now continues accepting and verifying valid late
  votes for the current `high_qc` after quorum has formed, without mutating
  `high_qc` or emitting extra `Command::Persist` writes. When the next leader
  builds a consecutive fresh proposal in `on_payload_ready`, it folds all
  verified late votes collected up to that point into a superset `parent_qc`
  via `azbft_crypto::aggregator::extend_aggregate`. `process_qc` adopts a
  same-round QC for the same block only when it has strictly more signers, so
  a superset `high_qc` is never downgraded back to a smaller quorum subset.
- Added read-only helpers `ConsensusCore::superset_qc` and
  `ConsensusCore::parent_votes_complete` so hosts can pair late-vote collection
  with a bounded proposal grace wait (exiting early once all remaining
  validators' votes arrive, without waiting for self after leaving the parent
  round). Fixes healthy slower voters being treated as absent under
  `stake_weighted_skip_absent_parent` (az-bft#25). Wire-compatible and rolling-
  upgrade safe; no genesis or executor changes required.
- Regenerated the deterministic devnet finality fixtures
  (`fixtures/v0.1.0-alpha/finality-{valid,invalid-qc}.azbft` and `BLAKE3SUMS`)
  because same-tick 4th votes in the devnet now enter the emitted superset QCs.

### Pacemaker (behaviour change: round timer)

- A node no longer counts its own expired rounds as an absent leader. Before,
  a validator whose proposals were late (a slow payload or a slow round) let
  three of its rounds expire, counted itself absent, and armed its own rounds
  with a quarter of the timer, which made them more likely to expire again.
  Other leaders' rounds are still shortened once those leaders are absent
  (`ABSENT_LEADER_ROUNDS`). No wire or API change.

### Block time and wall clocks (behaviour change: leader re-proposals)

- A leader re-proposes a timeout certificate's tip only if the tip is within
  the future bound of its own clock, as it would require to vote for it
  (protocol deviation D10). Before, a leader holding the payload of a tip
  stamped past that bound re-proposed it, every voter with an agreeing clock
  refused it, and the round was lost; so was every later round whose
  certificate still named the tip, until wall-clock time reached it (up to
  55 s for a tip one full step after its parent). Now the leader takes the
  no-endorsement path and proposes a fresh block in the same round. The core
  keeps the clock of the last `handle` call for this (`clock_ms`); no wire or
  API change.

- `docs/block-time.md` states the clock assumption (more than two thirds of
  the stake on clocks that agree within 5 s), the bounds it gives chain time
  against wall-clock time (at most 5 s ahead, at most 30 s behind outside a
  catch-up, no accumulation), what happens when clocks disagree, re-proposals
  after view changes, and clock-free replay. It separates the consensus rules
  from host operations.
- The header-version text of the specification now states the past bound and
  its catch-up allowance, which the code already enforced.
- Tests cover each bound to the millisecond, the proposer's `ClockBehind`
  path, catch-up after a stall, re-proposals against a skewed voter, and
  multi-block runs with a drifting clock, extreme legal timestamps and half the
  stake out of agreement.

### Execution-derived reconfiguration by default (API; behaviour change)

- New `ReconfigAuthority`, set with `ConsensusCore::with_reconfig_authority`
  and read with `ConsensusCore::reconfig_authority`. The default is
  `ExecutionDerived`: from genesis every reconfiguration must name the set the
  host's execution derived (`is_execution_reconfig`). Under it the core stages
  no `RequestReconfig`, `RequestRemoval` or `RequestJail`, does not vote for a
  block whose reconfiguration carries an operator signature, evidence or a jail
  record at any height, retries no locked operator transition, and
  `execution_reconfig_from()` is always `Some(0)`, whatever
  `set_execution_reconfig_from` is given.
- Under `ExecutionDerived` the core votes a reconfiguration only when it equals
  the set its own host staged with `RequestExecutionReconfig`, or the
  transition the epoch already certified. A well-formed set that the host did
  not stage is not voted, and nothing staged means no vote: the core cannot
  tell which set execution derived. Hosts must stage the derived set on every
  validator before the proposal that carries it, not only on the leader. The
  same rule applies from the handover height under `Operator`.
- `Operator` keeps the operator-signed, evidence-justified and jail
  reconfigurations, with the optional handover height, for tests, simulations
  and development networks. It exists only with the new non-default
  `operator-reconfig` cargo feature, so a build without it cannot select those
  paths. A host that relied on the old default must enable the feature and pass
  `ReconfigAuthority::Operator`.
- No wire change: `Reconfig` keeps its fields, and certificate verification is
  unchanged.

### Pending block tree and a single fill path

- The block tree holds pending blocks whose ancestry is not held yet, beside
  the committed root and the connected blocks. Only connected blocks are
  voted, proposed on, re-proposed or committed; a commit prunes every block
  that cannot descend from the new root.
- A proposal on an unknown parent is admitted as a pending block after its
  stateless checks, and its certificates are absorbed. Uncertified pending
  blocks are limited to the current and next round and to one per
  `(round, author)`; certified ones to the live fill limit (`LIVE_FILL_LIMIT`,
  1024, `set_live_fill_limit`); all to 16 MiB.
- New `ConsensusCore::fill_request`, `ancestor_page`, `block_state`,
  `held_block`, `block_tree`, `root_height`, `safety_halt`; new
  `Event::AncestorsFetched`; new commands `Fill`, `FillTooFar`, `Connected`,
  `PeerFault`, `TipEquivocation` and `SafetyHalt`; new evidence type
  `TipEquivocation` and `verify_tip_equivocation`.
- A connect cascade validates each newly connected block against its parent
  (header, author schedule, reconfiguration authorization, parent
  certificate), then commits through the normal two-chain rule. A certified
  block that fails stops the core with `SafetyHalt`. `SyncApply` segments
  connect through the same checks.
- Removed: `import_live_ancestors`, `live_ancestors`, `MAX_LIVE_ANCESTORS` and
  `Event::AncestorsImported`. `contains_block` reports connected blocks only.
- The deterministic devnet serves fills, holds and redelivers proposals of
  pending blocks, falls back to committed synchronization, and gains
  `DropProposalTo`, `Isolated`, `PendingFlood` and `JunkAncestry` faults and
  `FillStats` in its report.

### Tail-fork resistance (wire format; requires a new genesis)

The consensus rule set is now MonadBFT's: tips, re-proposals and
no-endorsement certificates, with no lock gating votes. The protocol
specification carries the safety argument and the deviations.

- `Tip { block, author_sig, fresh }`: a block header signed by its author
  (new `Domain::Tip`, tag 10), with the no-endorsement or no-tip certificate
  that justified its round when that round does not follow its parent QC.
- `Proposal` is `{ epoch, round, tip, last_round_tc }`; a proposal re-proposes
  an earlier tip unchanged when `tip.block.round < round`
  (`Proposal::fresh`, `Proposal::block`, `Proposal::is_reproposal`).
- `Timeout` carries `high_extend` (the high QC, or the tip last voted for while
  above it) and an optional vote for that tip at the timeout's round;
  `TimeoutInfo.high_tip_round` reports the tip. `TimeoutCert.high_qc` is
  replaced by `high_extend`, which must have exactly the highest `Rank` the
  signers reported. New `NoTipCert`, `NoEndorsement`, `NoEndorsementCert`,
  `RoundRecovery`, `NoEndorsementVote`, `Rank`, `HighExtend`, `FreshCert`,
  and the `ConsensusMessage::RoundRecovery` / `NoEndorsement` variants
  (`Domain::NoEndorsement` tag 9, `Domain::RoundRecovery` tag 11).
- After a timeout certificate whose highest extension is a tip, the leader
  re-proposes the tip unchanged when it holds its payload, or otherwise asks
  for no-endorsements and proposes a fresh block with the resulting
  certificate. Validators no-endorse unless their own rank equals the tip's.
- Votes are cast in the proposal round; a QC's round may exceed the round of
  the block it certifies. A QC of round `q` over `B` commits `B`'s parent when
  `q = B.parent_qc.round + 1`. `verify_two_chain_commit` (and the epoch-change
  and checkpoint checks, and the transcript verifier) follow certifying rounds;
  the epoch-ending gate keys on the reconfiguration's certifying round and is
  evaluated at the proposal round.
- Re-proposals are held only to the future timestamp bound
  (`validate_reproposed_block_header_v2`).
- `SafetyRules` no longer gates votes on `preferred_round` (now a monitor of
  the two-chain lock, `ConsensusCore::votes_below_lock`); it keeps
  `last_proposed_round` and the last no-endorsement.
- `SafetySnapshot` is `{ epoch, last_voted_round, last_proposed_round,
  no_endorse, high_qc, high_qc_block, high_tip }`. `with_signer_restored`
  takes the snapshot; `restore_safety_certificates` replaces `restore_lock`;
  `certificates_missing` replaces `lock_certificate_missing`.
- New events `RoundRecovery`, `NoEndorsement`, `AncestorsImported` and
  `PayloadAvailable`.
- The deterministic devnet gains certificate-withholding and
  partitioned-proposal faults and `run_devnet_report`.

### Changed (wire format; requires a new genesis)

- Every certificate is a BLS12-381 aggregate over a signer bitmap of validator
  indices; the secp256k1 aggregate (`AggSig::Secp`) and the `AggSig` enum are
  removed, as is `AggScheme`. Every validator-set member must carry a BLS key
  with a valid proof of possession (`verify_vset_pops` no longer skips members
  without one).
- Timeouts are signed with the BLS vote key over
  `TimeoutInfo { epoch, round, high_qc_round, high_tip_round }`
  (`high_tip_round` reserved, 0). A `TimeoutCert` groups its signers by signed
  statement, carries one aggregate, and its `high_qc` must certify the highest
  reported round.
- A proposal justified by a timeout certificate must extend a QC whose round is
  at least the certificate's highest reported high-QC round.
- Vote, timeout, proposal and operator-reconfiguration signatures bind the
  chain's genesis hash. `ConsensusCore::with_signer*` and the standalone
  verifiers (`verify_commit_cert`, `verify_checkpoint`,
  `verify_equivocation_proof`, `verify_reconfig_authorized`, ...) take it.
- The persisted lock (`preferred_round`) is the highest round of a verified QC
  (was the parent round of the highest certified block).
- `Signer` gains `sign_bls(domain, msg)` and `bls_public_key()` (replacing
  `sign_bls_vote`). A core whose validator set fails the proof-of-possession
  check, or whose vote key is not its registered key, emits no signed output
  (`ConsensusCore::signing_blocked`).
- Vote and timeout signatures are verified optimistically in batches when a
  threshold decision depends on them; invalid signatures are dropped.
- Timeout-certificate verification leaves out groups whose aggregate public key
  is the identity (validators whose secret keys sum to zero); such a group's
  signatures must sum to the identity. A node verifies each timeout
  certificate it forms before adopting it.
- `SafetySnapshot` also carries `lock_qc` (the QC that set `preferred_round`)
  and `lock_block` (the block it certifies, when held). Hosts persist them with
  the watermarks and restore them with `ConsensusCore::restore_lock` after
  `restore_committed_tip`, so validators can make progress after a restart that
  loses every in-memory certificate. `restore_committed_tip` no longer lowers a
  higher `high_qc` or round, and takes the lock certificate from its commit QC
  when that is at or above the restored lock round. `restore_lock` refuses the
  genesis QC or a certificate below the restored lock round unless the core
  already holds one at that round, and takes the locked block from the restored
  tree when the snapshot does not carry it. Until the lock certificate is held
  (`ConsensusCore::lock_certificate_missing`), the core emits no signed output
  and no `Command::Persist`.
- A proposal justified by a timeout certificate is voted when its parent QC
  reaches the certificate's highest reported round, even below the voter's
  lock.
- `verify_vset_pops` also requires the members' BLS keys to be distinct.
- `verify_batch_same_message` weights each entry with a 64-bit scalar derived
  from the message and all entries, and group-checks each signature.
- `verify_app_hash_cert_v1` takes an `AppHashCertScope` (chain id, genesis
  hash, epoch) and checks the statement against it.
- `AppHashStatementV1` binds the chain's genesis hash (`genesis_hash`).
- Devnet transcripts carry the chain hash (transcript version 2).

### Added

- `ConsensusCore::restore_uncommitted_block` and
  `azbft_safety::SafetyRules::make_vote_justified`.

- `azbft_crypto::bls::{aggregate_verify_distinct, verify_batch_same_message}`,
  `azbft_crypto::aggregator::{aggregate, aggregate_timeout_cert,
  verify_timeout_cert}` and test identities in `azbft_crypto::test_keys`
  (`insecure-test-keys`).

- Execution-owned validator sets. After
  `ConsensusCore::set_execution_reconfig_from(h)`, a reconfiguration in a block
  at height `h` or above is authorized only in the execution shape: no operator
  signature, no evidence, no jail record and a non-empty next set. It may admit
  validators that are not in the current set; proofs of possession are still
  required. Below `h`, and when the height is never set, operator and evidence
  authorization are unchanged. `Event::RequestExecutionReconfig(set)` stages
  such a reconfiguration for the leader's next block. The core checks only the
  shape: the host decides at which heights a block carries one and that the set
  is the one its execution derived.
- From `h`, a leader drops an operator or evidence reconfiguration it staged
  earlier instead of proposing it. A transition already certified below `h`
  keeps its rules: its retries at `h` or above are still proposed and voted, so
  the epoch it ends can close. `ConsensusCore::locked_reconfig()` exposes that
  certified transition to the host.

### Fixed

- The pacemaker backoff is no longer reset when a round is left by timeout
  certificate, only when a round is certified. Resetting on every advance
  capped the round timer at one doubling, so a chain whose proposals arrived
  after the timer could not recover by backing off.

### Changed

- The first timeout after a certified round no longer doubles the round timer;
  doubling starts at the second consecutive timeout. One crashed validator
  expires two rounds in a row on each pass of the round-robin schedule (its own
  and its predecessor, whose votes go to it), and the doubled second round cut a
  four-validator devnet from 23 to 2.76 blocks/s.
- The round timer stops growing after six doublings (64 times the base) instead
  of sixteen. With the backoff now carried across timed-out rounds the cap is
  reachable, and it bounds how long validators wait once the cause is gone.

## [0.1.0-alpha] - 2026-08-04

### Added

- Deterministic sans-I/O consensus state machine with weighted validators,
  proposal/vote/timeout processing, QC/TC formation and two-chain finality.
- Persist-before-dependent-effects safety snapshots and linked commit
  certificates for restart and finality verification.
- secp256k1 consensus signatures, BLS12-381 QC aggregation and validator
  proof-of-possession checks.
- Reconfiguration, equivocation evidence, operator authorization, jailing,
  epoch-change certificates and genesis-anchored checkpoints.
- Deterministic four-validator devnet, portable finality transcripts, offline
  verifier and local CLI.
- Versioned protocol specification, conformance fixtures and short public CI.

### Compatibility

- Cargo package version: `0.1.0-alpha`.
- Source tag: `v0.1.0-alpha`.
- Block header version: 2.
- Transcript version: 1.
- The Rust API and wire encoding remain alpha and may change in a later release;
  encoding, signature-preimage and finality changes require explicit release
  notes and a new versioned specification.

### Known limitations

- Checkpoints do not carry jailed-validator state.
- Timeout certificates remain secp256k1 when QCs use BLS.
- Production networking, execution, key management and node admission are Host
  responsibilities outside this repository.
