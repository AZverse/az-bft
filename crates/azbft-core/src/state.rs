//! Consensus state machine state + the `Signer` injection point.
//!
//! `ConsensusCore` is the sans-IO core of the Jolteon 2-chain BFT protocol.
//! It owns no clocks, no sockets, no threads: every effect leaves as a
//! [`Command`](crate::command::Command), every input arrives as an
//! [`Event`](crate::event::Event). The only injected capability is signing,
//! behind the [`Signer`] trait — and even that is deterministic (a signature
//! is a pure function of key + message), so the whole `handle` path stays a
//! pure `Event -> Vec<Command>` transition.

use crate::command::SafetySnapshot;
use crate::{blocktree::BlockTree, pacemaker::Pacemaker};
use azbft_crypto::domain::Domain;
use azbft_safety::SafetyRules;
use azbft_types::{Reconfig, *};
use std::collections::{BTreeMap, BTreeSet};

/// Private-key signing is injected so the core stays free of key material and
/// stays deterministic. Implementations must return a signature that is a pure
/// function of `(key, domain, msg)` — no randomized nonces that vary per call
/// in a way the harness can observe. (`azbft-crypto`'s ECDSA-over-prehash and
/// BLS signing are both deterministic.)
///
/// A validator holds two keys: the secp256k1 identity key (its `NodeId`, and
/// proposal signatures) and the BLS12-381 vote key (votes and timeouts, which
/// are aggregated into certificates).
///
/// `Send` is required so a host can own the core on a multi-threaded runtime
/// and move it across worker threads.
pub trait Signer: Send {
    /// secp256k1 identity-key signature over `digest(d, msg)` (proposals).
    fn sign(&self, d: Domain, msg: &[u8]) -> Vec<u8>;
    fn node_id(&self) -> NodeId;
    /// BLS vote-key signature over `digest(d, msg)`, as 96 compressed bytes.
    fn sign_bls(&self, d: Domain, msg: &[u8]) -> Vec<u8>;
    /// The 48-byte compressed BLS public key matching [`sign_bls`](Self::sign_bls).
    fn bls_public_key(&self) -> Vec<u8>;
}

/// One collected signature awaiting (or past) verification.
#[derive(Clone, Debug)]
pub(crate) struct CollectedSig {
    pub(crate) signer: NodeId,
    pub(crate) sig: Vec<u8>,
    /// Individually or batch verified. Only verified entries count toward a
    /// threshold decision or enter a certificate.
    pub(crate) verified: bool,
}

/// Collected per-`(round, block_id)` vote signatures, keyed for QC formation.
pub(crate) type VoteSet = Vec<CollectedSig>;

/// One collected timeout: its signature, signed statement and carried QC.
#[derive(Clone, Debug)]
pub(crate) struct CollectedTimeout {
    pub(crate) sig: CollectedSig,
    pub(crate) info: TimeoutInfo,
    pub(crate) high_qc: QuorumCert,
}

/// Why a core does not sign: its validator set is not fully BLS-keyed with
/// valid proofs of possession, or the injected vote key does not match this
/// node's registered key. Such a core still follows the chain but emits no
/// vote, timeout or proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningBlocked {
    ValidatorSetWithoutValidPops,
    VoteKeyMismatch,
}

/// Bound on remembered verified QC encodings (verification cache).
pub(crate) const VERIFIED_QC_CACHE: usize = 64;

/// The replicated-state-machine core. One per validator.
pub struct ConsensusCore {
    /// This node's identity.
    pub(crate) me: NodeId,
    /// The epoch this node currently operates in. Stamped onto every
    /// `Block`/`Vote`/`Timeout` this core authors. (Genesis starts at epoch 0.)
    pub(crate) epoch: u64,
    /// Validator set for the current epoch.
    pub(crate) vset: ValidatorSet,
    /// Leader-selection mode (chain constant; `RoundRobin` default). Set via
    /// `set_leader_mode` at construction and re-applied on every epoch roll from the
    /// same config, so every node stays uniform — a divergence would fork. Never
    /// serialized (not part of the wire `ValidatorSet`).
    pub(crate) leader_mode: LeaderSchedule,
    /// The round this node currently considers itself in.
    pub(crate) round: Round,
    /// Highest QC this node has verified — drives proposal `parent_qc` and
    /// the safety lock.
    pub(crate) high_qc: QuorumCert,
    /// Highest TC formed/seen — lets the next leader justify a round jump.
    pub(crate) high_tc: Option<TimeoutCert>,
    /// The two safety rules (vote monotonicity + lock / commit).
    pub(crate) safety: SafetyRules,
    /// All blocks we've seen, plus commit bookkeeping.
    pub(crate) tree: BlockTree,
    /// Height/time predecessor for a block whose parent QC is this epoch's
    /// genesis QC. Carried across epoch rolls and recovery.
    pub(crate) chain_anchor: ChainAnchorV2,
    /// Round timer / exponential backoff.
    pub(crate) pacemaker: Pacemaker,
    /// Injected signer.
    pub(crate) signer: Box<dyn Signer>,
    /// Vote collection: `(round, block_id) -> [(voter, sig)]`. A QC forms once
    /// the collected stake crosses quorum.
    pub(crate) votes: BTreeMap<(Round, Hash), VoteSet>,
    /// Guard: a `(round, block_id)` whose QC has already formed, so we never
    /// re-fire `process_qc` for the same certificate.
    pub(crate) qc_formed: BTreeMap<(Round, Hash), ()>,
    /// Timeout collection: `round -> [timeout]`, deduplicated by sender.
    pub(crate) timeouts: BTreeMap<Round, Vec<CollectedTimeout>>,
    /// Guard: a round whose TC has already formed.
    pub(crate) tc_formed: BTreeMap<Round, ()>,
    /// Stale timeouts answered since this node last entered a round or timed out
    /// locally: each (sender, round) once, so two validators past a round never
    /// answer each other's answers in a loop.
    pub(crate) stale_answered: std::collections::BTreeSet<(NodeId, Round)>,
    /// This node has timed out its current round: it is stuck too, and only then
    /// answers a timeout for a round it has left (see `on_remote_timeout`).
    pub(crate) stuck_in_round: bool,
    /// The highest round for which this node received its leader's proposal.
    pub(crate) proposal_seen: Round,
    /// The highest round whose expiry already counted its leader silent.
    pub(crate) silent_counted: Round,
    /// A reconfiguration staged to ride out on the next block this node authors.
    /// Once a QC certifies it, the exact value stays here as the immutable
    /// transition lock and is re-emitted after view changes until an adjacent
    /// two-chain commits one attempt. `None` when no reconfiguration or removal
    /// is pending. Set by
    /// `RequestReconfig` for an operator-authorized change and `RequestRemoval`
    /// for an evidence-justified removal. Exactly one pending reconfig can be
    /// staged at a time; a new `Request*` may replace an uncertified request but
    /// cannot replace a transition after its first QC.
    pub(crate) pending_reconfig: Option<Reconfig>,
    /// The latest round carrying the locked transition that obtained a QC: set in
    /// `process_qc` when a verified QC certifies a known reconfiguration block
    /// (to that block's round). Read by the epoch-ending vote gate, which permits
    /// its adjacent child and otherwise only an exact retry of `pending_reconfig`.
    /// `None` until a reconfiguration is certified; until then the gate never fires.
    pub(crate) epoch_ending_round: Option<Round>,
    /// First verified vote seen from each (round, voter) pair. Used by the
    /// equivocation detector in `on_vote` (equivocation detection): when a second verified
    /// vote from the same (round, voter) arrives with a DIFFERENT block_id, that
    /// pair is a confirmed double-sign and a `Command::Equivocation` is emitted.
    /// Only the FIRST vote is stored; on conflict we do NOT overwrite (the first
    /// vote stays as the stable antecedent for the proof).
    ///
    /// Key omits epoch deliberately: the core is single-epoch and rebuilt fresh
    /// on every epoch roll (so this map resets), and `on_vote`'s `vote.epoch !=
    /// self.epoch` guard drops foreign-epoch votes before this map is touched —
    /// so a `(round, voter)` key can never conflate two epochs. Grows like the
    /// sibling `votes`/`qc_formed` maps (unpruned within an epoch).
    /// The flag records whether that vote's signature has been verified; an
    /// unverified record is checked before it is ever used as evidence.
    pub(crate) voted: BTreeMap<(Round, NodeId), (Signed<Vote>, bool)>,
    /// Operator authority carried unchanged across epoch transitions.
    /// A single-key set uses the raw signature encoding; a host can provide an
    /// M-of-N set with [`ConsensusCore::with_operator_set`].
    pub(crate) operator_set: OperatorSet,
    /// The chain's genesis hash, bound into every vote, timeout, proposal and
    /// reconfiguration signature so none is valid on another chain.
    pub(crate) chain: Hash,
    /// The verified QC that set `safety.preferred_round` (genesis while 0), and
    /// the block it certifies when known. Persisted with the watermarks.
    pub(crate) lock_qc: QuorumCert,
    pub(crate) lock_block: Option<Block>,
    /// Set when this core must not sign (see [`SigningBlocked`]).
    pub(crate) signing_blocked: Option<SigningBlocked>,
    /// Recently verified QC encodings (`blake3(borsh(qc))`), oldest first, so
    /// the same certificate carried by many timeouts is verified once.
    pub(crate) verified_qcs: std::collections::VecDeque<Hash>,
    /// Temporarily removed validators and their earliest return epochs.
    ///
    /// Entries are inserted when jail reconfigurations commit, carried across
    /// epoch transitions, and removed when authorized returns commit.
    ///
    /// **Known alpha limitation:** block-sync responses and checkpoints do not
    /// yet carry this map. See `STATUS.md` for the public support boundary.
    pub(crate) jailed: BTreeMap<NodeId, u64>,
    /// Consumed-evidence replay protection: consumed-evidence ledger. The set of equivocation acts
    /// `(voter, epoch, round)` already punished by a committed reconfig, so the same
    /// proof cannot be replayed to slash or remove the offender twice.
    /// **Insert-only** (monotonic): once an act is punished its proof is spent forever.
    /// Node-local derived state, never serialized on the wire. Every node inserts the
    /// same keys from the same committed reconfig blocks, so it is deterministically
    /// consistent across nodes. Durability parallels `jailed` (carried on epoch roll,
    /// reconstructed on checkpoint-adopt, applied on sync/gossip catch-up, persisted
    /// across restart), but simpler: insert-only needs no `vset` at the catch-up sites.
    pub(crate) consumed_evidence: BTreeSet<(NodeId, u64, u64)>,
    /// First block height whose reconfiguration is authorized by execution
    /// rather than by an operator: from here a `Reconfig` carries no operator
    /// signature, evidence or jail record, and may admit new members. The host
    /// checks that it names the set its own execution derived; the core checks
    /// only the shape. `None` keeps operator authorization at every height.
    pub(crate) execution_reconfig_from: Option<u64>,
}

impl ConsensusCore {
    /// Build a core with an injected signer for the chain whose genesis hash is
    /// `chain`. Starts in round 1 with the genesis QC as `high_qc`. Call
    /// [`ConsensusCore::start`] to actually enter round 1.
    ///
    /// Equivalent to [`ConsensusCore::with_signer_restored`] with no restored
    /// safety state (fresh `SafetyRules::default()`).
    pub fn with_signer(
        chain: Hash,
        epoch: u64,
        vset: ValidatorSet,
        base_timer: u64,
        signer: Box<dyn Signer>,
        operator_pk: Vec<u8>,
    ) -> Self {
        Self::with_signer_restored(chain, epoch, vset, base_timer, signer, None, operator_pk)
    }

    /// Build a core with an injected signer, optionally restoring the
    /// safety-critical watermarks from a crash-recovered snapshot.
    ///
    /// `restored = Some((last_voted_round, preferred_round))` initializes
    /// [`SafetyRules`] to those persisted values (so a node rebuilt after a
    /// crash refuses to double-vote or break a lock it established before
    /// crashing); `None` starts fresh. The driver injects the restored pair
    /// only when the loaded snapshot's epoch matches this core's `epoch`.
    ///
    /// The validator set must give every member a BLS key with a valid proof of
    /// possession, and a member's injected vote key must be its registered key;
    /// otherwise the core follows the chain but never signs
    /// ([`signing_blocked`](Self::signing_blocked)).
    pub fn with_signer_restored(
        chain: Hash,
        epoch: u64,
        vset: ValidatorSet,
        base_timer: u64,
        signer: Box<dyn Signer>,
        restored: Option<(Round, Round)>,
        operator_pk: Vec<u8>,
    ) -> Self {
        let me = signer.node_id();
        let safety = restored
            .map(|(last_voted_round, preferred_round)| SafetyRules {
                last_voted_round,
                preferred_round,
            })
            .unwrap_or_default();
        let signing_blocked = signing_blocked_for(&vset, me, signer.as_ref());
        Self {
            me,
            epoch,
            vset,
            round: Round(1),
            high_qc: QuorumCert::genesis(),
            high_tc: None,
            safety,
            tree: BlockTree::new(),
            chain_anchor: ChainAnchorV2::default(),
            pacemaker: Pacemaker::new(base_timer),
            signer,
            votes: BTreeMap::new(),
            qc_formed: BTreeMap::new(),
            timeouts: BTreeMap::new(),
            tc_formed: BTreeMap::new(),
            stale_answered: std::collections::BTreeSet::new(),
            stuck_in_round: false,
            proposal_seen: Round(0),
            silent_counted: Round(0),
            pending_reconfig: None,
            epoch_ending_round: None,
            voted: BTreeMap::new(),
            operator_set: OperatorSet::single(operator_pk),
            chain,
            signing_blocked,
            lock_qc: QuorumCert::genesis(),
            lock_block: None,
            verified_qcs: std::collections::VecDeque::new(),
            jailed: BTreeMap::new(),
            consumed_evidence: BTreeSet::new(),
            leader_mode: LeaderSchedule::default(),
            execution_reconfig_from: None,
        }
    }

    /// Sets the chain-constant operator authority.
    ///
    /// The host uses this when genesis configures multiple keys or a threshold
    /// above one. The setting does not modify safety, wire, QC, or TC state.
    pub fn with_operator_set(mut self, operator_set: OperatorSet) -> Self {
        self.operator_set = operator_set;
        self
    }

    /// Install the predecessor used by the first block of this core's epoch.
    pub fn with_chain_anchor(mut self, chain_anchor: ChainAnchorV2) -> Self {
        self.chain_anchor = chain_anchor;
        self
    }
    /// Restore the smallest certified frontier needed to resume safely after a
    /// process restart. The durable commit certificate proves both the committed
    /// tip and its certified child; the latter is the only safe high-QC parent
    /// after restored locking watermarks have moved beyond genesis.
    pub fn restore_committed_tip(&mut self, cert: &CommitCert) -> Result<(), &'static str> {
        if cert.block.epoch != self.epoch || cert.child.epoch != self.epoch {
            return Err("durable tip epoch does not match the active core");
        }
        if cert.block.header_version != BLOCK_HEADER_VERSION_V2 {
            return Err("durable tip uses an unsupported block header");
        }
        if self.chain_anchor != ChainAnchorV2::from_block(&cert.block) {
            return Err("durable tip does not match the recovered chain anchor");
        }
        if !crate::verify_commit_cert(&self.chain, cert, &self.vset) {
            return Err("durable tip commit certificate is invalid");
        }
        if validate_block_header_v2(&cert.child, ChainAnchorV2::from_block(&cert.block), None)
            .is_err()
        {
            return Err("durable tip child header is invalid");
        }
        let next_round = self
            .safety
            .last_voted_round
            .0
            .max(cert.commit_qc.round.0)
            .checked_add(1)
            .ok_or("durable tip recovery round overflow")?;

        self.tree.insert(cert.block.clone());
        let marked = self.tree.commit(cert.block.id());
        if marked.len() != 1 || marked[0].id() != cert.block.id() {
            return Err("durable tip recovery requires a fresh block tree");
        }
        self.tree.insert(cert.child.clone());
        if cert.commit_qc.round >= self.high_qc.round {
            self.high_qc = cert.commit_qc.clone();
        }
        // The verified commit QC also carries the lock when it is at or above
        // the restored lock round, as any verified QC does in `process_qc`.
        if cert.commit_qc.round > self.lock_qc.round
            && cert.commit_qc.round >= self.safety.preferred_round
        {
            self.safety.observe_qc_round(cert.commit_qc.round);
            self.lock_qc = cert.commit_qc.clone();
            self.lock_block = Some(cert.child.clone());
        }
        if self.round.0 < next_round {
            self.round = Round(next_round);
        }
        Ok(())
    }

    /// Current epoch boundary/recovery anchor.
    pub fn chain_anchor(&self) -> ChainAnchorV2 {
        self.chain_anchor
    }

    /// The genesis hash this core binds into every signature.
    pub fn chain(&self) -> Hash {
        self.chain
    }

    /// Why this core does not sign, if it does not.
    pub fn signing_blocked(&self) -> Option<SigningBlocked> {
        self.signing_blocked
    }

    /// Whether the core holds a lock round (restored with its watermarks)
    /// without the certificate of that round. Until
    /// [`restore_lock`](Self::restore_lock) succeeds, or a verified QC at or
    /// above the lock round arrives, the core emits no vote, timeout or
    /// proposal and no `Command::Persist`.
    pub fn lock_certificate_missing(&self) -> bool {
        self.lock_qc.round < self.safety.preferred_round
    }

    /// Take a snapshot of the safety-critical state for durable persistence.
    /// Reads only the public watermark fields of [`SafetyRules`]; `azbft-safety`
    /// logic is untouched. Used by the `handle()` wrapper to detect a change
    /// (and prepend [`Command::Persist`](crate::command::Command::Persist)) and
    /// by the driver to serialize what to fsync.
    pub(crate) fn safety_snapshot(&self) -> SafetySnapshot {
        SafetySnapshot {
            epoch: self.epoch,
            last_voted_round: self.safety.last_voted_round,
            preferred_round: self.safety.preferred_round,
            lock_qc: self.lock_qc.clone(),
            lock_block: self.lock_block.clone(),
        }
    }

    /// Restore a block above the durable tip that a previous run held in its
    /// block tree and wrote to durable storage (the host keeps every block it
    /// votes for, with its uncommitted ancestors, until it is committed).
    ///
    /// Call after [`restore_committed_tip`](Self::restore_committed_tip) and
    /// before [`restore_lock`](Self::restore_lock), parents before children.
    /// The block must belong to this epoch, extend a block already in the tree
    /// (or the epoch's genesis QC), carry a header valid for that parent, and a
    /// parent QC that verifies against this epoch's validator set. Nothing else
    /// changes: watermarks, `high_qc` and the round are left to `restore_lock`.
    ///
    /// Restoring these blocks is what lets a validator build on, and serve to
    /// peers, the block its persisted lock certifies when no peer still holds
    /// it in memory, for example after every validator restarted.
    pub fn restore_uncommitted_block(&mut self, block: &Block) -> Result<(), &'static str> {
        if block.epoch != self.epoch {
            return Err("restored block is not in the active epoch");
        }
        if self.tree.get(&block.id()).is_some() {
            return Ok(());
        }
        let parent = if block.parent_qc.round.0 == 0 {
            Some(self.chain_anchor)
        } else {
            self.tree
                .get(&block.parent_qc.block_id)
                .map(ChainAnchorV2::from_block)
        };
        let Some(parent) = parent else {
            return Err("restored block extends an unknown parent");
        };
        if validate_block_header_v2(block, parent, None).is_err() {
            return Err("restored block header is invalid");
        }
        let parent_qc_ok = if block.parent_qc.round.0 == 0 {
            block.parent_qc == QuorumCert::genesis()
        } else {
            self.qc_verified(&block.parent_qc)
        };
        if !parent_qc_ok {
            return Err("restored block parent certificate does not verify");
        }
        self.tree.insert(block.clone());
        Ok(())
    }

    /// Restore the persisted lock certificate (and its block) after a restart.
    ///
    /// Call after [`restore_committed_tip`](Self::restore_committed_tip) and any
    /// [`restore_uncommitted_block`](Self::restore_uncommitted_block), with the
    /// `lock_qc`/`lock_block` of the same snapshot whose watermarks were passed
    /// to [`with_signer_restored`](Self::with_signer_restored). The QC must be
    /// at the restored lock round (every persisted snapshot carries the
    /// certificate of its lock round) and verify; it becomes `high_qc` when
    /// higher, and the round moves past it. The block is taken from `block` or,
    /// when absent, from the restored tree. It is installed when it is the
    /// block the QC certifies and its parent is in the tree (or it extends the
    /// epoch's genesis QC); otherwise only the certificate is restored and the
    /// block is recovered from peers. A certificate below the lock round, or
    /// the genesis QC, restores nothing: it is accepted only when the core
    /// already holds a certificate at its lock round (from the durable tip),
    /// and refused otherwise.
    pub fn restore_lock(
        &mut self,
        qc: &QuorumCert,
        block: Option<&Block>,
    ) -> Result<(), &'static str> {
        if qc.round > self.safety.preferred_round {
            return Err("lock certificate is above the restored lock");
        }
        if qc.round < self.safety.preferred_round || qc.round.0 == 0 {
            // Nothing to restore: fine only when the core already holds a
            // certificate at its lock round (a durable tip at or above it).
            if !self.lock_certificate_missing() {
                return Ok(());
            }
            return Err(if qc.round.0 == 0 {
                "lock certificate is missing for a non-zero lock"
            } else {
                "lock certificate is below the restored lock"
            });
        }
        if !self.qc_verified(qc) {
            return Err("lock certificate does not verify");
        }
        if qc.round > self.high_qc.round {
            self.high_qc = qc.clone();
        }
        let next = qc.round.0.checked_add(1).ok_or("lock round overflow")?;
        if self.round.0 < next {
            self.round = Round(next);
        }
        self.lock_qc = qc.clone();
        let from_tree = self.tree.get(&qc.block_id).cloned();
        let Some(block) = block.or(from_tree.as_ref()) else {
            return Ok(());
        };
        if block.id() != qc.block_id || block.epoch != self.epoch || block.round != qc.round {
            return Err("lock block is not the certified block");
        }
        if from_tree.is_none() {
            let parent = if block.parent_qc.round.0 == 0 {
                Some(self.chain_anchor)
            } else {
                self.tree
                    .get(&block.parent_qc.block_id)
                    .map(ChainAnchorV2::from_block)
            };
            let Some(parent) = parent else {
                return Ok(());
            };
            if validate_block_header_v2(block, parent, None).is_err() {
                return Err("lock block header is invalid");
            }
            self.tree.insert(block.clone());
        }
        self.lock_block = Some(block.clone());
        Ok(())
    }

    // ---- test / inspection accessors ----

    /// Current round.
    pub fn round(&self) -> Round {
        self.round
    }

    /// Current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Highest verified QC.
    pub fn high_qc(&self) -> &QuorumCert {
        &self.high_qc
    }

    /// This node's id.
    pub fn me(&self) -> NodeId {
        self.me
    }

    /// Insert a block straight into the tree (test hook so a collector node
    /// can know the block its incoming votes certify without first replaying
    /// the proposal).
    pub fn tree_insert_for_test(&mut self, b: Block) {
        self.tree.insert(b);
    }

    /// Returns the block certified by the current high QC when it is present.
    pub fn high_qc_block(&self) -> Option<Block> {
        self.tree.get(&self.high_qc.block_id).cloned()
    }

    /// Whether the current epoch's in-memory block tree contains `id`.
    ///
    /// This is deliberately a read-only driver boundary. A live proposal whose
    /// non-genesis parent is absent must not enter the core: `process_qc` can
    /// otherwise advance on the certified fragment and later derive a commit
    /// from a second, disconnected fragment. Sync application remains the one
    /// path allowed to populate a missing contiguous history in bulk.
    pub fn contains_block(&self, id: &Hash) -> bool {
        self.tree.get(id).is_some()
    }

    /// Returns the validator set active in this epoch.
    pub fn vset(&self) -> &ValidatorSet {
        &self.vset
    }

    /// The **base-schedule** leader for `round` under this core's configured mode,
    /// without the skip-absent adjustment. Under a skip-absent schedule the real
    /// leader also depends on the proposal's ancestry: consensus checks use
    /// [`leader_after_parent`](Self::leader_after_parent),
    /// [`proposal_leader`](Self::proposal_leader) or
    /// [`current_leader`](Self::current_leader). For the base schedules all of them
    /// equal this.
    pub fn leader(&self, round: Round) -> NodeId {
        self.vset.leader_with_mode(round, self.leader_mode)
    }

    /// The leader of `round` for a proposal extending the block certified by
    /// `parent_qc` (blockchain#95). Its liveness QC is the QC that parent block
    /// carries. `None` only under a skip-absent schedule when that parent block is
    /// not in the tree: the leader cannot be known, so nothing is proposed, voted
    /// or accepted for it until the block arrives.
    pub fn leader_after_parent(&self, round: Round, parent_qc: &QuorumCert) -> Option<NodeId> {
        if !self.leader_mode.skips_absent() || parent_qc.round.0 == 0 {
            return Some(self.leader(round));
        }
        let parent = self.tree.get(&parent_qc.block_id)?;
        Some(self.vset.leader_after(
            round,
            self.leader_mode,
            Some(&parent.parent_qc),
            Some(parent.author),
        ))
    }

    /// The leader that must have authored proposal block `b`.
    pub fn proposal_leader(&self, b: &Block) -> Option<NodeId> {
        self.leader_after_parent(b.round, &b.parent_qc)
    }

    /// The leader of the current round if this node proposed now, extending `high_qc`.
    pub fn current_leader(&self) -> Option<NodeId> {
        self.leader_after_parent(self.round, &self.high_qc)
    }

    /// Best-effort leaders of the next `count` rounds from the current one, for
    /// forwarding transactions ahead of time. Each assumes the round extends the
    /// current `high_qc`; a later certificate can change them.
    pub fn upcoming_leaders(&self, count: usize) -> Vec<NodeId> {
        (0..count as u64)
            .map(|k| {
                let r = Round(self.round.0 + k);
                self.leader_after_parent(r, &self.high_qc)
                    .unwrap_or_else(|| self.leader(r))
            })
            .collect()
    }

    /// Hand reconfiguration authority to execution from block `height` on.
    /// A chain constant once known; the host re-applies it on every epoch roll.
    pub fn set_execution_reconfig_from(&mut self, height: u64) {
        self.execution_reconfig_from = Some(height);
    }

    /// The height set by [`set_execution_reconfig_from`](Self::set_execution_reconfig_from).
    pub fn execution_reconfig_from(&self) -> Option<u64> {
        self.execution_reconfig_from
    }

    /// The certified transition this epoch is retrying until it commits, if any.
    pub fn locked_reconfig(&self) -> Option<&Reconfig> {
        self.epoch_ending_round.and(self.pending_reconfig.as_ref())
    }

    /// set the leader-selection mode (a chain constant). Called at construction and
    /// re-applied on every epoch roll from the same config, so the mode never drifts.
    pub fn set_leader_mode(&mut self, mode: LeaderSchedule) {
        self.leader_mode = mode;
    }

    /// the current leader-selection mode (driver roll-carry / forwarding).
    pub fn leader_mode(&self) -> LeaderSchedule {
        self.leader_mode
    }

    /// Returns the current temporary-removal map.
    pub fn jailed(&self) -> &BTreeMap<NodeId, u64> {
        &self.jailed
    }

    /// Returns whether `id` is temporarily removed.
    pub fn is_jailed(&self, id: &NodeId) -> bool {
        self.jailed.contains_key(id)
    }

    /// Returns the first epoch in which `id` may return.
    pub fn jailed_until(&self, id: &NodeId) -> Option<u64> {
        self.jailed.get(id).copied()
    }

    /// Restores the temporary-removal map during an epoch transition.
    ///
    /// The complete map is carried forward; entries are removed only when an
    /// authorized return reconfiguration commits.
    pub fn restore_jailed(&mut self, jailed: std::collections::BTreeMap<NodeId, u64>) {
        self.jailed = jailed;
    }

    /// Consumed-evidence replay protection: read-only view of the consumed-evidence ledger (tests / driver
    /// durability). See the `consumed_evidence` field.
    pub fn consumed_evidence(&self) -> &BTreeSet<(NodeId, u64, u64)> {
        &self.consumed_evidence
    }

    /// Consumed-evidence replay protection: merge a consumed-evidence set into this core's ledger
    /// (epoch-roll carry / restart load / checkpoint-adopt reconstruct / catch-up).
    /// **Union** (insert-only): unlike `restore_jailed` (which replaces), this never
    /// drops an already-consumed act — re-applying the same or overlapping set is
    /// idempotent, matching the monotonic ledger.
    pub fn restore_consumed(&mut self, consumed: BTreeSet<(NodeId, u64, u64)>) {
        self.consumed_evidence.extend(consumed);
    }
}

/// Whether a core over `vset` may sign with `signer`.
fn signing_blocked_for(
    vset: &ValidatorSet,
    me: NodeId,
    signer: &dyn Signer,
) -> Option<SigningBlocked> {
    if !azbft_crypto::aggregator::verify_vset_pops(vset) {
        return Some(SigningBlocked::ValidatorSetWithoutValidPops);
    }
    match vset.bls_pubkey_of(&me) {
        Some(registered) if registered != signer.bls_public_key().as_slice() => {
            Some(SigningBlocked::VoteKeyMismatch)
        }
        _ => None,
    }
}
