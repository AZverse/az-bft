//! Consensus state machine state + the `Signer` injection point.
//!
//! `ConsensusCore` is the sans-IO core of the two-chain BFT protocol with
//! MonadBFT's tail-fork resistance (tips, re-proposals and no-endorsement
//! certificates).
//! It owns no clocks, no sockets, no threads: every effect leaves as a
//! [`Command`](crate::command::Command), every input arrives as an
//! [`Event`](crate::event::Event). The only injected capability is signing,
//! behind the [`Signer`] trait — and even that is deterministic (a signature
//! is a pure function of key + message), so the whole `handle` path stays a
//! pure `Event -> Vec<Command>` transition.

use crate::command::SafetySnapshot;
use crate::event::LogicalTime;
use crate::{
    blocktree::{BlockTree, PendingClass, TreeLimits},
    pacemaker::Pacemaker,
    reconfig::ReconfigAuthority,
};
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

/// One collected timeout: its signature, signed statement and the extension
/// backing it.
#[derive(Clone, Debug)]
pub(crate) struct CollectedTimeout {
    pub(crate) sig: CollectedSig,
    pub(crate) info: TimeoutInfo,
    pub(crate) high_extend: HighExtend,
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
/// Bound on remembered verified tip encodings (verification cache).
pub(crate) const VERIFIED_TIP_CACHE: usize = 16;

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
    /// Highest QC this node has verified — drives proposal `parent_qc`, and is
    /// reported in timeouts when no higher tip is held.
    pub(crate) high_qc: QuorumCert,
    /// The block `high_qc` certifies, when known. Persisted with it.
    pub(crate) high_qc_block: Option<Block>,
    /// The tip this node last voted for, kept while its round is above
    /// `high_qc.round`. Reported in timeouts instead of `high_qc`.
    pub(crate) high_tip: Option<Tip>,
    /// Highest TC formed/seen — lets the next leader justify a round jump.
    pub(crate) high_tc: Option<TimeoutCert>,
    /// The voting watermarks (one vote per round, no-endorsements, proposals).
    pub(crate) safety: SafetyRules,
    /// The rank a restored safety snapshot reported. Until the core again holds
    /// certificates of at least this rank it emits no signed output.
    pub(crate) required_rank: Rank,
    /// The round and block of this node's last vote (in memory only).
    pub(crate) voted_in_round: Option<(Round, Hash)>,
    /// No-endorsements collected by this node as leader: `(round, statement)`.
    pub(crate) no_endorsements: BTreeMap<(Round, NoEndorsement), VoteSet>,
    /// The NEC this node formed as leader of its current round, if any.
    pub(crate) nec: Option<NoEndorsementCert>,
    /// The last round this node asked for no-endorsements in.
    pub(crate) last_recovery_round: Round,
    /// The `(round, parent)` this node last requested a payload for.
    pub(crate) payload_requested: Option<(Round, Hash)>,
    /// Votes this node cast below its monitored two-chain lock (a monitor,
    /// see [`SafetyRules::preferred_round`]).
    pub(crate) votes_below_lock: u64,
    /// The wall clock of the transition being handled: the logical time the
    /// host passed to the latest [`handle`](Self::handle) call. `None` before
    /// the first. Read only by the leader's re-proposal decision.
    pub(crate) clock_ms: Option<LogicalTime>,
    /// Blocks whose payload the host holds: delivered through the proposal
    /// path (which the host enters only with the payload), committed or
    /// synchronized, restored, or announced with `Event::PayloadAvailable`. A
    /// leader re-proposes only a tip in this set.
    pub(crate) available: BTreeSet<Hash>,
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
    /// The highest future round whose timeouts this node echoed (in memory
    /// only; see `on_remote_timeout`). An echo for a round this node had
    /// already voted or timed out in before a restart does not move its vote
    /// watermark, so this, not the watermark, keeps it to one echo per round:
    /// two validators below that round never echo each other's echoes in a
    /// loop.
    pub(crate) timeout_relayed: Round,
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
    /// The latest round in which the locked transition obtained a QC: set in
    /// `process_qc` when a verified QC certifies a known reconfiguration block
    /// (to the QC's round, which is above the block's own round when it was
    /// re-proposed). Read by the epoch-ending vote gate, which permits a block
    /// of the next round (the adjacent child) and otherwise only an exact retry
    /// of `pending_reconfig`.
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
    /// sibling `votes`/`qc_formed` maps: only rounds from
    /// `collection_floor` up are kept (pruned as the round advances).
    /// The flag records whether that vote's signature has been verified; an
    /// unverified record is checked before it is ever used as evidence.
    pub(crate) voted: BTreeMap<(Round, NodeId), (Signed<Vote>, bool)>,
    /// `(round, voter)` pairs whose equivocation this node has reported. A
    /// reported voter's further conflicting votes in that round are dropped.
    pub(crate) equivocated: std::collections::BTreeSet<(Round, NodeId)>,
    /// Operator authority carried unchanged across epoch transitions.
    /// A single-key set uses the raw signature encoding; a host can provide an
    /// M-of-N set with [`ConsensusCore::with_operator_set`].
    pub(crate) operator_set: OperatorSet,
    /// The chain's genesis hash, bound into every vote, timeout, proposal and
    /// reconfiguration signature so none is valid on another chain.
    pub(crate) chain: Hash,
    /// Set when this core must not sign (see [`SigningBlocked`]).
    pub(crate) signing_blocked: Option<SigningBlocked>,
    /// Recently verified QC encodings (`blake3(borsh(qc))`), oldest first, so
    /// the same certificate carried by many timeouts is verified once.
    pub(crate) verified_qcs: std::collections::VecDeque<Hash>,
    /// Recently verified tip encodings, oldest first.
    pub(crate) verified_tips: std::collections::VecDeque<Hash>,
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
    /// Read only under the operator authority.
    pub(crate) execution_reconfig_from: Option<u64>,
    /// The fill path's last emitted step, so each step is emitted once.
    pub(crate) last_fill: Option<crate::pending::FillOutcome>,
    /// Blocks above the committed root the fill path fetches before handing
    /// over to committed synchronization.
    pub(crate) live_fill_limit: u64,
    /// Set when a certified block failed validation; the core then handles no
    /// further event.
    pub(crate) halted: Option<Box<crate::command::SafetyHalt>>,
    /// Certified blocks connected over a failed local-state check.
    pub(crate) local_check_overrides: u64,
    /// Who authorizes a change of the validator set.
    pub(crate) reconfig_authority: ReconfigAuthority,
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
    /// safety-critical state from a crash-recovered snapshot.
    ///
    /// `restored = Some(snapshot)` installs its watermarks (`last_voted_round`,
    /// `last_proposed_round`, `no_endorse`), so a node rebuilt after a crash
    /// does not vote, propose or send a no-endorsement twice in a round, and
    /// records the rank the snapshot reported. The snapshot's certificates are
    /// installed by [`restore_safety_certificates`](Self::restore_safety_certificates)
    /// once the block tree is restored; until the core holds certificates of at
    /// least the recorded rank it emits no vote, timeout, proposal,
    /// no-endorsement or `Persist` ([`certificates_missing`](Self::certificates_missing)).
    /// `None` starts fresh. The driver passes the snapshot only when its epoch
    /// matches this core's `epoch`.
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
        restored: Option<&SafetySnapshot>,
        operator_pk: Vec<u8>,
    ) -> Self {
        let me = signer.node_id();
        let safety = restored
            .map(|snapshot| SafetyRules {
                last_voted_round: snapshot.last_voted_round,
                last_proposed_round: snapshot.last_proposed_round,
                no_endorse: snapshot.no_endorse,
                preferred_round: Round(0),
            })
            .unwrap_or_default();
        let required_rank = restored.map_or(Rank::Qc(Round(0)), SafetySnapshot::rank);
        let signing_blocked = signing_blocked_for(&vset, me, signer.as_ref());
        let mut tree = BlockTree::new();
        tree.set_limits(TreeLimits {
            max_uncertified: vset.len().saturating_mul(2).max(1),
            ..TreeLimits::default()
        });
        Self {
            me,
            epoch,
            vset,
            round: Round(1),
            high_qc: QuorumCert::genesis(),
            high_qc_block: None,
            high_tip: None,
            high_tc: None,
            safety,
            required_rank,
            voted_in_round: None,
            no_endorsements: BTreeMap::new(),
            nec: None,
            last_recovery_round: Round(0),
            payload_requested: None,
            votes_below_lock: 0,
            clock_ms: None,
            available: BTreeSet::new(),
            tree,
            chain_anchor: ChainAnchorV2::default(),
            pacemaker: Pacemaker::new(base_timer),
            signer,
            votes: BTreeMap::new(),
            qc_formed: BTreeMap::new(),
            timeouts: BTreeMap::new(),
            tc_formed: BTreeMap::new(),
            stale_answered: std::collections::BTreeSet::new(),
            equivocated: std::collections::BTreeSet::new(),
            stuck_in_round: false,
            timeout_relayed: Round(0),
            proposal_seen: Round(0),
            silent_counted: Round(0),
            pending_reconfig: None,
            epoch_ending_round: None,
            voted: BTreeMap::new(),
            operator_set: OperatorSet::single(operator_pk),
            chain,
            signing_blocked,
            verified_qcs: std::collections::VecDeque::new(),
            verified_tips: std::collections::VecDeque::new(),
            jailed: BTreeMap::new(),
            consumed_evidence: BTreeSet::new(),
            leader_mode: LeaderSchedule::default(),
            execution_reconfig_from: None,
            last_fill: None,
            live_fill_limit: crate::blocktree::LIVE_FILL_LIMIT,
            halted: None,
            local_check_overrides: 0,
            reconfig_authority: ReconfigAuthority::default(),
        }
    }

    /// Sets who authorizes a change of the validator set (a chain constant).
    /// The default is [`ReconfigAuthority::ExecutionDerived`]; the operator
    /// keys passed to the constructor are used only under the operator
    /// authority (`operator-reconfig` feature).
    pub fn with_reconfig_authority(mut self, authority: ReconfigAuthority) -> Self {
        self.reconfig_authority = authority;
        self
    }

    /// Who authorizes a change of the validator set.
    pub fn reconfig_authority(&self) -> ReconfigAuthority {
        self.reconfig_authority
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
    /// tip and its certified child, whose QC becomes `high_qc` when higher.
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
            .max(self.safety.last_proposed_round.0)
            .max(cert.commit_qc.round.0)
            .checked_add(1)
            .ok_or("durable tip recovery round overflow")?;

        if !self.tree.set_root(cert.block.clone()) {
            return Err("durable tip recovery requires a fresh block tree");
        }
        self.available.insert(cert.block.id());
        self.available.insert(cert.child.id());
        self.tree.insert_connected(cert.child.clone(), true);
        if cert.commit_qc.round >= self.high_qc.round {
            self.high_qc = cert.commit_qc.clone();
            self.high_qc_block = Some(cert.child.clone());
        }
        self.safety.observe_certified(&cert.child);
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

    /// Whether the core was restored from a snapshot reporting a higher rank
    /// than the certificates it now holds. Until
    /// [`restore_safety_certificates`](Self::restore_safety_certificates)
    /// succeeds, or verified certificates of at least that rank arrive, the
    /// core emits no vote, timeout, proposal, no-endorsement or
    /// `Command::Persist`: a timeout would report a lower rank than this
    /// validator reported before the restart, and a snapshot would persist it.
    pub fn certificates_missing(&self) -> bool {
        self.local_rank() < self.required_rank
    }

    /// The highest extension this node reports in a timeout: its high tip when
    /// it holds one, otherwise its high QC.
    pub fn high_extend(&self) -> HighExtend {
        match &self.high_tip {
            Some(tip) => HighExtend::Tip(Box::new(tip.clone())),
            None => HighExtend::Qc(self.high_qc.clone()),
        }
    }

    /// The rank of [`high_extend`](Self::high_extend).
    pub fn local_rank(&self) -> Rank {
        match &self.high_tip {
            Some(tip) => tip.rank(),
            None => Rank::Qc(self.high_qc.round),
        }
    }

    /// The tip this node last voted for, while above its high QC.
    pub fn high_tip(&self) -> Option<&Tip> {
        self.high_tip.as_ref()
    }

    /// The voting watermarks.
    pub fn safety_rules(&self) -> &SafetyRules {
        &self.safety
    }

    /// How many votes this node cast below its monitored two-chain lock. The
    /// lock gates nothing; a vote below it is not unsafe, but its count is a
    /// monitor of the claim that the rule set implies the lock in practice.
    pub fn votes_below_lock(&self) -> u64 {
        self.votes_below_lock
    }

    /// Take a snapshot of the safety-critical state for durable persistence.
    /// Used by the `handle()` wrapper to detect a change (and prepend
    /// [`Command::Persist`](crate::command::Command::Persist)) and by the
    /// driver to serialize what to fsync.
    pub fn safety_snapshot(&self) -> SafetySnapshot {
        SafetySnapshot {
            epoch: self.epoch,
            last_voted_round: self.safety.last_voted_round,
            last_proposed_round: self.safety.last_proposed_round,
            no_endorse: self.safety.no_endorse,
            high_qc: self.high_qc.clone(),
            high_qc_block: self.high_qc_block.clone(),
            high_tip: self.high_tip.clone(),
        }
    }

    /// Restore a block above the durable tip that a previous run held in its
    /// block tree and wrote to durable storage (the host keeps every block it
    /// votes for, with its uncommitted ancestors, until it is committed).
    ///
    /// Call after [`restore_committed_tip`](Self::restore_committed_tip) and
    /// before [`restore_safety_certificates`](Self::restore_safety_certificates),
    /// parents before children.
    /// The block must belong to this epoch, extend a block already in the tree
    /// (or the epoch's genesis QC), carry a header valid for that parent, and a
    /// parent QC that verifies against this epoch's validator set. Nothing else
    /// changes: watermarks, `high_qc` and the round are left to
    /// `restore_safety_certificates`.
    ///
    /// Restoring these blocks is what lets a validator build on, re-propose,
    /// and serve to peers, the blocks its persisted high QC and tip refer to
    /// when no peer still holds them in memory, for example after every
    /// validator restarted.
    pub fn restore_uncommitted_block(&mut self, block: &Block) -> Result<(), &'static str> {
        if block.epoch != self.epoch {
            return Err("restored block is not in the active epoch");
        }
        if self.tree.get(&block.id()).is_some() {
            return Ok(());
        }
        if !self.tree.may_extend_root(block) {
            return Err("restored block does not extend the durable tip");
        }
        if self.parent_anchor(block).is_none() {
            return Err("restored block extends an unknown parent");
        }
        // The same connect checks as every other path to "connected". This
        // node voted for the block, so a check of local state or configuration
        // that fails now (state it had then, not yet restored) does not refuse
        // it; a chain-determined failure does.
        match self.connect_check(block, true) {
            Ok(()) => {}
            Err(reason) if !reason.chain_determined() => {}
            Err(crate::command::ConnectFault::Header(_)) => {
                return Err("restored block header is invalid");
            }
            Err(crate::command::ConnectFault::ParentCertificate) => {
                return Err("restored block parent certificate does not verify");
            }
            Err(_) => return Err("restored block fails the connect checks"),
        }
        self.tree.mark_certified(&block.parent_qc.block_id);
        self.tree.insert_connected(block.clone(), false);
        self.available.insert(block.id());
        Ok(())
    }

    /// Restore the persisted high QC (and its block) and high tip after a
    /// restart.
    ///
    /// Call after [`restore_committed_tip`](Self::restore_committed_tip) and any
    /// [`restore_uncommitted_block`](Self::restore_uncommitted_block), with the
    /// `high_qc`, `high_qc_block` and `high_tip` of the same snapshot passed to
    /// [`with_signer_restored`](Self::with_signer_restored). The QC must verify
    /// (or be the genesis QC); it becomes `high_qc` when at least as high, and
    /// the round moves past it. Its block is taken from `high_qc_block` or the
    /// restored tree and installed when its parent is known; otherwise it is
    /// recovered from peers. The tip must be of this epoch and verify; it is
    /// kept while its round is above `high_qc`. Fails when a certificate does
    /// not verify or the restored rank is below the snapshot's rank, which
    /// leaves [`certificates_missing`](Self::certificates_missing) set: the host
    /// must then stop.
    pub fn restore_safety_certificates(
        &mut self,
        high_qc: &QuorumCert,
        high_qc_block: Option<&Block>,
        high_tip: Option<&Tip>,
    ) -> Result<(), &'static str> {
        if high_qc.round.0 == 0 {
            if *high_qc != QuorumCert::genesis() {
                return Err("restored round-0 certificate is not the genesis QC");
            }
        } else if !self.qc_verified(high_qc) {
            return Err("restored high QC does not verify");
        }
        if high_qc.round >= self.high_qc.round {
            self.high_qc = high_qc.clone();
            let from_tree = self.tree.get(&high_qc.block_id).cloned();
            match high_qc_block.or(from_tree.as_ref()) {
                Some(block) if high_qc.round.0 != 0 => {
                    if block.id() != high_qc.block_id
                        || block.epoch != self.epoch
                        || block.round > high_qc.round
                    {
                        return Err("restored high-QC block is not the certified block");
                    }
                    if from_tree.is_none() {
                        if let Some(parent) = self.parent_anchor(block) {
                            if validate_block_header_v2(block, parent, None).is_err() {
                                return Err("restored high-QC block header is invalid");
                            }
                            self.tree.insert_connected(block.clone(), true);
                        } else if self.tree.may_extend_root(block) {
                            // Its ancestry is fetched by the fill path.
                            let _ = self.tree.insert_pending(
                                block.clone(),
                                PendingClass::Certified,
                                Round(0),
                                None,
                            );
                        }
                    }
                    self.high_qc_block = Some(block.clone());
                }
                _ => self.high_qc_block = None,
            }
            let next = high_qc.round.0.checked_add(1).ok_or("round overflow")?;
            if self.round.0 < next {
                self.round = Round(next);
            }
        }
        if let Some(tip) = high_tip {
            if tip.block.epoch != self.epoch {
                return Err("restored tip is not in the active epoch");
            }
            if !self.tip_verified(tip) {
                return Err("restored tip does not verify");
            }
            if tip.block.round > self.high_qc.round
                && self.high_tip.as_ref().is_none_or(|t| tip.rank() > t.rank())
            {
                self.high_tip = Some(tip.clone());
            }
        }
        if self.certificates_missing() {
            return Err("restored certificates are below the persisted rank");
        }
        Ok(())
    }

    /// The anchor of `block`'s parent: the epoch's chain anchor for a block on
    /// the genesis QC while the epoch has committed nothing, otherwise the
    /// parent block when it is connected.
    pub(crate) fn parent_anchor(&self, block: &Block) -> Option<ChainAnchorV2> {
        if block.parent_qc.round.0 == 0 {
            self.tree.root().is_none().then_some(self.chain_anchor)
        } else {
            self.tree
                .get(&block.parent_qc.block_id)
                .map(ChainAnchorV2::from_block)
        }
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
    /// The block is inserted as connected whatever its parent; only tests
    /// call this.
    pub fn tree_insert_for_test(&mut self, b: Block) {
        self.tree.insert_connected(b, false);
    }

    /// Returns the block certified by the current high QC when it is
    /// connected.
    pub fn high_qc_block(&self) -> Option<Block> {
        self.tree.get(&self.high_qc.block_id).cloned()
    }

    /// Whether the host holds the payload of block `id`, as far as this core
    /// knows (see `Event::PayloadAvailable`).
    pub fn payload_available(&self, id: &Hash) -> bool {
        self.available.contains(id)
    }

    /// Whether `id` is connected: the committed root, or a block whose every
    /// ancestor up to the root is held and validated. A pending block (see
    /// [`block_state`](Self::block_state)) is not; nothing votes, proposes on
    /// or commits it until it connects.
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

    /// The leader that must have authored block `b` (the leader of its own
    /// round after its parent).
    pub fn proposal_leader(&self, b: &Block) -> Option<NodeId> {
        self.leader_after_parent(b.round, &b.parent_qc)
    }

    /// The leader that must have signed `proposal`: the leader of the proposal
    /// round after the proposed block's parent. For a fresh proposal this is
    /// the block's author; a re-proposal is signed by the leader of the round it
    /// re-proposes in.
    pub fn proposal_signer(&self, proposal: &Proposal) -> Option<NodeId> {
        self.leader_after_parent(proposal.round, &proposal.tip.block.parent_qc)
    }

    /// The leader of the current round: the leader of a proposal extending
    /// [`round_parent`](Self::round_parent) of the current round.
    pub fn current_leader(&self) -> Option<NodeId> {
        self.leader_after_parent(self.round, &self.round_parent(self.round))
    }

    /// The timeout certificate that justifies proposals in round `r`: the
    /// highest TC when it is for `r - 1` and `r` does not follow `high_qc`.
    pub fn round_tc(&self, r: Round) -> Option<&TimeoutCert> {
        if self.high_qc.round.0.checked_add(1) == Some(r.0) {
            return None;
        }
        self.high_tc
            .as_ref()
            .filter(|tc| tc.round.0.checked_add(1) == Some(r.0))
    }

    /// The QC every valid proposal of round `r` builds on, as far as this node
    /// knows: `high_qc` when `r` follows it, otherwise the high-extension QC of
    /// the justifying timeout certificate (the QC itself, or the reported tip's
    /// parent QC). The leader of `r` is the leader after this QC in every case,
    /// whether the round re-proposes a tip or proposes a fresh block.
    pub fn round_parent(&self, r: Round) -> QuorumCert {
        match self.round_tc(r) {
            Some(tc) => tc.high_qc().clone(),
            None => self.high_qc.clone(),
        }
    }

    /// Best-effort leaders of the next `count` rounds from the current one, for
    /// forwarding transactions ahead of time. Each assumes the round extends the
    /// current round's parent; a later certificate can change them.
    pub fn upcoming_leaders(&self, count: usize) -> Vec<NodeId> {
        let parent = self.round_parent(self.round);
        (0..count as u64)
            .map(|k| {
                let r = Round(self.round.0 + k);
                self.leader_after_parent(r, &parent)
                    .unwrap_or_else(|| self.leader(r))
            })
            .collect()
    }

    /// Hand reconfiguration authority to execution from block `height` on.
    /// A chain constant once known; the host re-applies it on every epoch roll.
    /// Under [`ReconfigAuthority::ExecutionDerived`] execution already owns
    /// every height, and this has no effect.
    pub fn set_execution_reconfig_from(&mut self, height: u64) {
        self.execution_reconfig_from = Some(height);
    }

    /// The first height execution owns: 0 under
    /// [`ReconfigAuthority::ExecutionDerived`], otherwise the height set by
    /// [`set_execution_reconfig_from`](Self::set_execution_reconfig_from).
    pub fn execution_reconfig_from(&self) -> Option<u64> {
        if self.reconfig_authority.is_operator() {
            self.execution_reconfig_from
        } else {
            Some(0)
        }
    }

    /// Whether execution owns the reconfiguration of block `height`.
    pub(crate) fn execution_owns(&self, height: u64) -> bool {
        self.execution_reconfig_from()
            .is_some_and(|from| height >= from)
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
