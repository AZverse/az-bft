use crate::event::Duration;
use azbft_safety::NoEndorseMark;
use azbft_types::{
    evidence::{EquivocationProof, TipEquivocation},
    Block, BlockHeaderV2Error, CommitCert, ConsensusMessage, Hash, NodeId, QuorumCert, Rank, Round,
    Tip,
};

/// The payload of `Command::Commit`: a committed block and its linked
/// certificate, assembled together in `process_qc`.
///
/// Carrying the proof with the block prevents the host from reconstructing it
/// from mutable high-QC state.
///
/// `two_chain == true` iff this is the batch tail (highest round in the commit
/// chain), whose `cert` is a real adjacent-round 2-chain: `block ← child`, with
/// `commit_qc` certifying `child`. Middle blocks of a multi-block commit carry a
/// *linkage-level* cert instead — still `commit_qc` certifies `child` and
/// `child.parent_qc` certifies `block`, but the rounds need not be adjacent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedBlock {
    pub block: Block,
    pub cert: CommitCert,
    pub two_chain: bool,
}

/// A durable snapshot of the safety-critical state a node must persist before
/// emitting any message that depends on it.
///
/// * `last_voted_round` (votes, timeouts, tip votes), `last_proposed_round`
///   and `no_endorse` keep a restarted validator from voting, proposing or
///   sending a no-endorsement twice in one round.
/// * `high_qc` and `high_tip` keep it reporting, in every later timeout, at
///   least the rank it reported before the crash. Safety rests on this: every
///   honest voter of a committed block's certified child keeps reporting a rank
///   at least that child's, so any later timeout certificate names an extension
///   of the committed block (see the protocol specification). `high_qc_block`
///   is the block `high_qc` certifies, when held; it lets the validator build on
///   that QC when no peer still holds the block.
///
/// Restore with [`ConsensusCore::with_signer_restored`](crate::ConsensusCore::with_signer_restored)
/// and [`ConsensusCore::restore_safety_certificates`](crate::ConsensusCore::restore_safety_certificates).
///
/// borsh-serializable so the driver can atomically write it to a small file
/// (no RocksDB) and `load` it back on startup.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct SafetySnapshot {
    pub epoch: u64,
    pub last_voted_round: Round,
    pub last_proposed_round: Round,
    pub no_endorse: Option<NoEndorseMark>,
    pub high_qc: QuorumCert,
    pub high_qc_block: Option<Block>,
    pub high_tip: Option<Tip>,
}

impl SafetySnapshot {
    /// A fresh snapshot for `epoch`: no votes, the genesis QC, no tip.
    pub fn genesis(epoch: u64) -> Self {
        Self {
            epoch,
            last_voted_round: Round(0),
            last_proposed_round: Round(0),
            no_endorse: None,
            high_qc: QuorumCert::genesis(),
            high_qc_block: None,
            high_tip: None,
        }
    }

    /// The rank this snapshot's validator reported in its timeouts.
    pub fn rank(&self) -> Rank {
        match &self.high_tip {
            Some(tip) if tip.block.round > self.high_qc.round => tip.rank(),
            _ => Rank::Qc(self.high_qc.round),
        }
    }
}

/// Immutable leader context chosen before external proposal preparation.
///
/// The full parent certificate is the freshness token. A prepared payload is
/// usable only while this exact epoch/round/parent remains current.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalBuildContext {
    pub epoch: u64,
    pub round: Round,
    pub parent: QuorumCert,
    pub height: u64,
    pub timestamp_ms: u64,
    pub proposer: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Broadcast(ConsensusMessage),
    Send(NodeId, ConsensusMessage),
    SetTimer(Round, Duration),
    CancelTimer,
    CreatePayload {
        round: Round,
        parent: QuorumCert,
    },
    /// Boxed: `CommittedBlock` (block + linked cert = up to 3 blocks + 2 QCs)
    /// is far larger than every other variant, so inlining it would bloat every
    /// `Vec<Command>` slot to that size (`clippy::large_enum_variant`).
    Commit(Box<CommittedBlock>),
    /// Persist the safety state durably (fsync) before any later command in the
    /// same `handle()` batch is executed. The core *prepends* this whenever a
    /// `handle()` call changed the safety snapshot, so every dependent outbound
    /// message in that batch is sequenced after the snapshot is durable. The
    /// driver performs the atomic write+fsync; the deterministic devnet treats it
    /// as a no-op. Boxed: the snapshot carries a QC, a block and a tip.
    Persist(Box<SafetySnapshot>),
    /// A validator was caught double-signing: two conflicting votes for the
    /// same (voter, epoch, round) with distinct block_ids, both validly signed.
    /// Emitted by `on_vote` when the equivocation-detection side branch fires.
    /// Hosts are responsible for durable retention or forwarding; the
    /// deterministic devnet acknowledges this effect as a no-op.
    Equivocation(EquivocationProof),
    /// Fetch the ancestors of a pending block (see [`FillRequest`]). Emitted
    /// once per new target; the host retries from
    /// [`ConsensusCore::fill_request`](crate::ConsensusCore::fill_request)
    /// while it still names the target, and delivers what it obtains with
    /// `Event::AncestorsFetched`.
    Fill(FillRequest),
    /// The missing ancestry is longer than the live fill limit (measured from
    /// a certified block's height only), or the fill window is full: obtain
    /// the committed history up to `height` through committed synchronization
    /// instead. `certified` is false only for a full window whose target's
    /// height is unknown (`height` is then 0).
    FillTooFar {
        target: Hash,
        height: u64,
        certified: bool,
    },
    /// Pending blocks became connected, ancestors first. A host holding the
    /// full proposal of one of them delivers it again: the core votes it if
    /// its round is still current.
    Connected(Vec<Hash>),
    /// The last `Event::AncestorsFetched` was malformed; the host attributes
    /// it to the peer that sent it.
    PeerFault(FillFault),
    /// A member signed two different blocks for one round. Retain or forward
    /// it like `Equivocation`.
    TipEquivocation(Box<TipEquivocation>),
    /// A block certified by a quorum failed validation against its parent. The
    /// core has stopped: it handles no further event. The host keeps the
    /// evidence, raises an alarm and stops.
    SafetyHalt(Box<SafetyHalt>),
}

/// The first missing block on the path from the highest known certificate
/// back to the committed root, and how many blocks to fetch from it down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRequest {
    /// The id of the first missing block; a verified certificate names it.
    pub target: Hash,
    /// Its height, when a held child gives it.
    pub height_hint: Option<u64>,
    /// How many blocks from `target` down its parent chain to fetch.
    pub count: u16,
}

/// Why an `Event::AncestorsFetched` was refused in whole or in part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillFault {
    /// The first block is not one the core asked for.
    NotRequested,
    /// A block is not the parent the previous block names.
    Unlinked,
    /// More blocks than a fill page may carry.
    Oversized,
}

/// Why a block failed validation against its parent when it connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectFault {
    /// The block is not of this core's epoch.
    Epoch,
    /// The block's round is not above its parent certificate's round.
    Round,
    /// The header does not follow the parent (height, time, version).
    Header(BlockHeaderV2Error),
    /// The block's author is not the leader of its round after its parent
    /// under this core's leader schedule (host configuration).
    Author,
    /// The block's reconfiguration fails a check decided by the chain and the
    /// genesis constants: members' proofs of possession, the operator
    /// signature against the genesis operator set, or the evidence it carries.
    Reconfig,
    /// The block's reconfiguration is not authorized by this core's local
    /// state or host configuration: the execution handover height, the jailed
    /// set, or the consumed evidence.
    ReconfigLocalState,
    /// The block's parent certificate does not verify.
    ParentCertificate,
}

impl ConnectFault {
    /// Whether the failed check is decided by the chain and the genesis
    /// constants alone (epoch, round, header, parent certificate, the
    /// chain-determined reconfiguration checks). Only such a failure on a
    /// certified block stops the core. The others depend on local state or
    /// host configuration, which a lagging or restarted node may not have
    /// yet: there a certified block is authoritative and connects.
    pub fn chain_determined(&self) -> bool {
        !matches!(
            self,
            ConnectFault::Author | ConnectFault::ReconfigLocalState
        )
    }
}

/// Evidence that a quorum certified a block that is invalid against its
/// parent: the block, a certificate naming it when the core holds one, and the
/// failed check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyHalt {
    pub block: Block,
    pub certificate: Option<QuorumCert>,
    pub reason: ConnectFault,
}
