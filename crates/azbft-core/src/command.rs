use crate::event::Duration;
use azbft_safety::NoEndorseMark;
use azbft_types::{
    evidence::EquivocationProof, Block, CommitCert, ConsensusMessage, NodeId, QuorumCert, Rank,
    Round, Tip,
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
}
