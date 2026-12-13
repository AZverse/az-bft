use crate::command::ProposalBuildContext;
use azbft_types::{
    evidence::EquivocationProof,
    vote::{NoEndorsementVote, Proposal, RoundRecovery, Timeout, Vote},
    Block, Hash, JailRecord, NodeId, QuorumCert, Round, Signed, ValidatorSet,
};

pub type Duration = u64;
pub type LogicalTime = u64;

// A proposal carries its parent certificate, including any BLS aggregate and
// signer list. Keeping the event inline avoids an allocation on the main
// proposal path, so the size difference is accepted explicitly.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Event {
    Proposal(Signed<Proposal>),
    Vote(Signed<Vote>),
    RemoteTimeout(Signed<Timeout>),
    /// A leader's request for no-endorsements of the tip its timeout
    /// certificate names.
    RoundRecovery(Signed<RoundRecovery>),
    /// A validator's no-endorsement, for the leader collecting them.
    NoEndorsement(Signed<NoEndorsementVote>),
    LocalTimeout(Round),
    PayloadReady {
        context: ProposalBuildContext,
        payload: Vec<u8>,
    },
    /// Stages an operator-signed reconfiguration. Ignored unless the core runs
    /// under the operator authority (`operator-reconfig` feature).
    RequestReconfig(ValidatorSet, Vec<u8>),
    /// Operator-submitted, evidence-justified removal of a single misbehaving
    /// validator. The core validates (target in current set + proof names it +
    /// proof verifies) before staging a `Reconfig`; invalid submissions are
    /// silently dropped. Ignored unless the core runs under
    /// the operator authority (`operator-reconfig` feature).
    RequestRemoval(NodeId, EquivocationProof),
    /// Stages an operator-authorized temporary removal. The supplied set must
    /// exclude the offender and the jail terms are covered by the signature.
    /// Ignored unless the core runs under
    /// the operator authority (`operator-reconfig` feature).
    RequestJail(ValidatorSet, Vec<u8>, JailRecord),
    /// Stages the set the host's execution derived for the coming epoch. It
    /// carries no operator signature. Under
    /// the operator authority (`operator-reconfig` feature) it
    /// is ignored until the host has set
    /// [`ConsensusCore::set_execution_reconfig_from`](crate::ConsensusCore::set_execution_reconfig_from).
    RequestExecutionReconfig(ValidatorSet),
    /// Applies a host-verified committed chain segment through the normal
    /// QC-processing path. The core also checks the segment's links and
    /// certificates before insertion. An empty segment delivers only the QC.
    SyncApply {
        blocks: Vec<Block>,
        commit_qc: QuorumCert,
    },
    /// Blocks fetched for a [`Command::Fill`](crate::Command::Fill), child
    /// first: the first block is a block the core asked for and each next one
    /// is the parent the previous names. The core admits them as certified
    /// pending blocks and connects what it can; a malformed page is answered
    /// with [`Command::PeerFault`](crate::Command::PeerFault).
    AncestorsFetched {
        blocks: Vec<Block>,
    },
    /// The host now holds the payload of this block (for example fetched for a
    /// tip it must re-propose). A leader waiting for it re-evaluates.
    PayloadAvailable(Hash),
}
