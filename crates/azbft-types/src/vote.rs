use crate::block::Block;
use crate::cert::{
    FreshCert, HighExtend, NoEndorsement, TimeoutCert, TimeoutInfo, Tip, BLS_SIGNATURE_BYTES,
};
use crate::ids::{blake3_id, Hash, NodeId, Round};
use borsh::{BorshDeserialize, BorshSerialize};

/// The message a vote signs over: the chain's genesis hash, the epoch, the
/// block id and the round. Binding the round authenticates a QC's `round`, so a
/// real aggregate cannot be relabelled to a higher round. Binding `chain` (the
/// genesis hash) makes a signature valid on exactly one chain. Every vote
/// sign-site and every vote-aggregate verify-site MUST use this digest.
///
/// `round` is the round the vote was cast in (the proposal round). A
/// re-proposed block keeps its own `round`, so a QC's round can be above the
/// round of the block it certifies.
pub fn vote_digest(chain: &Hash, epoch: u64, block_id: &Hash, round: Round) -> Hash {
    blake3_id(&(*chain, epoch, *block_id, round))
}

/// The message a timeout signs over: the chain's genesis hash and the full
/// [`TimeoutInfo`] (epoch, round and the signer's reported ranks). The epoch
/// stops replay across an epoch roll, which resets rounds; the reported ranks
/// make the content of a timeout certificate checkable.
pub fn timeout_digest(chain: &Hash, info: &TimeoutInfo) -> Hash {
    blake3_id(&(*chain, *info))
}

/// The message a no-endorsement signs over: the chain's genesis hash and the
/// [`NoEndorsement`] statement.
pub fn no_endorsement_digest(chain: &Hash, msg: &NoEndorsement) -> Hash {
    blake3_id(&(*chain, *msg))
}

/// The bytes a block's author signs (secp256k1, `Domain::Tip`) so the block
/// header can travel as a [`Tip`] in timeouts and certificates.
pub fn tip_signing_bytes(chain: &Hash, epoch: u64, block_id: &Hash) -> Vec<u8> {
    borsh::to_vec(&(chain, epoch, block_id)).expect("borsh")
}

/// The bytes a leader signs (secp256k1, `Domain::Proposal`) for a proposal:
/// the chain's genesis hash followed by the proposal's canonical encoding.
pub fn proposal_signing_bytes(chain: &Hash, proposal: &Proposal) -> Vec<u8> {
    borsh::to_vec(&(chain, proposal)).expect("borsh")
}

/// The bytes a leader signs (secp256k1, `Domain::RoundRecovery`) for a
/// round-recovery request.
pub fn round_recovery_signing_bytes(chain: &Hash, request: &RoundRecovery) -> Vec<u8> {
    borsh::to_vec(&(chain, request)).expect("borsh")
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Vote {
    pub epoch: u64,
    pub block_id: Hash,
    /// The round the vote was cast in.
    pub round: Round,
    pub voter: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Timeout {
    /// The signed statement; its rank must equal `high_extend`'s rank.
    pub info: TimeoutInfo,
    /// The certificate or tip backing the reported rank.
    pub high_extend: HighExtend,
    /// When `high_extend` is a tip: the sender's BLS vote for that tip at
    /// `info.round` (`vote_digest(chain, epoch, tip id, info.round)`), sent
    /// only when it is the sender's one vote of that round.
    pub tip_vote: Option<[u8; BLS_SIGNATURE_BYTES]>,
    pub sender: NodeId,
}

/// A leader's proposal for `round`: a fresh block (`tip.block.round ==
/// round`) or a re-proposal of an earlier tip, unchanged
/// (`tip.block.round < round`).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proposal {
    pub epoch: u64,
    pub round: Round,
    pub tip: Tip,
    /// The timeout certificate for `round - 1`, required unless the block is
    /// fresh and `round` follows its parent QC's round. Boxed to keep proposals
    /// (and every message and event carrying one) small; the encoding is that
    /// of the certificate itself.
    pub last_round_tc: Option<Box<TimeoutCert>>,
}

impl Proposal {
    /// A fresh proposal of `block` at its own round.
    pub fn fresh(
        block: Block,
        author_sig: Vec<u8>,
        fresh: Option<FreshCert>,
        last_round_tc: Option<TimeoutCert>,
    ) -> Self {
        Self {
            epoch: block.epoch,
            round: block.round,
            tip: Tip {
                block,
                author_sig,
                fresh: fresh.map(Box::new),
            },
            last_round_tc: last_round_tc.map(Box::new),
        }
    }

    /// The proposed block.
    pub fn block(&self) -> &Block {
        &self.tip.block
    }

    /// Whether this proposal re-proposes a block first proposed in an earlier round.
    pub fn is_reproposal(&self) -> bool {
        self.tip.block.round != self.round
    }
}

/// A leader's request, after a timeout certificate whose highest extension is
/// a tip it cannot re-propose, for no-endorsements of that tip.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct RoundRecovery {
    pub epoch: u64,
    pub round: Round,
    pub tc: TimeoutCert,
}

/// One validator's no-endorsement, BLS-signed over
/// [`no_endorsement_digest`] of `msg`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NoEndorsementVote {
    pub msg: NoEndorsement,
    pub sender: NodeId,
}
