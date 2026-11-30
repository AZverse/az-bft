use crate::block::Block;
use crate::cert::{QuorumCert, TimeoutCert, TimeoutInfo};
use crate::ids::{blake3_id, Hash, NodeId, Round};
use borsh::{BorshDeserialize, BorshSerialize};

/// The message a vote signs over: the chain's genesis hash, the epoch, the
/// block id and the round. Binding the round authenticates a QC's `round`, so a
/// real aggregate cannot be relabelled to a higher round. Binding `chain` (the
/// genesis hash) makes a signature valid on exactly one chain. Every vote
/// sign-site and every vote-aggregate verify-site MUST use this digest.
pub fn vote_digest(chain: &Hash, epoch: u64, block_id: &Hash, round: Round) -> Hash {
    blake3_id(&(*chain, epoch, *block_id, round))
}

/// The message a timeout signs over: the chain's genesis hash and the full
/// [`TimeoutInfo`] (epoch, round and the signer's reported high-QC and tip
/// rounds). The epoch stops replay across an epoch roll, which resets rounds;
/// the reported ranks make the content of a timeout certificate checkable.
pub fn timeout_digest(chain: &Hash, info: &TimeoutInfo) -> Hash {
    blake3_id(&(*chain, *info))
}

/// The bytes a leader signs (secp256k1, `Domain::Proposal`) for a proposal:
/// the chain's genesis hash followed by the proposal's canonical encoding.
pub fn proposal_signing_bytes(chain: &Hash, proposal: &Proposal) -> Vec<u8> {
    borsh::to_vec(&(chain, proposal)).expect("borsh")
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Vote {
    pub epoch: u64,
    pub block_id: Hash,
    pub round: Round,
    pub voter: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Timeout {
    /// The signed statement; `info.high_qc_round` must equal `high_qc.round`.
    pub info: TimeoutInfo,
    /// The certificate backing `info.high_qc_round`.
    pub high_qc: QuorumCert,
    pub sender: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proposal {
    pub block: Block,
    pub last_round_tc: Option<TimeoutCert>,
}
