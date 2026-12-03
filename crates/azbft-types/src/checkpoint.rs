use crate::{Block, ChainAnchorV2, CommitCert, NodeId, ValidatorSet};
use borsh::{BorshDeserialize, BorshSerialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

/// A recent epoch-boundary checkpoint whose trust is carried by its commit
/// certificate and the validator-set transition chain leading to it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Checkpoint {
    pub height: u64,
    pub epoch: u64,
    pub validator_set: ValidatorSet,
    pub chain_anchor: ChainAnchorV2,
    pub commit_cert: CommitCert,
}

impl Checkpoint {
    pub fn anchor_block(&self) -> &Block {
        &self.commit_cert.block
    }
}

/// The temporary-removal and consumed-evidence state projected from a verified
/// checkpoint's full epoch-change chain. Peers compare this value with their
/// own reconstruction before using it.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize)]
pub struct CheckpointRecoveryStateV1 {
    pub jailed_validators: BTreeMap<NodeId, u64>,
    pub consumed_evidence: BTreeSet<(NodeId, u64, u64)>,
}

impl BorshDeserialize for CheckpointRecoveryStateV1 {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        // Maps/sets and their ordered entry vectors use the same Borsh layout.
        // Require strict order here so a duplicate or alternate order can never
        // decode to the same authenticated state as the canonical encoding.
        let jailed = Vec::<(NodeId, u64)>::deserialize_reader(reader)?;
        let consumed = Vec::<(NodeId, u64, u64)>::deserialize_reader(reader)?;
        if jailed.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            || consumed.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint recovery state is not in strict canonical order",
            ));
        }
        Ok(Self {
            jailed_validators: jailed.into_iter().collect(),
            consumed_evidence: consumed.into_iter().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_recovery_state_round_trips_canonically() {
        let a = NodeId([1; 20]);
        let b = NodeId([2; 20]);
        let state = CheckpointRecoveryStateV1 {
            jailed_validators: BTreeMap::from([(b, 9), (a, 8)]),
            consumed_evidence: BTreeSet::from([(b, 2, 4), (a, 1, 8), (b, 2, 3)]),
        };
        let canonical = borsh::to_vec(&(
            vec![(a, 8u64), (b, 9)],
            vec![(a, 1u64, 8u64), (b, 2, 3), (b, 2, 4)],
        ))
        .unwrap();
        assert_eq!(borsh::to_vec(&state).unwrap(), canonical);
        assert_eq!(
            borsh::from_slice::<CheckpointRecoveryStateV1>(&canonical).unwrap(),
            state
        );
    }

    #[test]
    fn checkpoint_recovery_state_rejects_repeated_or_unordered_entries() {
        let a = NodeId([1; 20]);
        let b = NodeId([2; 20]);
        for (jailed, consumed) in [
            (vec![(a, 8u64), (a, 9)], vec![]),
            (vec![(b, 8), (a, 9)], vec![]),
            (vec![], vec![(a, 1u64, 8u64), (a, 1, 8)]),
            (vec![], vec![(a, 1, 8), (a, 1, 7)]),
        ] {
            let encoded = borsh::to_vec(&(jailed, consumed)).unwrap();
            assert!(borsh::from_slice::<CheckpointRecoveryStateV1>(&encoded).is_err());
        }
    }
}
