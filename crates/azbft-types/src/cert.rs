use crate::ids::{Hash, Round};
use borsh::{BorshDeserialize, BorshSerialize};

/// Compressed length of a BLS12-381 min-pk signature (G2).
pub const BLS_SIGNATURE_BYTES: usize = 96;

/// The set of contributing validators, as a bitmap over the indices of the
/// epoch's validator set (members sorted by `NodeId`). Bit `i` is bit `i % 8`
/// of byte `i / 8`.
///
/// Canonical form (load-bearing, because certificates are hashed into
/// `Block::id()`): exactly `ceil(n / 8)` bytes for a set of `n` members, and no
/// bit at or above `n` set. Verifiers reject any other encoding, so one signer
/// set has exactly one byte representation.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize,
)]
pub struct SignerBitmap(Vec<u8>);

impl SignerBitmap {
    /// An all-zero bitmap sized for a set of `n` members.
    pub fn zeros(n: usize) -> Self {
        Self(vec![0; n.div_ceil(8)])
    }

    /// Wraps raw bytes without validation; see [`is_canonical_for`](Self::is_canonical_for).
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Builds a canonical bitmap for `n` members. `None` if an index is out of range.
    pub fn from_indices(n: usize, indices: impl IntoIterator<Item = usize>) -> Option<Self> {
        let mut bitmap = Self::zeros(n);
        for index in indices {
            if index >= n {
                return None;
            }
            bitmap.0[index / 8] |= 1 << (index % 8);
        }
        Some(bitmap)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn contains(&self, index: usize) -> bool {
        self.0
            .get(index / 8)
            .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }

    /// Set bit indices in ascending order.
    pub fn indices(&self) -> Vec<usize> {
        (0..self.0.len() * 8)
            .filter(|i| self.contains(*i))
            .collect()
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|byte| byte.count_ones() as usize).sum()
    }

    /// Whether this is the canonical encoding for a set of `n` members.
    pub fn is_canonical_for(&self, n: usize) -> bool {
        if self.0.len() != n.div_ceil(8) {
            return false;
        }
        match self.0.last() {
            None => true,
            Some(last) => {
                let used = n - (self.0.len() - 1) * 8;
                used == 8 || last >> used == 0
            }
        }
    }

    /// Whether no index is set in both bitmaps.
    pub fn is_disjoint(&self, other: &SignerBitmap) -> bool {
        self.0.iter().zip(other.0.iter()).all(|(a, b)| a & b == 0)
    }
}

/// A BLS aggregate signature carried by a QC or other certificate.
///
/// `agg_sig` is the 96-byte compressed G2 sum of the contributors' signatures
/// over one message; `signers` is a signer bitmap naming them by validator
/// index. Verification
/// derives each signer's public key from the validator set, requires stake
/// quorum, and runs one fast-aggregate-verify. Every admitted BLS key carries a
/// verified proof of possession, which is what makes same-message aggregation
/// sound against rogue keys.
///
/// `azbft-types` stores bytes only; aggregation and verification live in
/// `azbft-crypto`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlsAgg {
    pub agg_sig: [u8; BLS_SIGNATURE_BYTES],
    pub signers: SignerBitmap,
}

impl BlsAgg {
    /// The empty aggregate used only by the genesis QC.
    pub fn empty() -> Self {
        Self {
            agg_sig: [0; BLS_SIGNATURE_BYTES],
            signers: SignerBitmap::default(),
        }
    }
}

impl Default for BlsAgg {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct QuorumCert {
    pub block_id: Hash,
    pub round: Round,
    pub agg: BlsAgg,
}

impl QuorumCert {
    /// Genesis QC: round 0, empty aggregate. Trusted by convention.
    pub fn genesis() -> Self {
        Self {
            block_id: Hash::default(),
            round: Round(0),
            agg: BlsAgg::empty(),
        }
    }
}

/// What a validator signs when it times out a round.
///
/// Binding `high_qc_round` makes the highest certificate each signer reported
/// part of the signed statement, so the QC a timeout certificate presents as
/// its highest can be checked against what its signers actually reported.
/// `high_tip_round` is reserved for tip reporting and is `0` in this protocol
/// version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct TimeoutInfo {
    pub epoch: u64,
    pub round: Round,
    pub high_qc_round: Round,
    pub high_tip_round: Round,
}

/// The signers of one distinct `(high_qc_round, high_tip_round)` statement
/// inside a [`TimeoutCert`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TcGroup {
    pub high_qc_round: Round,
    pub high_tip_round: Round,
    pub signers: SignerBitmap,
}

/// A quorum of timeouts for `round`.
///
/// Signers are grouped by the statement they signed; `groups` is sorted by
/// `(high_qc_round, high_tip_round)` with pairwise-disjoint signers. `agg_sig`
/// is one aggregate over all signatures (one distinct message per group).
/// `high_qc` must certify exactly the largest `high_qc_round` among the groups.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TimeoutCert {
    pub epoch: u64,
    pub round: Round,
    pub groups: Vec<TcGroup>,
    pub agg_sig: [u8; BLS_SIGNATURE_BYTES],
    pub high_qc: QuorumCert,
}

impl TimeoutCert {
    /// The highest `high_qc_round` any signer reported, if there is a group.
    pub fn max_high_qc_round(&self) -> Option<Round> {
        self.groups.iter().map(|group| group.high_qc_round).max()
    }

    /// The statement signed by the members of `group`.
    pub fn info_of(&self, group: &TcGroup) -> TimeoutInfo {
        TimeoutInfo {
            epoch: self.epoch,
            round: self.round,
            high_qc_round: group.high_qc_round,
            high_tip_round: group.high_tip_round,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use borsh::{from_slice, to_vec};

    #[test]
    fn bitmap_round_trips_indices_and_is_canonical() {
        let bitmap = SignerBitmap::from_indices(10, [0, 3, 9]).unwrap();
        assert_eq!(bitmap.as_bytes(), &[0b0000_1001, 0b0000_0010]);
        assert_eq!(bitmap.indices(), vec![0, 3, 9]);
        assert_eq!(bitmap.count(), 3);
        assert!(bitmap.is_canonical_for(10));
        assert!(
            !bitmap.is_canonical_for(9),
            "bit 9 is out of range for 9 members"
        );
        assert!(!bitmap.is_canonical_for(17), "wrong length");
        assert!(SignerBitmap::from_indices(10, [10]).is_none());
        assert!(SignerBitmap::zeros(0).is_canonical_for(0));
        assert!(SignerBitmap::from_indices(8, [7])
            .unwrap()
            .is_canonical_for(8));
    }

    #[test]
    fn bitmap_rejects_trailing_bits_and_detects_overlap() {
        let trailing = SignerBitmap::from_bytes(vec![0, 0b1000_0000]);
        assert!(!trailing.is_canonical_for(10));
        let a = SignerBitmap::from_indices(10, [1, 2]).unwrap();
        let b = SignerBitmap::from_indices(10, [3]).unwrap();
        let c = SignerBitmap::from_indices(10, [2]).unwrap();
        assert!(a.is_disjoint(&b));
        assert!(!a.is_disjoint(&c));
    }

    #[test]
    fn certificates_round_trip() {
        let qc = QuorumCert {
            block_id: Hash([1; 32]),
            round: Round(4),
            agg: BlsAgg {
                agg_sig: [7; BLS_SIGNATURE_BYTES],
                signers: SignerBitmap::from_indices(4, [0, 1, 2]).unwrap(),
            },
        };
        assert_eq!(from_slice::<QuorumCert>(&to_vec(&qc).unwrap()).unwrap(), qc);
        let tc = TimeoutCert {
            epoch: 2,
            round: Round(6),
            groups: vec![TcGroup {
                high_qc_round: Round(4),
                high_tip_round: Round(0),
                signers: SignerBitmap::from_indices(4, [0, 1, 3]).unwrap(),
            }],
            agg_sig: [9; BLS_SIGNATURE_BYTES],
            high_qc: qc,
        };
        assert_eq!(
            from_slice::<TimeoutCert>(&to_vec(&tc).unwrap()).unwrap(),
            tc
        );
        assert_eq!(tc.max_high_qc_round(), Some(Round(4)));
        assert_eq!(tc.info_of(&tc.groups[0]).high_qc_round, Round(4));
    }

    #[test]
    fn genesis_qc_has_an_empty_aggregate() {
        let genesis = QuorumCert::genesis();
        assert_eq!(genesis.round, Round(0));
        assert_eq!(genesis.agg, BlsAgg::empty());
        assert_eq!(genesis.agg.signers.count(), 0);
    }
}
