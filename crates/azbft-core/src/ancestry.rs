//! Authenticated finality verification for retained committed ancestors.
//!
//! A committed block across a view change or re-proposal is persisted as a
//! linkage row (`!is_direct_two_chain_shape(row)`) rather than as a standalone
//! two-chain [`CommitCert`]. Finality is proved only by an exact, bounded
//! same-epoch chain of QC-certified links terminating in a verified two-chain
//! commit under the caller-pinned chain hash and validator set.

use azbft_crypto::{aggregator::verify_agg, domain::Domain};
use azbft_types::{
    node_id_from_pubkey, validate_block_header_v2, validator_set_hash, vote_digest, Block,
    ChainAnchorV2, CommitCert, Hash, QuorumCert, Round, ValidatorSet, BLOCK_HEADER_VERSION_V2,
};

/// Upper bound on validator-set size accepted by retained finality verification.
pub const MAX_ANCESTRY_MEMBERS: usize = 100;

/// Why a candidate retained finality path was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AncestryError {
    /// Path exceeds caller's maximum length, invalid roster shape, epoch
    /// mismatch, disallowed reconfiguration row, invalid header version/round/
    /// height, or out-of-bounds QC/header fields.
    Context,
    /// First row's block does not equal the caller-selected block.
    Branch,
    /// Empty path, non-two-chain terminal row, broken parent/child linkage,
    /// invalid header progression, or invalid quorum certificate signature.
    Proof,
}

/// Cheap structural predicate matching [`crate::verify_two_chain_commit`]:
/// `commit_qc` certifies `child` in `child.round`, `child.parent_qc` certifies
/// `block` in some round `>= block.round` (above it when `block` was
/// re-proposed), and `child.round == child.parent_qc.round + 1`.
///
/// This checks structure only and never replaces signature verification.
pub fn is_direct_two_chain_shape(cert: &CommitCert) -> bool {
    let block = &cert.block;
    let child = &cert.child;
    block.epoch == child.epoch
        && child.parent_qc.block_id == block.id()
        && child.parent_qc.round >= block.round
        && child.parent_qc.round.0.checked_add(1) == Some(child.round.0)
        && cert.commit_qc.block_id == child.id()
        && cert.commit_qc.round == child.round
}

/// A verified same-epoch path from a selected committed block to a terminal
/// two-chain commit certificate.
///
/// Callers must independently pin `chain`, `roster`, and `selected`. The path
/// carries no authority to choose a different delivery, chain, or roster.
#[derive(Clone, Copy, Debug)]
pub struct RetainedFinalityPath<'a> {
    rows: &'a [CommitCert],
    chain: Hash,
    roster: Hash,
}

impl<'a> RetainedFinalityPath<'a> {
    /// Authenticate the exact same-epoch committed rows in order, starting at
    /// `selected` and ending at a verified two-chain commit certificate.
    ///
    /// A same-epoch terminal reconfiguration block is allowed so ordinary
    /// ancestors committed immediately before an epoch boundary remain
    /// verifiable under their own epoch's validator set. Cross-epoch paths are
    /// always rejected.
    pub fn verify(
        chain: &Hash,
        rows: &'a [CommitCert],
        roster: &ValidatorSet,
        selected: &Block,
        maximum: usize,
    ) -> Result<Self, AncestryError> {
        Self::verify_inner(chain, rows, roster, selected, maximum, false)
    }

    /// Like [`Self::verify`], additionally rejecting any row whose block or
    /// child carries a reconfiguration payload.
    pub fn verify_ordinary(
        chain: &Hash,
        rows: &'a [CommitCert],
        roster: &ValidatorSet,
        selected: &Block,
        maximum: usize,
    ) -> Result<Self, AncestryError> {
        Self::verify_inner(chain, rows, roster, selected, maximum, true)
    }

    fn verify_inner(
        chain: &Hash,
        rows: &'a [CommitCert],
        roster: &ValidatorSet,
        selected: &Block,
        maximum: usize,
        ordinary_only: bool,
    ) -> Result<Self, AncestryError> {
        let first = rows.first().ok_or(AncestryError::Proof)?;
        let terminal = rows.last().ok_or(AncestryError::Proof)?;
        if maximum == 0 || rows.len() > maximum || !roster_shape(roster) {
            return Err(AncestryError::Context);
        }
        let epoch = first.block.epoch;
        let members = roster.len();
        if rows.iter().any(|row| {
            row.block.epoch != epoch
                || row.child.epoch != epoch
                || (ordinary_only && (row.block.reconfig.is_some() || row.child.reconfig.is_some()))
                || row.block.header_version != BLOCK_HEADER_VERSION_V2
                || row.child.header_version != BLOCK_HEADER_VERSION_V2
                || row.block.round == Round(0)
                || row.block.height == 0
                || !bounded_header(&row.block, members)
                || !bounded_header(&row.child, members)
                || !bounded_qc(&row.commit_qc, members)
        }) {
            return Err(AncestryError::Context);
        }
        // Check variable-length header bounds before comparing or hashing.
        if &first.block != selected {
            return Err(AncestryError::Branch);
        }
        if !is_direct_two_chain_shape(terminal)
            || validate_block_header_v2(
                &terminal.child,
                ChainAnchorV2::from_block(&terminal.block),
                None,
            )
            .is_err()
            || !crate::verify_commit_cert(chain, terminal, roster)
        {
            return Err(AncestryError::Proof);
        }
        for pair in rows.windows(2) {
            let (row, next) = (&pair[0], &pair[1]);
            if row.child != next.block
                || row.child.round <= row.block.round
                || validate_block_header_v2(&row.child, ChainAnchorV2::from_block(&row.block), None)
                    .is_err()
                || !certifies(chain, &row.child.parent_qc, &row.block, roster)
                || !certifies(chain, &row.commit_qc, &row.child, roster)
            {
                return Err(AncestryError::Proof);
            }
        }
        Ok(Self {
            rows,
            chain: *chain,
            roster: validator_set_hash(roster),
        })
    }

    /// The selected target row at the head of this path.
    pub fn target(&self) -> &'a CommitCert {
        &self.rows[0]
    }

    /// The verified direct two-chain terminal row authorizing this path.
    pub fn terminal(&self) -> &'a CommitCert {
        self.rows.last().expect("verified path is non-empty")
    }

    /// All verified rows from the selected block through its terminal commit.
    pub fn rows(&self) -> &'a [CommitCert] {
        self.rows
    }

    /// True iff this path proves finality for `(chain, block, roster)`.
    pub fn is_for(&self, chain: &Hash, block: &Block, roster: &ValidatorSet) -> bool {
        self.chain == *chain
            && &self.rows[0].block == block
            && self.roster == validator_set_hash(roster)
    }

    /// True iff this path covers the exact target certificate under `(chain, roster)`.
    pub fn covers_row(&self, chain: &Hash, cert: &CommitCert, roster: &ValidatorSet) -> bool {
        self.chain == *chain && &self.rows[0] == cert && self.roster == validator_set_hash(roster)
    }
}

fn roster_shape(set: &ValidatorSet) -> bool {
    let members = set.members();
    (1..=MAX_ANCESTRY_MEMBERS).contains(&members.len())
        && members
            .windows(2)
            .all(|pair| pair[0].node_id < pair[1].node_id)
        && members.iter().all(|member| {
            member.stake > 0
                && member.pubkey.len() == 33
                && member.bls_pubkey.len() == 48
                && member.bls_pop.len() == 96
                && node_id_from_pubkey(&member.pubkey) == member.node_id
        })
        && members
            .iter()
            .try_fold(0_u64, |sum, member| sum.checked_add(member.stake))
            .is_some()
}

fn bounded_qc(qc: &QuorumCert, members: usize) -> bool {
    if qc.round == Round(0) {
        return *qc == QuorumCert::genesis();
    }
    qc.agg.signers.is_canonical_for(members) && qc.agg.signers.count() > 0
}

fn bounded_header(block: &Block, members: usize) -> bool {
    bounded_qc(&block.parent_qc, members)
        && block
            .reconfig
            .as_ref()
            .is_none_or(|reconfig| roster_shape(&reconfig.next_set))
}

fn certifies(chain: &Hash, qc: &QuorumCert, block: &Block, roster: &ValidatorSet) -> bool {
    qc.round >= block.round
        && qc.round != Round(0)
        && qc.block_id == block.id()
        && verify_agg(
            &qc.agg,
            &vote_digest(chain, block.epoch, &qc.block_id, qc.round),
            Domain::Vote,
            roster,
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use azbft_crypto::aggregator::aggregate;
    use azbft_crypto::test_keys::{validator_set, TestValidator};
    use azbft_types::{blake3_id, BlsAgg, NodeId, Reconfig};

    const CHAIN: Hash = Hash([0x5a; 32]);
    const OTHER_CHAIN: Hash = Hash([0xa5; 32]);

    fn validators() -> (Vec<TestValidator>, ValidatorSet) {
        let keys: Vec<TestValidator> = (1..=4_u64).map(TestValidator::from_seed).collect();
        let vset = validator_set(&keys, 10_000_000);
        (keys, vset)
    }

    fn qc_over(
        chain: &Hash,
        epoch: u64,
        block_id: Hash,
        round: Round,
        keys: &[TestValidator],
        vset: &ValidatorSet,
    ) -> QuorumCert {
        let sigs: Vec<(NodeId, Vec<u8>)> = keys
            .iter()
            .take(3)
            .map(|key| {
                (
                    key.node_id(),
                    key.sign_bls(Domain::Vote, &vote_digest(chain, epoch, &block_id, round).0),
                )
            })
            .collect();
        QuorumCert {
            block_id,
            round,
            agg: aggregate(vset, &sigs).unwrap(),
        }
    }

    fn make_block(
        vset: &ValidatorSet,
        epoch: u64,
        height: u64,
        round: u64,
        parent_qc: QuorumCert,
        tag: &[u8],
        reconfig: Option<Reconfig>,
    ) -> Block {
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height,
            timestamp_ms: height * 1_000,
            epoch,
            round: Round(round),
            parent_qc,
            payload_hash: blake3_id(&tag.to_vec()),
            author: vset.leader(Round(round)),
            reconfig,
        }
    }

    #[test]
    fn direct_two_chain_and_retained_ancestor_paths_verify() {
        let (keys, vset) = validators();
        let b1 = make_block(&vset, 0, 1, 1, QuorumCert::genesis(), b"b1", None);
        let qc1 = qc_over(&CHAIN, 0, b1.id(), Round(1), &keys, &vset);
        // Round 2 timed out: b2 is at round 3, so b1's row is a linkage row.
        let b2 = make_block(&vset, 0, 2, 3, qc1, b"b2", None);
        let qc2 = qc_over(&CHAIN, 0, b2.id(), Round(3), &keys, &vset);
        // Round 4 timed out too: b3 is at round 5, so b2's row is also a linkage row.
        let b3 = make_block(&vset, 0, 3, 5, qc2.clone(), b"b3", None);
        let qc3 = qc_over(&CHAIN, 0, b3.id(), Round(5), &keys, &vset);
        // Consecutive child b4 at round 6 directly two-chain commits b3, finalizing b1..=b3.
        let b4 = make_block(&vset, 0, 4, 6, qc3.clone(), b"b4", None);
        let qc4 = qc_over(&CHAIN, 0, b4.id(), Round(6), &keys, &vset);

        let row1 = CommitCert {
            block: b1.clone(),
            child: b2.clone(),
            commit_qc: qc2,
        };
        let row2 = CommitCert {
            block: b2.clone(),
            child: b3.clone(),
            commit_qc: qc3,
        };
        let row3 = CommitCert {
            block: b3.clone(),
            child: b4,
            commit_qc: qc4,
        };

        assert!(!is_direct_two_chain_shape(&row1));
        assert!(!is_direct_two_chain_shape(&row2));
        assert!(is_direct_two_chain_shape(&row3));
        assert!(!crate::verify_commit_cert(&CHAIN, &row1, &vset));
        assert!(!crate::verify_commit_cert(&CHAIN, &row2, &vset));
        assert!(crate::verify_commit_cert(&CHAIN, &row3, &vset));

        let direct =
            RetainedFinalityPath::verify(&CHAIN, std::slice::from_ref(&row3), &vset, &b3, 1)
                .expect("direct two-chain verifies at length 1");
        assert!(direct.is_for(&CHAIN, &b3, &vset));
        assert!(direct.covers_row(&CHAIN, &row3, &vset));
        assert!(!direct.is_for(&OTHER_CHAIN, &b3, &vset));

        let full = [row1.clone(), row2.clone(), row3.clone()];
        let path = RetainedFinalityPath::verify_ordinary(&CHAIN, &full, &vset, &b1, 3)
            .expect("three-row retained ancestor path verifies");
        assert!(path.is_for(&CHAIN, &b1, &vset));
        assert_eq!(path.target(), &row1);
        assert_eq!(path.terminal(), &row3);
        assert_eq!(path.rows().len(), 3);

        // Missing terminal two-chain proof is rejected.
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &full[..2], &vset, &b1, 3).unwrap_err(),
            AncestryError::Proof
        );
        // Caller maximum bound is enforced.
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &full, &vset, &b1, 2).unwrap_err(),
            AncestryError::Context
        );
        // Selected block mismatch is rejected.
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &full, &vset, &b2, 3).unwrap_err(),
            AncestryError::Branch
        );
        // Wrong chain hash is rejected.
        assert_eq!(
            RetainedFinalityPath::verify(&OTHER_CHAIN, &full, &vset, &b1, 3).unwrap_err(),
            AncestryError::Proof
        );
        // Empty roster is rejected.
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &full, &ValidatorSet::new(vec![]), &b1, 3)
                .unwrap_err(),
            AncestryError::Context
        );
    }

    #[test]
    fn reproposed_intermediate_and_terminal_links_verify() {
        let (keys, vset) = validators();
        let b1 = make_block(&vset, 0, 1, 1, QuorumCert::genesis(), b"b1", None);
        // b1 was re-proposed in round 3; b2 builds on QC(b1, r=3) at round 4,
        // then b2 itself is re-proposed in round 6 (so row1 is NOT direct 2-chain).
        let qc1_late = qc_over(&CHAIN, 0, b1.id(), Round(3), &keys, &vset);
        let b2 = make_block(&vset, 0, 2, 4, qc1_late, b"b2", None);
        let qc2_late = qc_over(&CHAIN, 0, b2.id(), Round(6), &keys, &vset);
        // b3 builds on QC(b2, r=6) in consecutive round 7 -> direct 2-chain commit of b2!
        let b3 = make_block(&vset, 0, 3, 7, qc2_late.clone(), b"b3", None);
        let qc3 = qc_over(&CHAIN, 0, b3.id(), Round(7), &keys, &vset);

        let row1 = CommitCert {
            block: b1.clone(),
            child: b2.clone(),
            commit_qc: qc2_late,
        };
        let row2 = CommitCert {
            block: b2,
            child: b3,
            commit_qc: qc3,
        };

        assert!(!is_direct_two_chain_shape(&row1));
        assert!(is_direct_two_chain_shape(&row2));
        let pair = [row1, row2];
        let path = RetainedFinalityPath::verify(&CHAIN, &pair, &vset, &b1, 2)
            .expect("re-proposed intermediate and terminal two-chain verify");
        assert!(path.is_for(&CHAIN, &b1, &vset));
    }

    #[test]
    fn ancestor_of_same_epoch_reconfig_terminal_verifies_while_ordinary_only_rejects_it() {
        let (keys, vset) = validators();
        let next_set = validator_set(&keys[..3], 10_000_000);
        let b1 = make_block(&vset, 0, 1, 1, QuorumCert::genesis(), b"ordinary", None);
        let qc1 = qc_over(&CHAIN, 0, b1.id(), Round(1), &keys, &vset);
        let b2 = make_block(
            &vset,
            0,
            2,
            3,
            qc1,
            b"reconfig",
            Some(Reconfig {
                next_set,
                evidence: Vec::new(),
                operator_sig: None,
                jail: None,
            }),
        );
        let qc2 = qc_over(&CHAIN, 0, b2.id(), Round(3), &keys, &vset);
        let b3 = make_block(&vset, 0, 3, 4, qc2.clone(), b"child", None);
        let qc3 = qc_over(&CHAIN, 0, b3.id(), Round(4), &keys, &vset);

        let pair = [
            CommitCert {
                block: b1.clone(),
                child: b2.clone(),
                commit_qc: qc2,
            },
            CommitCert {
                block: b2,
                child: b3,
                commit_qc: qc3,
            },
        ];

        assert!(RetainedFinalityPath::verify(&CHAIN, &pair, &vset, &b1, 2).is_ok());
        assert_eq!(
            RetainedFinalityPath::verify_ordinary(&CHAIN, &pair, &vset, &b1, 2).unwrap_err(),
            AncestryError::Context
        );
    }

    #[test]
    fn tampered_branch_intermediate_qc_and_unsigned_terminal_are_rejected() {
        let (keys, vset) = validators();
        let b1 = make_block(&vset, 0, 1, 1, QuorumCert::genesis(), b"b1", None);
        let qc1 = qc_over(&CHAIN, 0, b1.id(), Round(1), &keys, &vset);
        let b2 = make_block(&vset, 0, 2, 3, qc1, b"b2", None);
        let qc2 = qc_over(&CHAIN, 0, b2.id(), Round(3), &keys, &vset);
        let b3 = make_block(&vset, 0, 3, 4, qc2.clone(), b"b3", None);
        let qc3 = qc_over(&CHAIN, 0, b3.id(), Round(4), &keys, &vset);

        let linkage = CommitCert {
            block: b1.clone(),
            child: b2.clone(),
            commit_qc: qc2,
        };
        let terminal = CommitCert {
            block: b2,
            child: b3,
            commit_qc: qc3,
        };

        // Branch mismatch between row[0].child and row[1].block.
        let mut other_branch = terminal.clone();
        other_branch.block.payload_hash.0[0] ^= 1;
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &[linkage.clone(), other_branch], &vset, &b1, 2)
                .unwrap_err(),
            AncestryError::Proof
        );

        // Wrong intermediate QC (signs b3 instead of b2).
        let mut wrong_mid_qc = linkage.clone();
        wrong_mid_qc.commit_qc = terminal.commit_qc.clone();
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &[wrong_mid_qc, terminal.clone()], &vset, &b1, 2)
                .unwrap_err(),
            AncestryError::Proof
        );

        // Unsigned / empty terminal QC.
        let mut unsigned_terminal = terminal.clone();
        unsigned_terminal.commit_qc.agg = BlsAgg::empty();
        assert_eq!(
            RetainedFinalityPath::verify(
                &CHAIN,
                &[linkage.clone(), unsigned_terminal],
                &vset,
                &b1,
                2
            )
            .unwrap_err(),
            AncestryError::Context
        );

        // Cross-epoch terminal row rejected.
        let mut next_epoch_terminal = terminal;
        next_epoch_terminal.block.epoch = 1;
        next_epoch_terminal.child.epoch = 1;
        assert_eq!(
            RetainedFinalityPath::verify(&CHAIN, &[linkage, next_epoch_terminal], &vset, &b1, 2)
                .unwrap_err(),
            AncestryError::Context
        );
    }
}
