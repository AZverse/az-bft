use super::{bounded_header, bounded_qc, roster_shape, Rejected};
use azbft_crypto::{aggregator::verify_agg, domain::Domain};
use azbft_types::{
    validate_block_header_v2, validator_set_hash, vote_digest, Block, ChainAnchorV2, CommitCert,
    Hash, QuorumCert, Round, ValidatorSet, BLOCK_HEADER_VERSION_V2,
};

/// A same-epoch path from a selected committed block to an independent finality proof.
///
/// A linkage row across a view change is not itself a commit certificate. Only
/// the exact terminal two-chain authorizes the ordinary prefix. Callers must
/// independently pin the network, roster and selected block; the proof carries
/// no authority to choose a new delivery, roster or reconfiguration.
pub struct OrdinaryFinalityPath<'a> {
    target: &'a CommitCert,
    roster: Hash,
}

impl<'a> OrdinaryFinalityPath<'a> {
    /// Authenticate the exact committed rows in order, excluding epoch changes.
    /// The caller supplies the existing maximum size for its durable batch.
    pub fn verify(
        rows: &'a [CommitCert],
        roster: &ValidatorSet,
        selected: &Block,
        maximum: usize,
    ) -> Result<Self, Rejected> {
        let first = rows.first().ok_or(Rejected::Proof)?;
        let terminal = rows.last().ok_or(Rejected::Proof)?;
        if rows.len() > maximum || !roster_shape(roster) {
            return Err(Rejected::Context);
        }
        let epoch = first.block.epoch;
        if rows.iter().any(|row| {
            row.block.epoch != epoch
                || row.child.epoch != epoch
                || row.block.reconfig.is_some()
                || row.child.reconfig.is_some()
                || row.block.header_version != BLOCK_HEADER_VERSION_V2
                || row.child.header_version != BLOCK_HEADER_VERSION_V2
                || row.block.round == Round(0)
                || row.block.height == 0
                || !bounded_header(&row.block, roster.len())
                || !bounded_header(&row.child, roster.len())
                || !bounded_qc(&row.commit_qc, roster.len())
        }) {
            return Err(Rejected::Context);
        }
        // Check variable-length header bounds before comparing or hashing.
        if &first.block != selected {
            return Err(Rejected::Branch);
        }
        if terminal.block.round.0.checked_add(1) != Some(terminal.child.round.0)
            || validate_block_header_v2(
                &terminal.child,
                ChainAnchorV2::from_block(&terminal.block),
                None,
            )
            .is_err()
            || !crate::verify_commit_cert(terminal, roster)
        {
            return Err(Rejected::Proof);
        }
        for pair in rows.windows(2) {
            let (row, next) = (&pair[0], &pair[1]);
            if row.child != next.block
                || row.child.round <= row.block.round
                || validate_block_header_v2(&row.child, ChainAnchorV2::from_block(&row.block), None)
                    .is_err()
                || !certifies(&row.child.parent_qc, &row.block, roster)
                || !certifies(&row.commit_qc, &row.child, roster)
            {
                return Err(Rejected::Proof);
            }
        }
        Ok(Self {
            target: first,
            roster: validator_set_hash(roster),
        })
    }

    pub fn is_for(&self, block: &Block, roster: &ValidatorSet) -> bool {
        &self.target.block == block && self.roster == validator_set_hash(roster)
    }

    pub(crate) fn covers_row(&self, cert: &CommitCert, roster: &ValidatorSet) -> bool {
        self.target == cert && self.roster == validator_set_hash(roster)
    }
}

fn certifies(qc: &QuorumCert, block: &Block, roster: &ValidatorSet) -> bool {
    qc.round == block.round
        && qc.round != Round(0)
        && qc.block_id == block.id()
        && verify_agg(
            &qc.agg,
            &vote_digest(&qc.block_id, qc.round),
            Domain::Vote,
            roster,
        )
        .is_ok()
}
