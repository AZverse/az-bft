use crate::{tail_evidence::TailEvidence, ConsensusCore};
use azbft_crypto::{
    aggregator::{verify_vset_pops, BlsMultiSig, VoteAggregator},
    domain::Domain,
};
use azbft_types::*;

impl ConsensusCore {
    /// Checks quorum signatures on a view-specific non-endorsement statement.
    /// Uses the receiver's installed TC and reauthenticates its selected tip;
    /// a caller-supplied target or independently valid parent QC is insufficient.
    /// Success is not permission to propose, vote, unlock or infer absence.
    pub fn verifies_nec(
        &self,
        side: &TailEvidence,
        proposal: &Signed<Proposal>,
        vote: &Signed<Vote>,
        negatives: &BlsAgg,
    ) -> bool {
        let (Some((genesis, roster)), Some(tc)) = (self.timeout_context, self.high_tc.as_ref())
        else {
            return false;
        };
        let TimeoutProof::Statements { aggregate, .. } = &tc.agg else {
            return false;
        };
        if tc.round.0.checked_add(1) != Some(self.round.0)
            || negatives.signers.is_empty()
            || negatives.signers.len() > self.vset.len()
            || roster != validator_set_hash(&self.vset)
            || !verify_vset_pops(&self.vset)
            || !self.authentic_reported_proposal(tc, side, proposal, vote)
        {
            return false;
        }
        // If a signer in this proof also authenticated this exact positive in
        // the same selected report set, the supplied evidence contradicts itself.
        let b = &proposal.inner.block;
        let id = b.id();
        let endorsed = vote.inner.round;
        if aggregate
            .signers
            .iter()
            .zip(&side.tips)
            .any(|(who, observed)| {
                observed.is_some_and(|t| t.id == id && t.view == endorsed)
                    && negatives.signers.binary_search(who).is_ok()
            })
        {
            return false;
        }
        // Bind the exact proof, not just the winning tip. A co-valid TC or
        // sidecar for this same block requires its own non-endorsement quorum.
        let selection = blake3_id(&(b"AZ/NESelection/v1", tc, side));
        let digest = blake3_id(&(
            b"AZ/NoEndorsement/v1",
            genesis,
            self.epoch,
            roster,
            id,
            endorsed,
            TimeoutQcRef::from(&b.parent_qc),
            tc.round,
            selection,
            self.round,
        ));
        BlsMultiSig::verify(
            &AggSig::Bls(negatives.clone()),
            &digest,
            Domain::NoEndorsement,
            &self.vset,
        )
        .is_ok()
    }
}
