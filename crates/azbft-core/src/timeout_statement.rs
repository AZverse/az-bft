//! Latest timeout certificates authenticate a certified high QC per signer.
//! An uncertified proposal tip and a non-endorsement certificate are different
//! objects: neither is certified by this proof.
use crate::state::ConsensusCore;
use azbft_crypto::aggregator::{
    verify_agg, verify_timeout_statements, BlsMultiSig, VoteAggregator,
};
use azbft_crypto::bls::{bls_verify, BlsPublicKey, BlsSignature};
use azbft_crypto::domain::Domain;
use azbft_types::*;

#[cfg(test)]
mod tests;

fn statement(
    context: (Hash, Hash),
    epoch: u64,
    round: Round,
    signer: NodeId,
    qc: TimeoutQcRef,
) -> Hash {
    timeout_statement_digest(context.0, context.1, epoch, round, signer, qc)
}

fn authenticated_qc(qc: &QuorumCert, vset: &ValidatorSet) -> bool {
    if qc.round == Round(0) {
        return *qc == QuorumCert::genesis();
    }
    matches!(qc.agg, AggSig::Bls(_))
        && verify_agg(
            &qc.agg,
            &vote_digest(&qc.block_id, qc.round),
            Domain::Vote,
            vset,
        )
        .is_ok()
}

/// Verify a terminal timeout witness against the exact retained committed
/// parent and certified target, not against the receiving node's live round.
/// The caller must supply the genesis pin and authenticated historical roster.
pub fn verify_recorded_terminal_timeout(
    genesis: Hash,
    genesis_anchor: ChainAnchorV2,
    roster: &ValidatorSet,
    previous: Option<&Block>,
    target: &CommitCert,
    tc: &TimeoutCert,
) -> bool {
    verify_recorded_target(genesis_anchor, roster, previous, target)
        && verify_recorded_timeout_binding(genesis, roster, &target.block, tc)
}

pub(crate) fn verify_recorded_timeout_binding(
    genesis: Hash,
    roster: &ValidatorSet,
    block: &Block,
    tc: &TimeoutCert,
) -> bool {
    let qc = &block.parent_qc;
    tc.round.0.checked_add(1) == Some(block.round.0)
        && qc.round.0.checked_add(1).is_some_and(|next| block.round.0 > next)
        && TimeoutQcRef::from(&tc.high_qc) == TimeoutQcRef::from(qc)
        && authenticated_qc(&tc.high_qc, roster)
        && timeout_reports_match(tc, (genesis, validator_set_hash(roster)), block.epoch, roster)
}

/// Common finalized-target check for adjacent and timeout-separated children.
/// The caller pins the historical roster and predecessor independently.
pub(crate) fn verify_recorded_target(
    genesis_anchor: ChainAnchorV2,
    roster: &ValidatorSet,
    previous: Option<&Block>,
    target: &CommitCert,
) -> bool {
    target.block.round.0.checked_add(1) == Some(target.child.round.0)
        && verify_recorded_target_link(genesis_anchor, roster, previous, target)
        && crate::verify_commit_cert(target, roster)
}

/// Check the weighted proposer and independently pinned predecessor. Does not
/// prove finality by itself: the caller must separately authenticate the row.
pub(crate) fn verify_recorded_target_link(
    genesis_anchor: ChainAnchorV2,
    roster: &ValidatorSet,
    previous: Option<&Block>,
    target: &CommitCert,
) -> bool {
    let block = &target.block;
    let qc = &block.parent_qc;
    if roster.is_empty()
        || roster.len() > 100
        || block.height == 0
        || qc.round >= block.round
        || block.round >= target.child.round
        || block.epoch != target.child.epoch
        || validate_block_header_v2(&target.child, ChainAnchorV2::from_block(block), None).is_err()
        || !authenticated_qc(qc, roster)
    {
        return false;
    }
    let schedule = LeaderSchedule::StakeWeightedSkipAbsentParent;
    let author = match previous {
        None if block.height == 1 && block.epoch == 0 && genesis_anchor.height == 0
            && *qc == QuorumCert::genesis()
            && validate_block_header_v2(block, genesis_anchor, None).is_ok() =>
        {
            roster.leader_weighted(block.round)
        }
        Some(parent) if validate_block_header_v2(block, ChainAnchorV2::from_block(parent), None).is_ok() => {
            if *qc == QuorumCert::genesis() {
                if parent.epoch.checked_add(1) != Some(block.epoch)
                    || !parent.reconfig.as_ref().is_some_and(|rc| {
                        crate::is_execution_reconfig(rc) && &rc.next_set == roster
                    })
                {
                    return false;
                }
                roster.leader_weighted(block.round)
            } else {
                if parent.epoch != block.epoch || parent.reconfig.is_some()
                    || parent.round != qc.round || parent.id() != qc.block_id
                {
                    return false;
                }
                roster.leader_after(block.round, schedule, Some(&parent.parent_qc), Some(parent.author))
            }
        }
        _ => return false,
    };
    let expected_child = roster.leader_after(
        target.child.round, schedule, Some(qc), Some(block.author),
    );
    block.author == author
        && target.child.author == expected_child
        && matches!(target.child.parent_qc.agg, AggSig::Bls(_))
        && matches!(target.commit_qc.agg, AggSig::Bls(_))
}

fn timeout_reports_match(tc: &TimeoutCert, ctx: (Hash, Hash), epoch: u64, vset: &ValidatorSet) -> bool {
    let TimeoutProof::Statements { aggregate, reports } = &tc.agg else {
        return false;
    };
    if reports.len() != aggregate.signers.len()
        || reports.len() > vset.len()
        || reports.iter().any(|q| {
            q.round > tc.round || (q.round == Round(0) && q.block_id != Hash::default())
        })
        || reports.iter().max().copied() != Some((&tc.high_qc).into())
    {
        return false;
    }
    let statements = aggregate
        .signers
        .iter()
        .zip(reports)
        .map(|(id, q)| (*id, statement(ctx, epoch, tc.round, *id, *q)))
        .collect::<Vec<_>>();
    verify_timeout_statements(aggregate, &statements, vset).is_ok()
}

impl ConsensusCore {
    pub(crate) fn timeout_qc_in_this_epoch(&self, qc: &QuorumCert) -> bool {
        if qc.round == Round(0) {
            return *qc == QuorumCert::genesis();
        }
        // Vote signatures cover the block ID and round; the block whose ID
        // they certify supplies the epoch. A roster can survive an epoch roll,
        // so a valid signature under the current keys alone is not sufficient.
        self.tree
            .get(&qc.block_id)
            .is_some_and(|block| block.epoch == self.epoch && block.round == qc.round)
            && authenticated_qc(qc, &self.vset)
    }

    pub(crate) fn sign_timeout(&self, t: &Timeout) -> Vec<u8> {
        match self.timeout_context {
            None => self
                .signer
                .sign(Domain::Timeout, &timeout_digest(t.epoch, t.round).0),
            Some(ctx) => self.signer.sign_bls_timeout(
                &statement(ctx, t.epoch, t.round, t.sender, (&t.high_qc).into()).0,
            ),
        }
    }

    pub(crate) fn authentic_timeout(&self, t: &Timeout, sig: &[u8]) -> bool {
        match self.timeout_context {
            None => self.vset.pubkey_of(&t.sender).is_some_and(|key| {
                azbft_crypto::keypair::verify(
                    Domain::Timeout,
                    &timeout_digest(t.epoch, t.round).0,
                    sig,
                    key,
                )
            }),
            Some(ctx) => {
                let Some(key) = self
                    .vset
                    .bls_pubkey_of(&t.sender)
                    .and_then(BlsPublicKey::from_bytes)
                else {
                    return false;
                };
                let Some(sig) = BlsSignature::from_bytes(sig) else {
                    return false;
                };
                bls_verify(
                    Domain::TimeoutStatement,
                    &statement(ctx, t.epoch, t.round, t.sender, (&t.high_qc).into()).0,
                    &sig,
                    &key,
                ) && self.timeout_qc_in_this_epoch(&t.high_qc)
            }
        }
    }

    pub(crate) fn accepts_timeout_cert(&self, tc: &TimeoutCert) -> bool {
        let Some(ctx) = self.timeout_context else {
            return tc.agg.legacy_aggregate().is_some_and(|agg| {
                verify_agg(
                    &agg,
                    &timeout_digest(self.epoch, tc.round),
                    Domain::Timeout,
                    &self.vset,
                )
                .is_ok()
            });
        };
        self.timeout_qc_in_this_epoch(&tc.high_qc) && self.bls_timeout_reports_match(tc, ctx)
    }

    /// Authenticating the reports is independent of owning the certified
    /// block. It does not establish the block's epoch or connect its ancestry.
    fn bls_timeout_reports_match(&self, tc: &TimeoutCert, ctx: (Hash, Hash)) -> bool {
        timeout_reports_match(tc, ctx, self.epoch, &self.vset)
    }

    /// Admission to fetch an unknown parent, never permission
    /// to vote. The host separately checks the author's signature before
    /// staging; after hydration the full proposal and epoch checks still run.
    pub fn permits_pending_ancestry(&self, proposal: &Proposal) -> bool {
        let b = &proposal.block;
        let parent = &b.parent_qc;
        // Match process_qc: the parent's own witness chooses its verification
        // scheme. An attached Latest timeout certificate has a stricter rule.
        if b.epoch != self.epoch
            || parent.round == Round(0)
            || verify_agg(
                &parent.agg,
                &vote_digest(&parent.block_id, parent.round),
                Domain::Vote,
                &self.vset,
            )
            .is_err()
        {
            return false;
        }
        let Some(ctx) = self.timeout_context else {
            // Preserve existing recovery admission for prior genesis modes.
            return true;
        };
        if b.round <= parent.round {
            return false;
        }
        if parent.round.0.checked_add(1) == Some(b.round.0) {
            return proposal.last_round_tc.is_none();
        }
        let Some(tc) = &proposal.last_round_tc else {
            return false;
        };
        tc.round.0.checked_add(1) == Some(b.round.0)
            && tc.high_qc.round == parent.round && tc.high_qc.block_id == parent.block_id
            // Different valid quorum subsets can certify the same block.
            && ((matches!(parent.agg, AggSig::Bls(_)) && tc.high_qc.agg == parent.agg)
                || authenticated_qc(&tc.high_qc, &self.vset))
            && self.bls_timeout_reports_match(tc, ctx)
    }
}

pub(crate) fn collect_proof(
    entries: &[(NodeId, Vec<u8>, QuorumCert)],
    latest: bool,
) -> TimeoutProof {
    use azbft_crypto::aggregator::SecpMultiSig;
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_unstable_by_key(|(id, _, _)| *id);
    let sigs = sorted
        .iter()
        .map(|(id, sig, _)| (*id, sig.clone()))
        .collect::<Vec<_>>();
    if !latest {
        return SecpMultiSig::aggregate(&sigs).into();
    }
    let AggSig::Bls(aggregate) = BlsMultiSig::aggregate(&sigs) else {
        unreachable!("BLS aggregator")
    };
    TimeoutProof::Statements {
        aggregate,
        reports: sorted.iter().map(|(_, _, q)| q.into()).collect(),
    }
}
