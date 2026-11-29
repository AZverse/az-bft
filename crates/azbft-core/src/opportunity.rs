//! Local projection of weighted *base* proposer opportunities. No missed counter,
//! penalty, serialized state import or consensus activation. A QC certifies a
//! block; a TC certifies reports, not absence of a vote or a committed block.
//! A vote signs block ID and round, not the genesis identity. The caller must
//! supply the trusted network configuration and its local certified history;
//! a QC alone does not distinguish two networks reusing identical signing
//! keys and identical block bytes.
use crate::{is_execution_reconfig, verify_epoch_change_cert, AggScheme, ConsensusCore};
use azbft_crypto::aggregator::{verify_vset_pops, verify_vset_transition};
use azbft_types::*;

pub mod interval;

const MAX_MEMBERS: usize = 100;

/// All fields are locally derived. Do not accept a projection or its hash from
/// a peer as a proof. In particular, existing vote digests do not sign counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpportunityFold {
    genesis: Hash,
    epoch: u64,
    epoch_start: Hash,
    start_header: ChainAnchorV2,
    roster: Hash,
    through: Round,
    counts: Vec<(NodeId, u64)>,
    tip: TimeoutQcRef,
    tip_header: ChainAnchorV2,
}

pub enum Witness<'a> {
    Quorum(&'a QuorumCert),
    Timeout(&'a TimeoutCert),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejected {
    Context,
    Predecessor,
    Gap,
    Proof,
    Branch,
    Invariant,
}

fn roster_shape(set: &ValidatorSet) -> bool {
    let ms = set.members();
    (1..=MAX_MEMBERS).contains(&ms.len())
        && ms.windows(2).all(|w| w[0].node_id < w[1].node_id)
        && ms.iter().all(|m| {
            m.stake > 0
                && m.pubkey.len() == 33
                && m.bls_pubkey.len() == 48
                && m.bls_pop.len() == 96
                && node_id_from_pubkey(&m.pubkey) == m.node_id
        })
        && ms
            .iter()
            .try_fold(0u64, |s, m| s.checked_add(m.stake))
            .is_some()
}

fn bounded_qc(q: &QuorumCert, members: usize) -> bool {
    if q.round == Round(0) {
        return *q == QuorumCert::genesis();
    }
    matches!(&q.agg,AggSig::Bls(a) if !a.signers.is_empty() && a.signers.len()<=members)
}

// Check variable-length fields before hashing a caller-supplied ECC header.
// This local calculator only supports the execution-derived reconfig shape.
fn bounded_header(b: &Block, members: usize) -> bool {
    bounded_qc(&b.parent_qc, members)
        && b.reconfig
            .as_ref()
            .is_none_or(|rc| is_execution_reconfig(rc) && roster_shape(&rc.next_set))
}

fn context(c: &ConsensusCore, genesis: Hash, roster: Hash) -> bool {
    c.agg_scheme() == AggScheme::Bls
        && c.leader_mode() == LeaderSchedule::StakeWeightedSkipAbsentParent
        && c.timeout_context == Some((genesis, roster))
        && roster_shape(&c.vset)
        && validator_set_hash(&c.vset) == roster
}

impl OpportunityFold {
    /// Start at the caller's independently trusted network genesis, initial
    /// roster digest and height-zero core, never at an arbitrary local tip.
    pub fn genesis(c: &ConsensusCore, genesis: Hash, roster: Hash) -> Result<Self, Rejected> {
        if c.epoch != 0
            || c.chain_anchor.height != 0
            || !context(c, genesis, roster)
            || !verify_vset_pops(&c.vset)
        {
            return Err(Rejected::Context);
        }
        Ok(Self::zero(c, genesis, genesis, roster))
    }

    fn zero(c: &ConsensusCore, genesis: Hash, epoch_start: Hash, roster: Hash) -> Self {
        Self::zero_at(c.epoch, &c.vset, genesis, epoch_start, c.chain_anchor, roster)
    }

    /// The historical equivalent of genesis(): these inputs must come from
    /// independently pinned genesis bytes, never a peer checkpoint.
    pub fn recorded_genesis(
        genesis: Hash,
        anchor: ChainAnchorV2,
        roster: &ValidatorSet,
    ) -> Result<Self, Rejected> {
        if anchor.height != 0 || !roster_shape(roster) || !verify_vset_pops(roster) {
            return Err(Rejected::Context);
        }
        Ok(Self::zero_at(0, roster, genesis, genesis, anchor, validator_set_hash(roster)))
    }

    fn zero_at(epoch: u64, set: &ValidatorSet, genesis: Hash, epoch_start: Hash, anchor: ChainAnchorV2, roster: Hash) -> Self {
        Self {
            genesis,
            epoch,
            epoch_start,
            start_header: anchor,
            roster,
            through: Round(0),
            counts: set.members().iter().map(|m| (m.node_id, 0)).collect(),
            tip: (&QuorumCert::genesis()).into(),
            tip_header: anchor,
        }
    }

    /// Genesis identity, epoch number, epoch start block identity, roster hash.
    pub fn domain(&self) -> (Hash, u64, Hash, Hash) {
        (self.genesis, self.epoch, self.epoch_start, self.roster)
    }
    pub fn through(&self) -> Round {
        self.through
    }
    pub fn counts(&self) -> &[(NodeId, u64)] {
        &self.counts
    }

    /// Local compare-and-advance token; not a signature, finality or fork choice.
    /// Equivalent signer subsets over an unchanged tip do not alter this cursor.
    pub fn cursor(&self) -> Hash {
        blake3_id(&(
            b"az/local-opportunity-fold/v1",
            self.domain(),
            self.start_header,
            self.through,
            &self.counts,
            self.tip,
            self.tip_header,
        ))
    }

    fn predecessor(&self, c: &ConsensusCore, expected: Hash) -> Result<(), Rejected> {
        if c.epoch != self.epoch
            || c.chain_anchor != self.start_header
            || !context(c, self.genesis, self.roster)
        {
            return Err(Rejected::Context);
        }
        if self.counts.len() != c.vset.len()
            || self
                .counts
                .iter()
                .zip(c.vset.members())
                .any(|(row, m)| row.0 != m.node_id)
            || self
                .counts
                .iter()
                .try_fold(0u64, |s, row| s.checked_add(row.1))
                != Some(self.through.0)
        {
            return Err(Rejected::Invariant);
        }
        if self.cursor() != expected {
            return Err(Rejected::Predecessor);
        }
        Ok(())
    }

    /// Consume exactly one QC or latest-domain TC next to the supplied local
    /// prefix. Never loop over missing rounds. Some valid consensus paths are
    /// deliberately not projectable from this cursor (e.g. a lower TC high QC):
    /// fail closed instead of treating an unavailable path as zero opportunity.
    pub fn advance(
        &self,
        c: &ConsensusCore,
        expected: Hash,
        w: Witness<'_>,
    ) -> Result<Self, Rejected> {
        self.predecessor(c, expected)?;
        let round = match &w {
            Witness::Quorum(q) => q.round,
            Witness::Timeout(t) => t.round,
        };
        if self.through.0.checked_add(1) != Some(round.0) {
            return Err(Rejected::Gap);
        }
        let mut next = self.clone();
        let n = c.vset.len();
        match w {
            Witness::Quorum(q) => {
                if !bounded_qc(q, n) || !c.timeout_qc_in_this_epoch(q) {
                    return Err(Rejected::Proof);
                }
                let b = c.tree.get(&q.block_id).ok_or(Rejected::Proof)?;
                if TimeoutQcRef::from(&b.parent_qc) != self.tip {
                    return Err(Rejected::Branch);
                }
                if !bounded_header(b, n)
                    || !c.timeout_qc_in_this_epoch(&b.parent_qc)
                    || validate_block_header_v2(b, self.tip_header, None).is_err()
                    || c.proposal_leader(b) != Some(b.author)
                {
                    return Err(Rejected::Proof);
                }
                next.tip = q.into();
                next.tip_header = ChainAnchorV2::from_block(b);
            }
            Witness::Timeout(t) => {
                if TimeoutQcRef::from(&t.high_qc) != self.tip {
                    return Err(Rejected::Branch);
                }
                if !bounded_qc(&t.high_qc, n) || !c.accepts_timeout_cert(t) {
                    return Err(Rejected::Proof);
                }
            }
        }
        let id = c.vset.leader_weighted(round);
        let i = next
            .counts
            .binary_search_by_key(&id, |row| row.0)
            .map_err(|_| Rejected::Invariant)?;
        next.counts[i].1 = next.counts[i].1.checked_add(1).ok_or(Rejected::Invariant)?;
        next.through = round;
        Ok(next)
    }

    /// From the old prefix AT the reconfig block, use its consecutive,
    /// BLS-certified child as commitment evidence, not another opportunity in
    /// the new epoch. The caller supplies the independently execution-authorized
    /// next roster and its configured core; an ECC alone is not execution proof.
    pub fn next_epoch(
        &self,
        old: &ConsensusCore,
        expected: Hash,
        ecc: &EpochChangeCert,
        new: &ConsensusCore,
        authorized_roster: Hash,
    ) -> Result<Self, Rejected> {
        self.predecessor(old, expected)?;
        let b = &ecc.reconfig_block;
        let child = &ecc.child_block;
        let rc = b.reconfig.as_ref().ok_or(Rejected::Proof)?;
        if !bounded_header(b, old.vset.len()) || !bounded_header(child, old.vset.len()) {
            return Err(Rejected::Proof);
        }
        if self.epoch.checked_add(1) != Some(new.epoch)
            || new.chain_anchor != self.tip_header
            || !context(new, self.genesis, authorized_roster)
            || rc.next_set != new.vset
            || !verify_vset_transition(&old.vset, &new.vset)
        {
            return Err(Rejected::Context);
        }
        if self.through != b.round || self.tip.round != b.round || self.tip.block_id != b.id() {
            return Err(Rejected::Branch);
        }
        if b.round.0.checked_add(1) != Some(child.round.0)
            || !bounded_qc(&ecc.commit_qc, old.vset.len())
            || validate_block_header_v2(child, self.tip_header, None).is_err()
            || old.proposal_leader(child) != Some(child.author)
            || !verify_epoch_change_cert(ecc, &old.vset, self.epoch)
        {
            return Err(Rejected::Proof);
        }
        Ok(Self::zero(
            new,
            self.genesis,
            self.tip.block_id,
            authorized_roster,
        ))
    }
}

#[cfg(test)]
mod tests;
