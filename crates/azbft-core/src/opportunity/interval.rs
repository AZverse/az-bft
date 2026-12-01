//! A committed interval contains every *nominal* base slot in (previous, target].
//! This is not evidence of intermediate timeouts, votes, or participation. Work
//! is bounded per slice, not per legal interval. No production or wire consumer.
use super::*;
use std::num::NonZeroU16;

mod ancestry;
pub use ancestry::OrdinaryFinalityPath;
pub mod closing;
pub use crate::timeout_statement::verify_recorded_terminal_timeout;

pub const MAX_SLOTS_PER_SLICE: u16 = 1024;

/// Match the terminal TC to the exact target and its parent. The driver
/// may retain this witness only after the running core admits the proposal.
pub fn authentic_terminal_timeout(c: &ConsensusCore, block: &Block, tc: &TimeoutCert) -> bool {
    c.timeout_context.is_some()
        && block.epoch == c.epoch
        && block.parent_qc.round.0.checked_add(1) != Some(block.round.0)
        && tc.round.0.checked_add(1) == Some(block.round.0)
        && TimeoutQcRef::from(&tc.high_qc) == TimeoutQcRef::from(&block.parent_qc)
        && bounded_qc(&tc.high_qc, c.vset.len())
        && c.accepts_timeout_cert(tc)
}

/// Opaque local scratch. Progress alone is not a recoverable trust anchor.
/// No public constructor accepts partially computed counts or serialized state.
///
/// ```compile_fail
/// use azbft_core::opportunity::interval::Scan;
/// let _: Scan = borsh::from_slice(&[0u8; 32]).unwrap();
/// ```
pub struct Scan {
    shape: OpportunityFold,
    set: ValidatorSet,
    source: Hash,
    target: TimeoutQcRef,
    target_header: ChainAnchorV2,
}

pub enum Slice {
    Pending(Scan),
    Complete(NominalPrefix),
}

/// Locally derived **nominal** counts for one exact committed block. Kept
/// distinct from the one-certificate-per-view type. No conversion back, no
/// deserializer, no independent signed cumulative checkpoint.
#[derive(Clone)]
pub struct NominalPrefix {
    shape: OpportunityFold,
    source: Hash,
}

enum RetainedProof<'a> {
    Direct(Option<&'a EpochChangeCert>),
    Ancestor(&'a OrdinaryFinalityPath<'a>),
}

impl Scan {
    /// The same nominal interval, driven by retained finality rather than a
    /// mutable live block tree. The caller selects the exact committed row,
    /// supplies the pinned roster, and holds the preceding opaque fold.
    pub fn start_recorded(
        base: &OpportunityFold,
        roster: &ValidatorSet,
        expected_base: Hash,
        expected_target: Hash,
        previous: Option<&Block>,
        cc: &CommitCert,
        last_tc: Option<&TimeoutCert>,
    ) -> Result<Self, Rejected> {
        Self::start_recorded_inner(
            base, roster, expected_base, expected_target, previous, cc, last_tc,
            RetainedProof::Direct(None),
        )
    }

    /// Weighted accounting for an ordinary block finalized by a later
    /// two-chain. Requires its exact authenticated path in addition to its
    /// own proposer, parent and terminal timeout checks.
    #[allow(clippy::too_many_arguments)]
    pub fn start_recorded_ancestor(
        base: &OpportunityFold,
        roster: &ValidatorSet,
        expected_base: Hash,
        expected_target: Hash,
        previous: Option<&Block>,
        cc: &CommitCert,
        last_tc: Option<&TimeoutCert>,
        proof: &OrdinaryFinalityPath<'_>,
    ) -> Result<Self, Rejected> {
        Self::start_recorded_inner(
            base, roster, expected_base, expected_target, previous, cc, last_tc,
            RetainedProof::Ancestor(proof),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_recorded_inner(
        base: &OpportunityFold,
        roster: &ValidatorSet,
        expected_base: Hash,
        expected_target: Hash,
        previous: Option<&Block>,
        cc: &CommitCert,
        last_tc: Option<&TimeoutCert>,
        proof: RetainedProof<'_>,
    ) -> Result<Self, Rejected> {
        let closing = match proof {
            RetainedProof::Direct(ecc) => ecc,
            RetainedProof::Ancestor(_) => None,
        };
        let n = roster.len();
        if !roster_shape(roster)
            || validator_set_hash(roster) != base.roster
            || base.epoch != cc.block.epoch
            || base.epoch != cc.child.epoch
            || cc.block.reconfig.is_some() != closing.is_some()
        {
            return Err(Rejected::Context);
        }
        if base.cursor() != expected_base {
            return Err(Rejected::Predecessor);
        }
        if !bounded_header(&cc.block, n)
            || !bounded_header(&cc.child, n)
            || !bounded_qc(&cc.commit_qc, n)
            || previous.is_some_and(|b| !bounded_header(b, if b.epoch == base.epoch { n } else { MAX_MEMBERS }))
        {
            return Err(Rejected::Proof);
        }
        let anchor_matches = match previous {
            None => base.tip.round == Round(0) && base.tip_header.height == 0,
            Some(b) => {
                ChainAnchorV2::from_block(b) == base.tip_header
                    && if base.tip.round == Round(0) {
                        b.id() == base.epoch_start
                    } else {
                        b.id() == base.tip.block_id && b.round == base.tip.round
                    }
            }
        };
        if !anchor_matches
            || base.through != base.tip.round
            || cc.block.round <= base.through
            || cc.block.id() != expected_target
            || TimeoutQcRef::from(&cc.block.parent_qc) != base.tip
        {
            return Err(Rejected::Branch);
        }
        let finality = match proof {
            RetainedProof::Direct(_) => crate::timeout_statement::verify_recorded_target(
                base.start_header, roster, previous, cc,
            ),
            RetainedProof::Ancestor(path) => path.covers_row(cc, roster)
                && crate::timeout_statement::verify_recorded_target_link(
                    base.start_header, roster, previous, cc,
                ),
        };
        let adjacent = base.through.0.checked_add(1) == Some(cc.block.round.0);
        let timeout = match (adjacent, last_tc) {
            (true, None) => true,
            (false, Some(tc)) if bounded_qc(&tc.high_qc, n) =>
                crate::timeout_statement::verify_recorded_timeout_binding(
                    base.genesis, roster, &cc.block, tc,
                ),
            _ => false,
        };
        if !finality || !timeout {
            return Err(Rejected::Proof);
        }
        if let Some(ecc) = closing {
            if !crate::verify_epoch_change_cert(ecc, roster, base.epoch) {
                return Err(Rejected::Proof);
            }
        }
        Ok(Self {
            shape: base.clone(),
            set: roster.clone(),
            source: expected_base,
            target: (&cc.child.parent_qc).into(),
            target_header: ChainAnchorV2::from_block(&cc.block),
        })
    }

    /// Start only at an anchored local prefix ending at its QC tip, never
    /// after uncommitted timeout-only progress. The verified direct two-chain
    /// commit authenticates the target and thus its immediate ancestor. The
    /// expected target is the immutable block ID independently selected by the
    /// caller's finality pipeline. Neither a tip-shaped hash nor single QC suffices.
    pub fn start(
        base: &OpportunityFold,
        c: &ConsensusCore,
        expected_base: Hash,
        expected_target: Hash,
        cc: &CommitCert,
        last_tc: Option<&TimeoutCert>,
    ) -> Result<Self, Rejected> {
        Self::start_checked(base, c, expected_base, expected_target, cc, last_tc, None)
    }

    // The ordinary V1 path never supplies an ECC. Only the distinct closing
    // producer can select a reconfiguration after matching the exact event.
    fn start_checked(
        base: &OpportunityFold,
        c: &ConsensusCore,
        expected_base: Hash,
        expected_target: Hash,
        cc: &CommitCert,
        last_tc: Option<&TimeoutCert>,
        close: Option<&EpochChangeCert>,
    ) -> Result<Self, Rejected> {
        base.predecessor(c, expected_base)?;
        let b = &cc.block;
        let child = &cc.child;
        let n = c.vset.len();
        if !bounded_header(b, n)
            || !bounded_header(child, n)
            || !bounded_qc(&cc.commit_qc, n)
            || b.round.0.checked_add(1) != Some(child.round.0)
        {
            return Err(Rejected::Proof);
        }
        if b.epoch != base.epoch || child.epoch != base.epoch {
            return Err(Rejected::Context);
        }
        if base.through != base.tip.round
            || b.round <= base.through
            || b.id() != expected_target
            || TimeoutQcRef::from(&b.parent_qc) != base.tip
        {
            return Err(Rejected::Branch);
        }
        if base.tip.round != Round(0) {
            let parent = c.tree.get(&base.tip.block_id).ok_or(Rejected::Proof)?;
            // The closing block is not followed by ordinary accounting in
            // this epoch. The user of a new epoch must start at its ECC anchor.
            if parent.reconfig.is_some() {
                return Err(Rejected::Context);
            }
        }
        if b.reconfig.is_some() != close.is_some() {
            return Err(Rejected::Context);
        }
        if c.tree.get(&expected_target) != Some(b)
            || !c.timeout_qc_in_this_epoch(&b.parent_qc)
            || validate_block_header_v2(b, base.tip_header, None).is_err()
            || validate_block_header_v2(child, ChainAnchorV2::from_block(b), None).is_err()
            || c.proposal_leader(b) != Some(b.author)
            || c.proposal_leader(child) != Some(child.author)
            || !match close {
                Some(ecc) => verify_epoch_change_cert(ecc, &c.vset, base.epoch),
                None => crate::verify_commit_cert(cc, &c.vset),
            }
        {
            return Err(Rejected::Proof);
        }
        match (base.through.0.checked_add(1) == Some(b.round.0), last_tc) {
            (true, None) => {}
            (false, Some(tc)) if authentic_terminal_timeout(c, b, tc) => {}
            _ => return Err(Rejected::Proof),
        }
        Ok(Self {
            shape: base.clone(),
            set: c.vset.clone(),
            source: expected_base,
            target: (&child.parent_qc).into(),
            target_header: ChainAnchorV2::from_block(b),
        })
    }

    /// Progress for scheduling only. No intermediate tally or prefix export.
    pub fn processed_through(&self) -> Round {
        self.shape.through
    }

    /// At most 1024 PRF evaluations, even for u16::MAX requested slots.
    /// A call cannot change the target, historical roster, predecessor or rule.
    pub fn work(mut self, budget: NonZeroU16) -> Result<Slice, Rejected> {
        let remaining = self
            .target
            .round
            .0
            .checked_sub(self.shape.through.0)
            .ok_or(Rejected::Invariant)?;
        let take = remaining.min(u64::from(budget.get().min(MAX_SLOTS_PER_SLICE)));
        for _ in 0..take {
            let r = Round(
                self.shape
                    .through
                    .0
                    .checked_add(1)
                    .ok_or(Rejected::Invariant)?,
            );
            let id = self.set.leader_weighted(r);
            let i = self
                .shape
                .counts
                .binary_search_by_key(&id, |row| row.0)
                .map_err(|_| Rejected::Invariant)?;
            self.shape.counts[i].1 = self.shape.counts[i]
                .1
                .checked_add(1)
                .ok_or(Rejected::Invariant)?;
            self.shape.through = r;
        }
        if self.shape.through != self.target.round {
            return Ok(Slice::Pending(self));
        }
        if self
            .shape
            .counts
            .iter()
            .try_fold(0u64, |s, row| s.checked_add(row.1))
            != Some(self.target.round.0)
        {
            return Err(Rejected::Invariant);
        }
        self.shape.tip = self.target;
        self.shape.tip_header = self.target_header;
        Ok(Slice::Complete(NominalPrefix {
            shape: self.shape,
            source: self.source,
        }))
    }
}

impl NominalPrefix {
    pub fn domain(&self) -> (Hash, u64, Hash, Hash) {
        self.shape.domain()
    }
    pub fn counts(&self) -> &[(NodeId, u64)] {
        self.shape.counts()
    }
    pub fn through(&self) -> Round {
        self.shape.through()
    }
    pub fn anchor(&self) -> (Hash, ChainAnchorV2) {
        (self.shape.tip.block_id, self.shape.tip_header)
    }
    /// For compare-and-swap by the caller; these are local consistency tokens.
    pub fn source_cursor(&self) -> Hash {
        self.source
    }
    pub fn cursor(&self) -> Hash {
        self.shape.cursor()
    }
    pub fn start_next(
        &self,
        c: &ConsensusCore,
        expected_base: Hash,
        expected_target: Hash,
        cc: &CommitCert,
        tc: Option<&TimeoutCert>,
    ) -> Result<Scan, Rejected> {
        Scan::start(&self.shape, c, expected_base, expected_target, cc, tc)
    }

    pub fn start_next_recorded(
        &self,
        roster: &ValidatorSet,
        expected_base: Hash,
        expected_target: Hash,
        previous: &Block,
        cc: &CommitCert,
        tc: Option<&TimeoutCert>,
    ) -> Result<Scan, Rejected> {
        Scan::start_recorded(
            &self.shape, roster, expected_base, expected_target, Some(previous), cc, tc,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_next_recorded_ancestor(
        &self,
        roster: &ValidatorSet,
        expected_base: Hash,
        expected_target: Hash,
        previous: &Block,
        cc: &CommitCert,
        tc: Option<&TimeoutCert>,
        proof: &OrdinaryFinalityPath<'_>,
    ) -> Result<Scan, Rejected> {
        Scan::start_recorded_ancestor(
            &self.shape, roster, expected_base, expected_target, Some(previous), cc, tc, proof,
        )
    }
}
