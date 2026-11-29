//! Candidate positive recovery evidence. This is not a view-change certificate:
//! no return value permits a new block, a new vote, or omission of a tip.
use crate::ConsensusCore;
use azbft_crypto::{
    aggregator::{verify_timeout_statements, BlsMultiSig, VoteAggregator},
    bls::{bls_verify, BlsPublicKey, BlsSignature},
    domain::Domain,
    keypair,
};
use azbft_types::*;
use borsh::{BorshDeserialize, BorshSerialize};

/// The view of the original vote, and the immutable ID it endorsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TipRef {
    pub view: Round,
    pub id: Hash,
}

/// No observation is Unknown, including after restart or eviction.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TailObservation {
    pub voter: NodeId,
    pub qc: TimeoutQcRef,
    pub tip: Option<TipRef>,
    pub signature: [u8; 96],
}

/// No independent signer list or QC references: those must come from the
/// companion, independently verified BLS TC. Slots are in its canonical order.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize)]
pub struct TailEvidence {
    pub tips: Vec<Option<TipRef>>,
    pub signature: [u8; 96],
}

/// No network decoder: the caller supplies an already-checked TC and at most
/// one fixed-size observation per actual signer. This module does not install it.
#[derive(Debug, PartialEq, Eq)]
pub enum TailKnowledge {
    NoPositiveAboveQc,
    ConflictingAtHighestView(Round),
    /// A reference to hydrate, not an authenticated body or a QC for this tip.
    Fetch(TipRef),
}

fn digest(
    ctx: (Hash, Hash),
    epoch: u64,
    round: Round,
    voter: NodeId,
    qc: TimeoutQcRef,
    tip: Option<TipRef>,
) -> Hash {
    // Deliberately distinct from the untagged certified-QC timeout preimage.
    // Both signers use the existing HSM TimeoutStatement operation.
    blake3_id(&(
        b"AZ/TailObservation/v1",
        ctx.0,
        ctx.1,
        epoch,
        round,
        voter,
        qc,
        tip,
    ))
}

impl ConsensusCore {
    /// May accompany an actual, locally emitted timeout after the vote fence
    /// closed. Never emit an absence attestation or sign a caller-chosen tip.
    pub fn local_tail_observation(&self, timeout: &Signed<Timeout>) -> Option<TailObservation> {
        let ctx = self.timeout_context?;
        let t = &timeout.inner;
        if t.epoch != self.epoch
            || t.sender != self.me
            || t.round != self.round
            || t.round != self.safety.last_voted_round
            || !self.stuck_in_round
            || t.high_qc.round > t.round
            || !self.authentic_timeout(t, &timeout.sig)
        {
            return None;
        }
        let tip = self
            .endorsements
            .as_ref()
            .and_then(|window| window.records().last())
            .map(|&(view, id)| TipRef { view, id });
        let qc = (&t.high_qc).into();
        let signature = self
            .signer
            .sign_bls_timeout(&digest(ctx, self.epoch, t.round, self.me, qc, tip).0)
            .try_into()
            .ok()?;
        Some(TailObservation {
            voter: self.me,
            qc,
            tip,
            signature,
        })
    }

    /// Aggregate only one valid observation per signer of an actual BLS TC.
    pub fn collect_tail_evidence(
        &self,
        tc: &TimeoutCert,
        reports: &[TailObservation],
    ) -> Option<TailEvidence> {
        let ctx = self.timeout_context?;
        let TimeoutProof::Statements {
            aggregate,
            reports: qcs,
        } = &tc.agg
        else {
            return None;
        };
        if reports.len() != aggregate.signers.len()
            || reports.len() > self.vset.len()
            || !self.accepts_timeout_cert(tc)
        {
            return None;
        }
        let mut sorted: Vec<_> = reports.iter().collect();
        sorted.sort_unstable_by_key(|r| r.voter);
        let mut signatures = Vec::with_capacity(sorted.len());
        for ((r, id), qc) in sorted.iter().zip(&aggregate.signers).zip(qcs) {
            if &r.voter != id || &r.qc != qc || !tip_in_view(r.tip, tc.round) {
                return None;
            }
            let key = BlsPublicKey::from_bytes(self.vset.bls_pubkey_of(id)?)?;
            let sig = BlsSignature::from_bytes(&r.signature)?;
            if !bls_verify(
                Domain::TimeoutStatement,
                &digest(ctx, self.epoch, tc.round, *id, *qc, r.tip).0,
                &sig,
                &key,
            ) {
                return None;
            }
            signatures.push((*id, r.signature.to_vec()));
        }
        let AggSig::Bls(proof) = BlsMultiSig::aggregate(&signatures) else {
            unreachable!()
        };
        Some(TailEvidence {
            tips: sorted.iter().map(|r| r.tip).collect(),
            signature: proof.agg_sig,
        })
    }

    /// Check the original TC, epoch/roster, per-signer attachments and quorum
    /// again at the receiver. Equal-view contradictory IDs deliberately block;
    /// sorting by hash is not a protocol rule for resolving equivocation.
    pub fn inspect_tail_evidence(
        &self,
        tc: &TimeoutCert,
        evidence: &TailEvidence,
    ) -> Option<TailKnowledge> {
        let ctx = self.timeout_context?;
        let TimeoutProof::Statements { aggregate, reports } = &tc.agg else {
            return None;
        };
        if evidence.tips.len() != aggregate.signers.len()
            || evidence.tips.len() > self.vset.len()
            || !self.accepts_timeout_cert(tc)
            || evidence.tips.iter().any(|tip| !tip_in_view(*tip, tc.round))
        {
            return None;
        }
        let statements: Vec<_> = aggregate
            .signers
            .iter()
            .zip(reports)
            .zip(&evidence.tips)
            .map(|((&id, &qc), &tip)| (id, digest(ctx, self.epoch, tc.round, id, qc, tip)))
            .collect();
        verify_timeout_statements(
            &BlsAgg {
                agg_sig: evidence.signature,
                signers: aggregate.signers.clone(),
            },
            &statements,
            &self.vset,
        )
        .ok()?;
        let highest = evidence
            .tips
            .iter()
            .flatten()
            .filter(|tip| tip.view > tc.high_qc.round)
            .map(|tip| tip.view)
            .max();
        let Some(view) = highest else {
            return Some(TailKnowledge::NoPositiveAboveQc);
        };
        let mut at = evidence
            .tips
            .iter()
            .flatten()
            .filter(|tip| tip.view == view);
        let first = *at.next()?;
        Some(if at.any(|t| *t != first) {
            TailKnowledge::ConflictingAtHighestView(view)
        } else {
            TailKnowledge::Fetch(first)
        })
    }

    /// Authenticate the fetched *original* proposal and a real vote from a
    /// TC reporter claiming this tip. Only fresh, direct or TC-justified
    /// original proposals attached to the TC high QC are understood here.
    /// No wall clock for historical validation and no permission to vote.
    pub fn authentic_reported_proposal(
        &self,
        tc: &TimeoutCert,
        evidence: &TailEvidence,
        p: &Signed<Proposal>,
        vote: &Signed<Vote>,
    ) -> bool {
        let Some(TailKnowledge::Fetch(tip)) = self.inspect_tail_evidence(tc, evidence) else {
            return false;
        };
        let TimeoutProof::Statements { aggregate, .. } = &tc.agg else {
            return false;
        };
        let b = &p.inner.block;
        if !aggregate
            .signers
            .iter()
            .zip(&evidence.tips)
            .any(|(id, x)| *id == vote.inner.voter && *x == Some(tip))
            || b.id() != tip.id
            || b.round != tip.view
            || b.epoch != self.epoch
            || vote.inner.block_id != tip.id
            || vote.inner.round != tip.view
            || vote.inner.epoch != self.epoch
            || TimeoutQcRef::from(&b.parent_qc) != TimeoutQcRef::from(&tc.high_qc)
            || !self.timeout_qc_in_this_epoch(&b.parent_qc)
            || self.proposal_leader(b) != Some(b.author)
        {
            return false;
        }
        let anchor = if b.parent_qc.round == Round(0) {
            self.chain_anchor
        } else {
            let Some(parent) = self.tree.get(&b.parent_qc.block_id) else {
                return false;
            };
            ChainAnchorV2::from_block(parent)
        };
        if validate_block_header_v2(b, anchor, None).is_err() || b.parent_qc.round >= b.round {
            return false;
        }
        let adjacent = b.parent_qc.round.0.checked_add(1) == Some(b.round.0);
        match &p.inner.last_round_tc {
            None if adjacent => (),
            Some(previous)
                if !adjacent
                    && previous.round.0.checked_add(1) == Some(b.round.0)
                    && TimeoutQcRef::from(&previous.high_qc)
                        == TimeoutQcRef::from(&b.parent_qc)
                    && self.accepts_timeout_cert(previous) => {}
            _ => return false,
        }
        let Some(author) = self.vset.pubkey_of(&b.author) else {
            return false;
        };
        let Some(key) = self
            .vset
            .bls_pubkey_of(&vote.inner.voter)
            .and_then(BlsPublicKey::from_bytes)
        else {
            return false;
        };
        let Some(sig) = BlsSignature::from_bytes(&vote.sig) else {
            return false;
        };
        keypair::verify(
            Domain::Proposal,
            &borsh::to_vec(&p.inner).expect("proposal"),
            &p.sig,
            author,
        ) && bls_verify(Domain::Vote, &vote_digest(&tip.id, tip.view).0, &sig, &key)
    }
}

fn tip_in_view(tip: Option<TipRef>, timed_out: Round) -> bool {
    tip.is_none_or(|t| t.view != Round(0) && t.view <= timed_out)
}
