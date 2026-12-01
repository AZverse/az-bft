//! BLS12-381 certificate aggregation and verification.
//!
//! Every certificate is one 96-byte BLS aggregate plus a signer bitmap over the
//! validator set's member indices:
//!
//! * a [`BlsAgg`] (QCs, app-hash certificates) aggregates signatures over one
//!   message and is checked with one fast-aggregate-verify;
//! * a [`TimeoutCert`] aggregates signatures over one message *per group*
//!   (signers grouped by the high-QC/tip ranks they signed) and is checked with
//!   one distinct-message aggregate verification.
//!
//! Soundness of same-message aggregation requires every member key to carry a
//! valid proof of possession; [`verify_vset_pops`] enforces that for every
//! member, and hosts must apply it to any validator set they adopt.

use crate::bls::{
    aggregate_pubkeys, aggregate_signatures, aggregate_verify_distinct, fast_aggregate_verify,
    pop_verify, BlsPublicKey, BlsSignature,
};
use crate::domain::Domain;
use azbft_types::{
    cert::{BlsAgg, SignerBitmap, TcGroup, TimeoutCert, TimeoutInfo},
    ids::{Hash, NodeId},
    timeout_digest, vote_digest, QuorumCert, Round, ValidatorSet,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AggError {
    #[error("below quorum: {got} < {need}")]
    BelowQuorum { got: u64, need: u64 },
    #[error("signer index {0} has no usable BLS key")]
    UnknownSigner(usize),
    #[error("aggregate signature does not verify")]
    BadSig,
    #[error("signer {0:?} appears more than once")]
    Duplicate(NodeId),
    /// A bitmap that is not the canonical encoding for the validator set.
    #[error("non-canonical signer bitmap")]
    NonCanonical,
    /// Bytes that do not decode, or a certificate shape this version rejects.
    #[error("malformed certificate: {0}")]
    Malformed(&'static str),
}

/// Aggregate per-validator signatures into a [`BlsAgg`].
///
/// Entries naming a non-member, repeating a member, or carrying bytes that do
/// not decode as a signature are skipped (they cannot be collected, verified
/// signatures). Two honest formers over the same signer set produce
/// byte-identical output: the bitmap is canonical and BLS aggregation is order
/// independent. Returns `None` when nothing usable remains.
pub fn aggregate(vset: &ValidatorSet, sigs: &[(NodeId, Vec<u8>)]) -> Option<BlsAgg> {
    let started = crate::perf::start();
    let mut indices = Vec::with_capacity(sigs.len());
    let mut parsed = Vec::with_capacity(sigs.len());
    for (id, bytes) in sigs {
        let Some(index) = vset.index_of(id) else {
            continue;
        };
        if indices.contains(&index) {
            continue;
        }
        let Some(sig) = BlsSignature::from_bytes(bytes) else {
            continue;
        };
        indices.push(index);
        parsed.push(sig);
    }
    let agg_sig = aggregate_signatures(&parsed)?.to_bytes();
    let signers = SignerBitmap::from_indices(vset.len(), indices)?;
    crate::perf::record_qc_aggregate(started);
    Some(BlsAgg { agg_sig, signers })
}

/// Public keys and total stake of the members a bitmap names.
fn signer_keys(
    signers: &SignerBitmap,
    vset: &ValidatorSet,
) -> Result<(Vec<BlsPublicKey>, u64), AggError> {
    if !signers.is_canonical_for(vset.len()) {
        return Err(AggError::NonCanonical);
    }
    let mut stake = 0u64;
    let mut keys = Vec::with_capacity(signers.count());
    for index in signers.indices() {
        let member = &vset.members()[index];
        let pk =
            BlsPublicKey::from_bytes(&member.bls_pubkey).ok_or(AggError::UnknownSigner(index))?;
        keys.push(pk);
        stake = stake.saturating_add(member.stake);
    }
    Ok((keys, stake))
}

/// Verify a same-message aggregate (QC or app-hash certificate) over
/// `digest(domain, msg)`: canonical bitmap, stake quorum, one
/// fast-aggregate-verify. The empty genesis aggregate never verifies; callers
/// that trust the genesis QC special-case it.
pub fn verify_agg(
    agg: &BlsAgg,
    msg: &Hash,
    domain: Domain,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    let started = matches!(domain, Domain::Vote)
        .then(crate::perf::start)
        .flatten();
    let guard = crate::perf::AggregateVerifyGuard::enter();
    let result = verify_agg_inner(agg, msg, domain, vset);
    drop(guard);
    crate::perf::record_aggregate_verify(started);
    result
}

fn verify_agg_inner(
    agg: &BlsAgg,
    msg: &Hash,
    domain: Domain,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    let (keys, stake) = signer_keys(&agg.signers, vset)?;
    let need = vset.quorum();
    if stake < need {
        return Err(AggError::BelowQuorum { got: stake, need });
    }
    let sig = BlsSignature::from_bytes(&agg.agg_sig).ok_or(AggError::Malformed("signature"))?;
    if !fast_aggregate_verify(domain, &msg.0, &sig, &keys) {
        return Err(AggError::BadSig);
    }
    Ok(())
}

/// Require a BLS public key with a valid proof of possession for **every**
/// member, and no BLS key held by two members. A member without a BLS key, or
/// with a key or proof that does not decode or verify, or a key another member
/// also holds, invalidates the whole set. Hosts call this on every set they
/// adopt (genesis, reconfiguration, checkpoint), so no rogue key ever enters
/// same-message aggregation, and one vote key never counts for two members.
pub fn verify_vset_pops(vset: &ValidatorSet) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    vset.members().iter().all(|m| {
        match (
            BlsPublicKey::from_bytes(&m.bls_pubkey),
            BlsSignature::from_bytes(&m.bls_pop),
        ) {
            (Some(pk), Some(pop)) => seen.insert(pk.to_bytes()) && pop_verify(&pk, &pop),
            _ => false,
        }
    })
}

/// Whether a timeout statement is well formed for this protocol version:
/// the reported high QC is below the timed-out round and no tip is reported.
pub fn timeout_info_is_well_formed(info: &TimeoutInfo) -> bool {
    info.high_qc_round < info.round && info.high_tip_round == Round(0)
}

/// Build a [`TimeoutCert`] from verified timeouts for one `(epoch, round)`.
///
/// `entries` are `(signer, signed statement, signature bytes)`; entries for
/// another epoch or round, malformed statements, non-members, repeated signers
/// and undecodable signatures are skipped. `high_qc` must be the certificate
/// of the largest reported `high_qc_round`; `None` is returned if it is not, or
/// if nothing usable remains. Quorum is not checked here.
pub fn aggregate_timeout_cert(
    vset: &ValidatorSet,
    epoch: u64,
    round: Round,
    entries: &[(NodeId, TimeoutInfo, Vec<u8>)],
    high_qc: QuorumCert,
) -> Option<TimeoutCert> {
    let mut groups: Vec<(TimeoutInfo, Vec<usize>)> = Vec::new();
    let mut seen = Vec::new();
    let mut sigs = Vec::new();
    for (id, info, bytes) in entries {
        if info.epoch != epoch || info.round != round || !timeout_info_is_well_formed(info) {
            continue;
        }
        let Some(index) = vset.index_of(id) else {
            continue;
        };
        if seen.contains(&index) {
            continue;
        }
        let Some(sig) = BlsSignature::from_bytes(bytes) else {
            continue;
        };
        seen.push(index);
        sigs.push(sig);
        match groups.iter_mut().find(|(g, _)| g == info) {
            Some((_, members)) => members.push(index),
            None => groups.push((*info, vec![index])),
        }
    }
    groups.sort_by_key(|(info, _)| (info.high_qc_round, info.high_tip_round));
    let max = groups.last().map(|(info, _)| info.high_qc_round)?;
    if high_qc.round != max {
        return None;
    }
    let agg_sig = aggregate_signatures(&sigs)?.to_bytes();
    let groups = groups
        .into_iter()
        .map(|(info, members)| {
            Some(TcGroup {
                high_qc_round: info.high_qc_round,
                high_tip_round: info.high_tip_round,
                signers: SignerBitmap::from_indices(vset.len(), members)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(TimeoutCert {
        epoch,
        round,
        groups,
        agg_sig,
        high_qc,
    })
}

/// Verify a [`TimeoutCert`] completely against `vset` on chain `chain`.
///
/// * groups are non-empty, strictly sorted by `(high_qc_round, high_tip_round)`,
///   with canonical, non-empty, pairwise-disjoint signer bitmaps, and every
///   statement is well formed for `tc.round` (see
///   [`timeout_info_is_well_formed`]);
/// * the union of signers holds quorum stake;
/// * `agg_sig` verifies as one aggregate over each group's distinct statement
///   `timeout_digest(chain, info)` under `Domain::Timeout`;
/// * `high_qc` certifies exactly the largest reported `high_qc_round`, and
///   verifies as a QC of `tc.epoch` (or is the genesis QC when that round is 0).
pub fn verify_timeout_cert(
    chain: &Hash,
    tc: &TimeoutCert,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    if tc.groups.is_empty() || tc.groups.len() > vset.len() {
        return Err(AggError::Malformed("group count"));
    }
    let mut union = SignerBitmap::zeros(vset.len());
    let mut stake = 0u64;
    let mut messages = Vec::with_capacity(tc.groups.len());
    let mut group_keys = Vec::with_capacity(tc.groups.len());
    let mut previous: Option<(Round, Round)> = None;
    for group in &tc.groups {
        let rank = (group.high_qc_round, group.high_tip_round);
        if previous.is_some_and(|p| p >= rank) {
            return Err(AggError::Malformed("groups not strictly sorted"));
        }
        previous = Some(rank);
        let info = tc.info_of(group);
        if !timeout_info_is_well_formed(&info) {
            return Err(AggError::Malformed("timeout statement"));
        }
        let (keys, group_stake) = signer_keys(&group.signers, vset)?;
        if keys.is_empty() {
            return Err(AggError::Malformed("empty group"));
        }
        if !union.is_disjoint(&group.signers) {
            let index = group
                .signers
                .indices()
                .into_iter()
                .find(|i| union.contains(*i))
                .unwrap_or_default();
            return Err(AggError::Duplicate(vset.members()[index].node_id));
        }
        union = SignerBitmap::from_indices(
            vset.len(),
            union.indices().into_iter().chain(group.signers.indices()),
        )
        .ok_or(AggError::NonCanonical)?;
        stake = stake.saturating_add(group_stake);
        messages.push(timeout_digest(chain, &info));
        group_keys.push(aggregate_pubkeys(&keys).ok_or(AggError::Malformed("group keys"))?);
    }
    let need = vset.quorum();
    if stake < need {
        return Err(AggError::BelowQuorum { got: stake, need });
    }
    let max = tc.max_high_qc_round().unwrap_or(Round(0));
    if tc.high_qc.round != max {
        return Err(AggError::Malformed("high QC is not the highest reported"));
    }
    if max == Round(0) {
        if tc.high_qc != QuorumCert::genesis() {
            return Err(AggError::Malformed("round-0 high QC is not genesis"));
        }
    } else {
        verify_agg(
            &tc.high_qc.agg,
            &vote_digest(chain, tc.epoch, &tc.high_qc.block_id, tc.high_qc.round),
            Domain::Vote,
            vset,
        )?;
    }
    let sig = BlsSignature::from_bytes(&tc.agg_sig).ok_or(AggError::Malformed("signature"))?;
    let message_refs: Vec<&[u8]> = messages.iter().map(|m| m.0.as_slice()).collect();
    if !aggregate_verify_distinct(Domain::Timeout, &message_refs, &group_keys, &sig) {
        return Err(AggError::BadSig);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
