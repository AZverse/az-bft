//! BLS12-381 certificate aggregation and verification.
//!
//! Every certificate is one 96-byte BLS aggregate plus a signer bitmap over the
//! validator set's member indices:
//!
//! * a [`BlsAgg`] (QCs, app-hash certificates) aggregates signatures over one
//!   message and is checked with one fast-aggregate-verify;
//! * a [`TimeoutCert`] (and a [`NoTipCert`]) aggregates signatures over one
//!   message *per group* (signers grouped by the high-QC/tip ranks they signed)
//!   and is checked with one distinct-message aggregate verification;
//! * a [`NoEndorsementCert`] is a same-message aggregate under its own domain.
//!
//! [`verify_tip`] checks a tip statelessly: its author's signature, its parent
//! QC, and the certificate that justified its round.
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
    max_group_rank, no_endorsement_digest, timeout_digest, tip_signing_bytes, vote_digest,
    FreshCert, HighExtend, NoEndorsementCert, NoTipCert, QuorumCert, Rank, Round, Tip,
    ValidatorSet, BLS_SIGNATURE_BYTES,
};

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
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

/// Extend an existing canonical [`BlsAgg`] with additional verified signatures
/// over the same message.
///
/// Entries naming a non-member, a member already named by `base.signers`, a
/// repeated member in `extra`, or bytes that do not decode as a signature are
/// skipped. When no new signature remains, `base` is returned unchanged.
/// Returns `None` if `base.signers` is not canonical for `vset`, if
/// `base.agg_sig` does not decode as a signature, or if aggregation fails.
///
/// Because BLS12-381 signature aggregation is abelian group addition and
/// bitmaps are canonical, extending a quorum aggregate with late verified votes
/// produces byte-identical output to aggregating all votes together.
pub fn extend_aggregate(
    vset: &ValidatorSet,
    base: &BlsAgg,
    extra: &[(NodeId, Vec<u8>)],
) -> Option<BlsAgg> {
    if !base.signers.is_canonical_for(vset.len()) {
        return None;
    }
    let base_sig = BlsSignature::from_bytes(&base.agg_sig)?;
    let mut new_indices = Vec::new();
    let mut parsed = Vec::new();
    for (id, bytes) in extra {
        let Some(index) = vset.index_of(id) else {
            continue;
        };
        if base.signers.contains(index) || new_indices.contains(&index) {
            continue;
        }
        let Some(sig) = BlsSignature::from_bytes(bytes) else {
            continue;
        };
        new_indices.push(index);
        parsed.push(sig);
    }
    if new_indices.is_empty() {
        return Some(base.clone());
    }
    let started = crate::perf::start();
    let mut all_sigs = Vec::with_capacity(1 + parsed.len());
    all_sigs.push(base_sig);
    all_sigs.extend(parsed);
    let agg_sig = aggregate_signatures(&all_sigs)?.to_bytes();
    let signers = SignerBitmap::from_indices(
        vset.len(),
        base.signers.indices().into_iter().chain(new_indices),
    )?;
    crate::perf::record_qc_aggregate(started);
    Some(BlsAgg { agg_sig, signers })
}

/// Public keys and total stake of the members a bitmap names.
pub(crate) fn signer_keys(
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

/// Whether a timeout statement is well formed: the reported QC is below the
/// timed-out round, and a reported tip lies above its QC and not above the
/// timed-out round (see [`TimeoutInfo::is_well_formed`]).
pub fn timeout_info_is_well_formed(info: &TimeoutInfo) -> bool {
    info.is_well_formed()
}

/// Group verified timeout signatures for one `(epoch, round)` by statement and
/// aggregate them into one signature.
///
/// `entries` are `(signer, signed statement, signature bytes)`; entries for
/// another epoch or round, malformed statements, non-members, repeated signers
/// and undecodable signatures are skipped. Returns the groups, sorted by
/// `(high_qc_round, high_tip_round)`, and the aggregate; `None` when nothing
/// usable remains. Quorum is not checked here.
pub fn aggregate_timeout_groups(
    vset: &ValidatorSet,
    epoch: u64,
    round: Round,
    entries: &[(NodeId, TimeoutInfo, Vec<u8>)],
) -> Option<(Vec<TcGroup>, [u8; BLS_SIGNATURE_BYTES])> {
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
    Some((groups, agg_sig))
}

/// Build a [`TimeoutCert`] from verified timeouts for one `(epoch, round)`
/// (see [`aggregate_timeout_groups`]).
///
/// `high_extend` must have exactly the highest rank among the statements;
/// `None` is returned if it does not, or if nothing usable remains.
pub fn aggregate_timeout_cert(
    vset: &ValidatorSet,
    epoch: u64,
    round: Round,
    entries: &[(NodeId, TimeoutInfo, Vec<u8>)],
    high_extend: HighExtend,
) -> Option<TimeoutCert> {
    let (groups, agg_sig) = aggregate_timeout_groups(vset, epoch, round, entries)?;
    if max_group_rank(&groups)? != high_extend.rank() {
        return None;
    }
    Some(TimeoutCert {
        epoch,
        round,
        groups,
        agg_sig,
        high_extend,
    })
}

/// Verify the grouped signatures of a timeout certificate for `(epoch, round)`
/// and return the highest reported rank.
///
/// * groups are non-empty, strictly sorted by `(high_qc_round, high_tip_round)`,
///   with canonical, non-empty, pairwise-disjoint signer bitmaps, and every
///   statement is well formed for `round` (see [`timeout_info_is_well_formed`]);
/// * the union of signers holds quorum stake;
/// * `agg_sig` verifies as one aggregate over each group's distinct statement
///   `timeout_digest(chain, info)` under `Domain::Timeout`.
pub fn verify_timeout_groups(
    chain: &Hash,
    epoch: u64,
    round: Round,
    groups: &[TcGroup],
    agg_sig: &[u8; BLS_SIGNATURE_BYTES],
    vset: &ValidatorSet,
) -> Result<Rank, AggError> {
    if groups.is_empty() || groups.len() > vset.len() {
        return Err(AggError::Malformed("group count"));
    }
    let mut union = SignerBitmap::zeros(vset.len());
    let mut stake = 0u64;
    let mut messages = Vec::with_capacity(groups.len());
    let mut group_keys = Vec::with_capacity(groups.len());
    let mut previous: Option<(Round, Round)> = None;
    for group in groups {
        let key = (group.high_qc_round, group.high_tip_round);
        if previous.is_some_and(|p| p >= key) {
            return Err(AggError::Malformed("groups not strictly sorted"));
        }
        previous = Some(key);
        let info = TimeoutInfo {
            epoch,
            round,
            high_qc_round: group.high_qc_round,
            high_tip_round: group.high_tip_round,
        };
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
    let sig = BlsSignature::from_bytes(agg_sig).ok_or(AggError::Malformed("signature"))?;
    let message_refs: Vec<&[u8]> = messages.iter().map(|m| m.0.as_slice()).collect();
    if !aggregate_verify_distinct(Domain::Timeout, &message_refs, &group_keys, &sig) {
        return Err(AggError::BadSig);
    }
    max_group_rank(groups).ok_or(AggError::Malformed("group count"))
}

/// Verify a QC of `epoch`, or accept the exact genesis QC at round 0.
pub fn verify_qc(
    chain: &Hash,
    epoch: u64,
    qc: &QuorumCert,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    if qc.round == Round(0) {
        if *qc != QuorumCert::genesis() {
            return Err(AggError::Malformed("round-0 QC is not genesis"));
        }
        return Ok(());
    }
    verify_agg(
        &qc.agg,
        &vote_digest(chain, epoch, &qc.block_id, qc.round),
        Domain::Vote,
        vset,
    )
}

/// Verify a [`TimeoutCert`] completely against `vset` on chain `chain`: its
/// grouped signatures (see [`verify_timeout_groups`]), that `high_extend` has
/// exactly the highest reported rank, and `high_extend` itself (a QC of
/// `tc.epoch` or the genesis QC; or a tip of `tc.epoch` that passes
/// [`verify_tip`]).
pub fn verify_timeout_cert(
    chain: &Hash,
    tc: &TimeoutCert,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    verify_timeout_cert_with(chain, tc, vset, &mut |qc| {
        verify_qc(chain, tc.epoch, qc, vset).is_ok()
    })
}

/// [`verify_timeout_cert`] with a caller-supplied QC check (for example one
/// backed by a verification cache). `verify_qc` must accept exactly the QCs of
/// `tc.epoch` that [`verify_qc`] accepts.
pub fn verify_timeout_cert_with(
    chain: &Hash,
    tc: &TimeoutCert,
    vset: &ValidatorSet,
    verify_qc: &mut dyn FnMut(&QuorumCert) -> bool,
) -> Result<(), AggError> {
    let max = verify_timeout_groups(chain, tc.epoch, tc.round, &tc.groups, &tc.agg_sig, vset)?;
    if tc.high_extend.rank() != max {
        return Err(AggError::Malformed(
            "high extension is not the highest reported",
        ));
    }
    match &tc.high_extend {
        HighExtend::Qc(qc) => {
            if !verify_qc(qc) {
                return Err(AggError::BadSig);
            }
        }
        HighExtend::Tip(tip) => {
            if tip.block.epoch != tc.epoch {
                return Err(AggError::Malformed("tip epoch"));
            }
            verify_tip_with(chain, tip, vset, verify_qc)?;
        }
    }
    Ok(())
}

/// Verify a [`NoTipCert`]: grouped signatures for `(c.epoch, c.round)` whose
/// highest reported rank is the QC rank of `c.high_qc`, and `c.high_qc` itself.
pub fn verify_no_tip_cert_with(
    chain: &Hash,
    c: &NoTipCert,
    vset: &ValidatorSet,
    verify_qc: &mut dyn FnMut(&QuorumCert) -> bool,
) -> Result<(), AggError> {
    let max = verify_timeout_groups(chain, c.epoch, c.round, &c.groups, &c.agg_sig, vset)?;
    if max != Rank::Qc(c.high_qc.round) {
        return Err(AggError::Malformed("highest reported rank is not the QC"));
    }
    if !verify_qc(&c.high_qc) {
        return Err(AggError::BadSig);
    }
    Ok(())
}

/// Verify a no-endorsement certificate: quorum stake of BLS signatures over
/// `no_endorsement_digest(chain, nec.msg)` under `Domain::NoEndorsement`.
pub fn verify_no_endorsement_cert(
    chain: &Hash,
    nec: &NoEndorsementCert,
    vset: &ValidatorSet,
) -> Result<(), AggError> {
    verify_agg(
        &nec.agg,
        &no_endorsement_digest(chain, &nec.msg),
        Domain::NoEndorsement,
        vset,
    )
}

/// Verify a tip statelessly (everything that does not need its parent block):
///
/// 1. `author_sig` is the author's identity-key signature (`Domain::Tip`) over
///    [`tip_signing_bytes`] of the block, and the author is a member;
/// 2. `block.round > block.parent_qc.round`, and the parent QC verifies (or is
///    the genesis QC);
/// 3. the fresh certificate matches the round gap: none when
///    `block.round == parent_qc.round + 1`; otherwise an NEC for
///    `(block.epoch, block.round, parent_qc.round)`, or a [`NoTipCert`] for
///    `(block.epoch, block.round - 1)` whose high QC is the parent QC.
///
/// The author's schedule needs the parent block and is checked by the core
/// before a vote.
pub fn verify_tip(chain: &Hash, tip: &Tip, vset: &ValidatorSet) -> Result<(), AggError> {
    let epoch = tip.block.epoch;
    verify_tip_with(chain, tip, vset, &mut |qc| {
        verify_qc(chain, epoch, qc, vset).is_ok()
    })
}

/// [`verify_tip`] with a caller-supplied QC check for QCs of `tip.block.epoch`.
pub fn verify_tip_with(
    chain: &Hash,
    tip: &Tip,
    vset: &ValidatorSet,
    verify_qc: &mut dyn FnMut(&QuorumCert) -> bool,
) -> Result<(), AggError> {
    let block = &tip.block;
    let Some(author_key) = vset.pubkey_of(&block.author) else {
        return Err(AggError::Malformed("tip author is not a member"));
    };
    if !crate::keypair::verify(
        Domain::Tip,
        &tip_signing_bytes(chain, block.epoch, &block.id()),
        &tip.author_sig,
        author_key,
    ) {
        return Err(AggError::BadSig);
    }
    let parent = &block.parent_qc;
    if block.round <= parent.round {
        return Err(AggError::Malformed("tip round is not above its parent QC"));
    }
    if !verify_qc(parent) {
        return Err(AggError::BadSig);
    }
    let consecutive = parent.round.0.checked_add(1) == Some(block.round.0);
    match (tip.fresh.as_deref(), consecutive) {
        (None, true) => Ok(()),
        (Some(_), true) | (None, false) => Err(AggError::Malformed("tip round justification")),
        (Some(FreshCert::Nec(nec)), false) => {
            if nec.msg.epoch != block.epoch
                || nec.msg.round != block.round
                || nec.msg.tip_qc_round != parent.round
            {
                return Err(AggError::Malformed("NEC does not justify the tip"));
            }
            verify_no_endorsement_cert(chain, nec, vset)
        }
        (Some(FreshCert::NoTip(c)), false) => {
            if c.epoch != block.epoch
                || c.round.0.checked_add(1) != Some(block.round.0)
                || c.high_qc.round != parent.round
                || c.high_qc.block_id != parent.block_id
            {
                return Err(AggError::Malformed(
                    "no-tip certificate does not justify the tip",
                ));
            }
            verify_no_tip_cert_with(chain, c, vset, verify_qc)
        }
    }
}

#[cfg(test)]
mod tests;
