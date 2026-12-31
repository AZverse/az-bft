//! Hybrid BLS12-381 + ML-DSA-65 signatures and certificates (AZ L1 post-quantum M6,
//! `algorithm-identifiers.md` §4.5 and §6).
//!
//! This crate implements the BLS component and every structural rule. It does not implement
//! ML-DSA: the host passes a [`PqVerifier`] (the AZ node and Explorer use the `az-pq-sig` kernel),
//! and a host without one uses [`NoPqVerifier`], under which every hybrid certificate fails.
//!
//! AND composition: a hybrid certificate is valid only if the BLS aggregate and every ML-DSA
//! signature verify. Nothing here accepts a partial certificate.

use crate::aggregator::{signer_keys, AggError};
use crate::bls::{
    aggregate_signatures, bls_verify_hybrid, fast_aggregate_verify_hybrid, BlsPublicKey,
    BlsSignature,
};
use crate::domain::{digest, Domain};
use azbft_types::{
    hybrid_required, vote_digest, BlsAgg, Hash, HybridQuorumCertV1, HybridSignatureV1,
    MlDsa65Signature, NodeId, SignerBitmap, ValidatorSet, HYBRID_CERT_VERSION_V1,
    HYBRID_COMBO_BLS_ML_DSA_65, HYBRID_MESSAGE_BYTES, HYBRID_MESSAGE_PREFIX, HYBRID_PQ_CONTEXT,
    PQ_ALG_ML_DSA_65,
};

pub use crate::bls::HYBRID_DST;

/// The 48-byte message representative both components sign (§6.2):
/// `"AZ-HYBRID-V1\0" ‖ u16 BE combo ‖ u8 tag(d) ‖ digest(d, msg)`.
pub fn hybrid_message(combo: u16, d: Domain, msg: &[u8]) -> [u8; HYBRID_MESSAGE_BYTES] {
    let mut m = [0u8; HYBRID_MESSAGE_BYTES];
    m[..13].copy_from_slice(HYBRID_MESSAGE_PREFIX);
    m[13..15].copy_from_slice(&combo.to_be_bytes());
    m[15] = d.tag();
    m[16..].copy_from_slice(&digest(d, msg));
    m
}

/// Post-quantum signature verification supplied by the host.
pub trait PqVerifier: Send + Sync {
    /// Pure ML-DSA / SLH-DSA verification of `signature` over `msg` under the FIPS 204/205
    /// context `ctx`, for the registry algorithm `alg` and the key bytes `public_key`. Returns
    /// `false` for anything malformed or unknown; never panics.
    fn verify(&self, alg: u16, public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8])
        -> bool;
}

/// A verifier that refuses every post-quantum signature. Under it no hybrid certificate verifies,
/// so a host that has not wired a real verifier can never accept one, and a set that requires
/// hybrid has no valid certificate there at all (never a BLS-only fallback).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPqVerifier;

impl PqVerifier for NoPqVerifier {
    fn verify(&self, _: u16, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool {
        false
    }
}

/// Why a hybrid signature or certificate is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HybridError {
    #[error("unsupported hybrid certificate version {0}")]
    Version(u8),
    #[error("unsupported hybrid combo {0:#06x}")]
    Combo(u16),
    #[error("the validator set does not require hybrid certificates")]
    NotRequired,
    #[error("PQ signer bitmap differs from the classical signer bitmap")]
    BitmapMismatch,
    #[error("{got} PQ signatures for {signers} signers")]
    PqCount { got: usize, signers: usize },
    #[error("signer {0:?} is not a member")]
    UnknownVoter(NodeId),
    #[error("signer index {0} has no ML-DSA-65 key")]
    MissingPqKey(usize),
    #[error("the BLS component does not verify")]
    BadBls,
    #[error("the ML-DSA signature of signer index {0} does not verify")]
    BadPq(usize),
    #[error("{0}")]
    Aggregate(#[from] AggError),
}

fn check_version_and_combo(cert_version: u8, combo: u16) -> Result<(), HybridError> {
    if cert_version != HYBRID_CERT_VERSION_V1 {
        return Err(HybridError::Version(cert_version));
    }
    if combo != HYBRID_COMBO_BLS_ML_DSA_65 {
        return Err(HybridError::Combo(combo));
    }
    Ok(())
}

/// Verify the signature parts of a hybrid certificate over `(d, msg)` against `vset`, in this
/// order: version, combo, the set requires hybrid, `pq_signers == classical.signers`, canonical
/// bitmap with known signers, stake quorum, one PQ signature per signer, the BLS aggregate over
/// `digest(d, M')` with the hybrid DST, and every ML-DSA signature over `M'` (context
/// `AZ-HYBRID-V1`) under that signer's ML-DSA-65 key.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_parts(
    cert_version: u8,
    combo: u16,
    classical: &BlsAgg,
    pq_signers: &SignerBitmap,
    pq_sigs: &[MlDsa65Signature],
    d: Domain,
    msg: &[u8],
    vset: &ValidatorSet,
    pq: &dyn PqVerifier,
) -> Result<(), HybridError> {
    check_version_and_combo(cert_version, combo)?;
    if !hybrid_required(vset) {
        return Err(HybridError::NotRequired);
    }
    if pq_signers != &classical.signers {
        return Err(HybridError::BitmapMismatch);
    }
    let (keys, stake) = signer_keys(&classical.signers, vset)?;
    let need = vset.quorum();
    if stake < need {
        return Err(AggError::BelowQuorum { got: stake, need }.into());
    }
    let indices = classical.signers.indices();
    if pq_sigs.len() != indices.len() {
        return Err(HybridError::PqCount {
            got: pq_sigs.len(),
            signers: indices.len(),
        });
    }
    let m_prime = hybrid_message(combo, d, msg);
    let sig = BlsSignature::from_bytes(&classical.agg_sig)
        .ok_or(AggError::Malformed("hybrid BLS signature"))?;
    if !fast_aggregate_verify_hybrid(d, &m_prime, &sig, &keys) {
        return Err(HybridError::BadBls);
    }
    for (index, signature) in indices.into_iter().zip(pq_sigs) {
        let public_key = vset.members()[index]
            .pq_key(PQ_ALG_ML_DSA_65)
            .ok_or(HybridError::MissingPqKey(index))?;
        if !pq.verify(
            PQ_ALG_ML_DSA_65,
            public_key,
            &m_prime,
            HYBRID_PQ_CONTEXT,
            signature,
        ) {
            return Err(HybridError::BadPq(index));
        }
    }
    Ok(())
}

/// Verify one signer's hybrid signature over `(d, msg)`: the set requires hybrid, the signer is a
/// member, and both components verify under its registered BLS key and bound ML-DSA-65 key.
pub fn verify_hybrid_signature(
    vset: &ValidatorSet,
    voter: &NodeId,
    signature: &HybridSignatureV1,
    d: Domain,
    msg: &[u8],
    pq: &dyn PqVerifier,
) -> Result<(), HybridError> {
    check_version_and_combo(HYBRID_CERT_VERSION_V1, signature.combo)?;
    if !hybrid_required(vset) {
        return Err(HybridError::NotRequired);
    }
    let index = vset
        .index_of(voter)
        .ok_or(HybridError::UnknownVoter(*voter))?;
    let member = &vset.members()[index];
    let bls_key =
        BlsPublicKey::from_bytes(&member.bls_pubkey).ok_or(AggError::UnknownSigner(index))?;
    let bls_signature = BlsSignature::from_bytes(&signature.bls_signature)
        .ok_or(AggError::Malformed("hybrid BLS signature"))?;
    let m_prime = hybrid_message(signature.combo, d, msg);
    if !bls_verify_hybrid(d, &m_prime, &bls_signature, &bls_key) {
        return Err(HybridError::BadBls);
    }
    let pq_key = member
        .pq_key(PQ_ALG_ML_DSA_65)
        .ok_or(HybridError::MissingPqKey(index))?;
    if !pq.verify(
        PQ_ALG_ML_DSA_65,
        pq_key,
        &m_prime,
        HYBRID_PQ_CONTEXT,
        &signature.pq_signature,
    ) {
        return Err(HybridError::BadPq(index));
    }
    Ok(())
}

/// The aggregated parts of a hybrid certificate: the BLS aggregate (whose bitmap is also the PQ
/// bitmap) and the PQ signatures in ascending member index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridAggregate {
    pub classical: BlsAgg,
    pub pq_signers: SignerBitmap,
    pub pq_sigs: Vec<MlDsa65Signature>,
}

/// Aggregate verified hybrid signatures over one message. Entries naming a non-member, repeating a
/// member, naming another combo, or carrying a BLS component that does not decode are skipped.
/// Two formers over the same signer set produce the same BLS aggregate and bitmap; the PQ
/// signatures are hedged, so their bytes depend on which signatures each former received.
/// `None` when nothing usable remains.
pub fn aggregate_hybrid(
    vset: &ValidatorSet,
    signatures: &[(NodeId, HybridSignatureV1)],
) -> Option<HybridAggregate> {
    let mut entries: Vec<(usize, BlsSignature, &MlDsa65Signature)> = Vec::new();
    for (voter, signature) in signatures {
        if signature.combo != HYBRID_COMBO_BLS_ML_DSA_65 {
            continue;
        }
        let Some(index) = vset.index_of(voter) else {
            continue;
        };
        if entries.iter().any(|(seen, _, _)| *seen == index) {
            continue;
        }
        let Some(bls) = BlsSignature::from_bytes(&signature.bls_signature) else {
            continue;
        };
        entries.push((index, bls, &signature.pq_signature));
    }
    entries.sort_by_key(|(index, _, _)| *index);
    let bls: Vec<BlsSignature> = entries.iter().map(|(_, sig, _)| sig.clone()).collect();
    let agg_sig = aggregate_signatures(&bls)?.to_bytes();
    let signers = SignerBitmap::from_indices(vset.len(), entries.iter().map(|(i, _, _)| *i))?;
    Some(HybridAggregate {
        classical: BlsAgg {
            agg_sig,
            signers: signers.clone(),
        },
        pq_signers: signers,
        pq_sigs: entries.iter().map(|(_, _, pq)| **pq).collect(),
    })
}

/// Verify a hybrid QC of `epoch` on chain `chain` against `vset`: the vote statement
/// `vote_digest(chain, epoch, block_id, round)` under the vote domain.
pub fn verify_hybrid_qc(
    chain: &Hash,
    epoch: u64,
    qc: &HybridQuorumCertV1,
    vset: &ValidatorSet,
    pq: &dyn PqVerifier,
) -> Result<(), HybridError> {
    verify_hybrid_parts(
        qc.cert_version,
        qc.combo,
        &qc.classical,
        &qc.pq_signers,
        &qc.pq_sigs,
        Domain::Vote,
        &vote_digest(chain, epoch, &qc.block_id, qc.round).0,
        vset,
        pq,
    )
}

/// Build a hybrid QC from verified hybrid votes on `(block_id, round)`.
pub fn form_hybrid_qc(
    vset: &ValidatorSet,
    block_id: Hash,
    round: azbft_types::Round,
    signatures: &[(NodeId, HybridSignatureV1)],
) -> Option<HybridQuorumCertV1> {
    let parts = aggregate_hybrid(vset, signatures)?;
    Some(HybridQuorumCertV1 {
        cert_version: HYBRID_CERT_VERSION_V1,
        combo: HYBRID_COMBO_BLS_ML_DSA_65,
        block_id,
        round,
        classical: parts.classical,
        pq_signers: parts.pq_signers,
        pq_sigs: parts.pq_sigs,
    })
}
