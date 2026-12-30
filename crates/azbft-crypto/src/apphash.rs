use crate::aggregator::{verify_agg, AggError};
use crate::domain::Domain;
use crate::hybrid::{verify_hybrid_parts, HybridError, PqVerifier};
use azbft_types::{
    hybrid_required, validator_set_hash, AppHashCertV1, AppHashCertificate, AppHashStatementV1,
    Hash, HybridAppHashCertV1, ValidatorSet,
};

#[derive(Debug, thiserror::Error)]
pub enum AppHashCertError {
    #[error("certificate is for another chain id")]
    ChainIdMismatch,
    #[error("certificate is for another genesis")]
    GenesisHashMismatch,
    #[error("certificate is for another epoch")]
    EpochMismatch,
    #[error("validator set hash mismatch")]
    ValidatorSetHashMismatch,
    #[error("aggregate verification failed: {0}")]
    Aggregate(#[from] AggError),
    /// A BLS-only certificate for a set that requires hybrid certificates (no downgrade).
    #[error("the validator set requires a hybrid certificate")]
    HybridRequired,
    #[error("hybrid certificate verification failed: {0}")]
    Hybrid(#[from] HybridError),
}

/// The chain and epoch an app-hash certificate is expected to belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppHashCertScope {
    pub chain_id: u64,
    pub genesis_hash: Hash,
    pub epoch: u64,
}

/// Verify an app-hash certificate for `scope` against the validator set of
/// that epoch: the statement must name the expected chain id, genesis hash,
/// epoch and validator set, and a quorum of that set must have signed it.
///
/// A set that requires hybrid certificates ([`hybrid_required`]) has no valid BLS-only
/// certificate: this returns [`AppHashCertError::HybridRequired`] for it.
pub fn verify_app_hash_cert_v1(
    cert: &AppHashCertV1,
    scope: &AppHashCertScope,
    historical_vset: &ValidatorSet,
) -> Result<(), AppHashCertError> {
    check_statement(&cert.statement, scope, historical_vset)?;
    if hybrid_required(historical_vset) {
        return Err(AppHashCertError::HybridRequired);
    }
    verify_agg(
        &cert.agg,
        &cert.statement.id(),
        Domain::AppHash,
        historical_vset,
    )
    .map_err(AppHashCertError::Aggregate)
}

fn check_statement(
    statement: &AppHashStatementV1,
    scope: &AppHashCertScope,
    historical_vset: &ValidatorSet,
) -> Result<(), AppHashCertError> {
    if statement.chain_id != scope.chain_id {
        return Err(AppHashCertError::ChainIdMismatch);
    }
    if statement.genesis_hash != scope.genesis_hash {
        return Err(AppHashCertError::GenesisHashMismatch);
    }
    if statement.epoch != scope.epoch {
        return Err(AppHashCertError::EpochMismatch);
    }
    if validator_set_hash(historical_vset) != statement.validator_set_hash {
        return Err(AppHashCertError::ValidatorSetHashMismatch);
    }
    Ok(())
}

/// Verify a hybrid app-hash certificate for `scope`: the statement checks of
/// [`verify_app_hash_cert_v1`], then every hybrid rule (`crate::hybrid::verify_hybrid_parts`)
/// over `statement.id()` under the app-hash domain. Valid only for a set that requires hybrid.
pub fn verify_hybrid_app_hash_cert_v1(
    cert: &HybridAppHashCertV1,
    scope: &AppHashCertScope,
    historical_vset: &ValidatorSet,
    pq: &dyn PqVerifier,
) -> Result<(), AppHashCertError> {
    check_statement(&cert.statement, scope, historical_vset)?;
    verify_hybrid_parts(
        cert.cert_version,
        cert.combo,
        &cert.classical,
        &cert.pq_signers,
        &cert.pq_sigs,
        Domain::AppHash,
        &cert.statement.id().0,
        historical_vset,
        pq,
    )?;
    Ok(())
}

/// Verify an app-hash certificate in either form: exactly one form is valid for a given set.
pub fn verify_app_hash_certificate(
    cert: &AppHashCertificate,
    scope: &AppHashCertScope,
    historical_vset: &ValidatorSet,
    pq: &dyn PqVerifier,
) -> Result<(), AppHashCertError> {
    match cert {
        AppHashCertificate::V1(cert) => verify_app_hash_cert_v1(cert, scope, historical_vset),
        AppHashCertificate::Hybrid(cert) => {
            verify_hybrid_app_hash_cert_v1(cert, scope, historical_vset, pq)
        }
    }
}
