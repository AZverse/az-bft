use crate::aggregator::{verify_agg, AggError};
use crate::domain::Domain;
use azbft_types::{validator_set_hash, AppHashCertV1, Hash, ValidatorSet};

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
pub fn verify_app_hash_cert_v1(
    cert: &AppHashCertV1,
    scope: &AppHashCertScope,
    historical_vset: &ValidatorSet,
) -> Result<(), AppHashCertError> {
    if cert.statement.chain_id != scope.chain_id {
        return Err(AppHashCertError::ChainIdMismatch);
    }
    if cert.statement.genesis_hash != scope.genesis_hash {
        return Err(AppHashCertError::GenesisHashMismatch);
    }
    if cert.statement.epoch != scope.epoch {
        return Err(AppHashCertError::EpochMismatch);
    }
    if validator_set_hash(historical_vset) != cert.statement.validator_set_hash {
        return Err(AppHashCertError::ValidatorSetHashMismatch);
    }
    verify_agg(
        &cert.agg,
        &cert.statement.id(),
        Domain::AppHash,
        historical_vset,
    )
    .map_err(AppHashCertError::Aggregate)
}
