//! Deterministic, low-entropy validator identities for tests and devnets.
//!
//! Feature-gated like [`Keypair::from_seed`]: never use these for production
//! keys.

use crate::bls::BlsSecretKey;
use crate::domain::Domain;
use crate::keypair::Keypair;
use azbft_types::{Member, NodeId, ValidatorSet};

/// A validator's secp256k1 identity key and BLS12-381 vote key, both derived
/// from one seed.
#[derive(Clone)]
pub struct TestValidator {
    pub secp: Keypair,
    pub bls: BlsSecretKey,
}

impl TestValidator {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            secp: Keypair::from_seed(seed),
            bls: BlsSecretKey::from_seed(seed),
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.secp.node_id()
    }

    /// A validator-set member with a BLS key and a valid proof of possession.
    pub fn member(&self, stake: u64) -> Member {
        Member::new(
            self.node_id(),
            self.secp.pubkey_bytes(),
            self.bls.public().to_bytes().to_vec(),
            self.bls.prove_possession().to_bytes().to_vec(),
            stake,
        )
    }

    /// A BLS signature with the vote key, as wire bytes.
    pub fn sign_bls(&self, domain: Domain, msg: &[u8]) -> Vec<u8> {
        self.bls.sign(domain, msg).to_bytes().to_vec()
    }
}

/// A validator set of `validators`, each with `stake`.
pub fn validator_set(validators: &[TestValidator], stake: u64) -> ValidatorSet {
    ValidatorSet::new_members(validators.iter().map(|v| v.member(stake)).collect())
}
