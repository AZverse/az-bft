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

/// The BLS key whose secret is the negation of `key`'s (`-sk mod r`): it has a
/// valid proof of possession, and its public key sums with `key`'s to the
/// identity. Used to test that such cancelling registrations cannot disrupt
/// certificate verification.
pub fn negated_bls_key(key: &BlsSecretKey) -> BlsSecretKey {
    // The BLS12-381 scalar field order r, big-endian.
    const R: [u8; 32] = [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ];
    let sk = key.sk_bytes();
    let mut neg = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut v = i16::from(R[i]) - i16::from(sk[i]) - borrow;
        borrow = if v < 0 {
            v += 256;
            1
        } else {
            0
        };
        neg[i] = v as u8;
    }
    BlsSecretKey::from_sk_bytes(&neg).expect("a non-zero scalar below r")
}

/// A validator whose BLS key is the negation of `partner`'s, with its own
/// secp256k1 identity from `seed`.
pub fn cancelling_validator(seed: u64, partner: &TestValidator) -> TestValidator {
    TestValidator {
        secp: Keypair::from_seed(seed),
        bls: negated_bls_key(&partner.bls),
    }
}
