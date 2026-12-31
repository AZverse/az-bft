//! Test-only ML-DSA-65 keys and a `PqVerifier` over the `ml-dsa` crate (the pin AZ's az-pq-sig
//! kernel uses). Shared by the azbft-crypto and azbft-core integration tests.
#![allow(dead_code)]

use azbft_crypto::hybrid::PqVerifier;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};

/// A deterministic ML-DSA-65 key from a one-byte seed tag (ξ = [tag; 32]).
pub struct TestPqKey {
    key: SigningKey<MlDsa65>,
}

impl TestPqKey {
    pub fn from_tag(tag: u8) -> Self {
        let mut seed = ml_dsa::Seed::default();
        seed.copy_from_slice(&[tag; 32]);
        Self {
            key: SigningKey::<MlDsa65>::from_seed(&seed),
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        ml_dsa::Keypair::verifying_key(&self.key).encode().to_vec()
    }

    /// Deterministic signing (rnd = 0): reproducible vectors. Production signing is hedged.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> [u8; 3309] {
        let sig = self
            .key
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .expect("ML-DSA-65 signing");
        sig.encode().as_slice().try_into().expect("3309 bytes")
    }
}

/// ML-DSA-65 verification; every other algorithm is refused.
pub struct TestPqVerifier;

impl PqVerifier for TestPqVerifier {
    fn verify(
        &self,
        alg: u16,
        public_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> bool {
        if alg != 0x0102 {
            return false;
        }
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
            return false;
        };
        let key = VerifyingKey::<MlDsa65>::decode(&encoded);
        Signature::<MlDsa65>::try_from(signature)
            .is_ok_and(|sig| key.verify_with_context(msg, ctx, &sig))
    }
}
