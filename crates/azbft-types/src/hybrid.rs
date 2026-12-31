//! Hybrid (BLS12-381 + ML-DSA-65) long-range certificates, AZ L1 post-quantum M6.
//!
//! A hybrid certificate is a NEW type next to its BLS-only (v0) form, never a field added to an
//! existing struct: the v0 certificates have no version byte and some are hashed into
//! `Block::id()` (`algorithm-identifiers.md` §4.5). Two certificate kinds get one:
//!
//! * the AppHash certificate ([`HybridAppHashCertV1`], next to [`AppHashCertV1`]);
//! * the epoch-change certificate: [`HybridEpochChangeCertV1`] is the BLS-only
//!   [`EpochChangeCert`] plus a [`HybridQuorumCertV1`] over its child block, which commits the
//!   reconfiguration under both schemes.
//!
//! Per-round QC/TC voting stays BLS-only.
//!
//! Every component signs the 48-byte message representative
//! `M' = "AZ-HYBRID-V1\0" ‖ u16 BE combo ‖ u8 domain tag ‖ digest(domain, msg)` (§6.2): the BLS
//! component under its own DST, the ML-DSA component as pure ML-DSA with the FIPS 204 context
//! `AZ-HYBRID-V1`. The crypto crate builds and checks them.
//!
//! Activation is a property of a validator set: [`hybrid_required`] holds once every member
//! carries a role-3 ML-DSA-65 key. For such a set the epoch-change certificate is hybrid only (no
//! downgrade). AppHash certificates are hybrid only at AppHash checkpoint heights
//! ([`app_hash_cert_requires_hybrid`]): every other height keeps the v0 form, so the per-block
//! certificate stays small. A set without PQ keys certifies exactly as before.

use crate::apphash::{AppHashCertV1, AppHashStatementV1};
use crate::cert::{BlsAgg, SignerBitmap, BLS_SIGNATURE_BYTES};
use crate::ids::{Hash, NodeId, Round};
use crate::reconfig::EpochChangeCert;
use crate::validator::ValidatorSet;
use borsh::{BorshDeserialize, BorshSerialize};

/// `cert_version` of every hybrid certificate defined here.
pub const HYBRID_CERT_VERSION_V1: u8 = 1;
/// Registry code `hybrid-bls12-381-min-pk+ml-dsa-65`, the only combo a v1 hybrid certificate
/// admits.
pub const HYBRID_COMBO_BLS_ML_DSA_65: u16 = 0x0202;
/// Registry code of ML-DSA-65, the algorithm of a validator's role-3 (`pq-consensus`) key.
pub const PQ_ALG_ML_DSA_65: u16 = 0x0102;
/// ML-DSA-65 public key length (FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
/// Prefix of `M'`, with its terminating zero byte.
pub const HYBRID_MESSAGE_PREFIX: &[u8; 13] = b"AZ-HYBRID-V1\0";
/// Length of `M'`.
pub const HYBRID_MESSAGE_BYTES: usize = 48;
/// FIPS 204 context string of the ML-DSA component.
pub const HYBRID_PQ_CONTEXT: &[u8] = b"AZ-HYBRID-V1";

/// One ML-DSA-65 signature.
pub type MlDsa65Signature = [u8; ML_DSA_65_SIGNATURE_BYTES];

/// Whether certificates of `vset` must be hybrid: the set is not empty and every member carries an
/// ML-DSA-65 consensus key. Deterministic from the set, so every node agrees, and a set without PQ
/// keys (or with only some) never requires it.
pub fn hybrid_required(vset: &ValidatorSet) -> bool {
    !vset.is_empty()
        && vset
            .members()
            .iter()
            .all(|member| member.pq_key(PQ_ALG_ML_DSA_65).is_some())
}

/// Whether `height` is an AppHash checkpoint height: a positive multiple of the chain's AppHash
/// checkpoint interval (`[network].app_hash_interval`, the heights snapshots and state sync
/// anchor to). An interval of zero has no checkpoints.
pub fn is_app_hash_checkpoint(height: u64, checkpoint_interval: u64) -> bool {
    checkpoint_interval > 0 && height > 0 && height.is_multiple_of(checkpoint_interval)
}

/// Whether the AppHash certificate of `vset` at `height` must be hybrid: the set requires hybrid
/// certificates and `height` is a checkpoint height. Exactly one form is valid at every height:
/// hybrid where this holds (no downgrade), v0 everywhere else.
pub fn app_hash_cert_requires_hybrid(
    vset: &ValidatorSet,
    height: u64,
    checkpoint_interval: u64,
) -> bool {
    hybrid_required(vset) && is_app_hash_checkpoint(height, checkpoint_interval)
}

/// A quorum certificate whose every signer signed under both schemes (§4.5).
///
/// Valid only if `cert_version` is 1, `combo` is 0x0202, the set requires hybrid, `pq_signers`
/// equals `classical.signers` and is canonical, the signers hold quorum stake, the BLS aggregate
/// verifies over `M'` with the hybrid DST, and `pq_sigs[i]` (one per set bit, ascending member
/// index) verifies over `M'` under signer `i`'s bound ML-DSA-65 key. Any failure invalidates the
/// whole certificate. The signed vote is `vote_digest(chain, epoch, block_id, round)` under the
/// vote domain.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridQuorumCertV1 {
    pub cert_version: u8,
    pub combo: u16,
    pub block_id: Hash,
    pub round: Round,
    pub classical: BlsAgg,
    pub pq_signers: SignerBitmap,
    pub pq_sigs: Vec<MlDsa65Signature>,
}

/// The hybrid AppHash certificate: [`AppHashCertV1`]'s statement, signed under both schemes. The
/// signed message is `statement.id()` under the app-hash domain. The same validity rules as
/// [`HybridQuorumCertV1`], and valid only at a checkpoint height ([`app_hash_cert_requires_hybrid`]).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridAppHashCertV1 {
    pub cert_version: u8,
    pub combo: u16,
    pub statement: AppHashStatementV1,
    pub classical: BlsAgg,
    pub pq_signers: SignerBitmap,
    pub pq_sigs: Vec<MlDsa65Signature>,
}

/// One signer's two components over the same `M'`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridSignatureV1 {
    pub combo: u16,
    /// BLS over `digest(domain, M')` with the hybrid DST.
    pub bls_signature: [u8; BLS_SIGNATURE_BYTES],
    /// ML-DSA-65 over `M'`, context `AZ-HYBRID-V1`.
    pub pq_signature: MlDsa65Signature,
}

/// One validator's hybrid vote on an AppHash statement. The voter is outside the signed message,
/// as in [`crate::AppHashVoteV1`]; a verifier checks the voter's keys.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridAppHashVoteV1 {
    pub statement: AppHashStatementV1,
    pub voter: NodeId,
    pub signature: HybridSignatureV1,
}

/// One validator's hybrid vote on the child block that commits a reconfiguration, signed after
/// the reconfiguration is committed. It signs the same vote statement as a QC vote,
/// `vote_digest(chain, epoch, block_id, round)`, but under the hybrid message and DST, so it never
/// verifies as, or counts toward, a BLS-only vote.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridEpochVoteV1 {
    pub epoch: u64,
    pub block_id: Hash,
    pub round: Round,
    pub voter: NodeId,
    pub signature: HybridSignatureV1,
}

/// The epoch-change certificate of a set that requires hybrid: the two-chain BLS proof and a
/// hybrid QC over `ecc.child_block` (same block id and round as `ecc.commit_qc`).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HybridEpochChangeCertV1 {
    pub ecc: EpochChangeCert,
    pub hybrid_qc: HybridQuorumCertV1,
}

impl HybridEpochChangeCertV1 {
    /// The epoch this certificate ends.
    pub fn epoch(&self) -> u64 {
        self.ecc.epoch()
    }
}

/// An AppHash certificate in either form. Hosts keep one pipeline for both; the borsh encoding
/// (tag 0 = v0, 1 = hybrid) appears only inside [`AppHashCertResponseV2`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum AppHashCertificate {
    V1(AppHashCertV1),
    Hybrid(HybridAppHashCertV1),
}

impl AppHashCertificate {
    pub fn statement(&self) -> &AppHashStatementV1 {
        match self {
            Self::V1(certificate) => &certificate.statement,
            Self::Hybrid(certificate) => &certificate.statement,
        }
    }

    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }

    /// Number of signers.
    pub fn signer_count(&self) -> usize {
        match self {
            Self::V1(certificate) => certificate.agg.signers.count(),
            Self::Hybrid(certificate) => certificate.classical.signers.count(),
        }
    }
}

impl From<AppHashCertV1> for AppHashCertificate {
    fn from(certificate: AppHashCertV1) -> Self {
        Self::V1(certificate)
    }
}

impl From<HybridAppHashCertV1> for AppHashCertificate {
    fn from(certificate: HybridAppHashCertV1) -> Self {
        Self::Hybrid(certificate)
    }
}

/// Largest encoded [`AppHashCertResponseV2`]: a hybrid certificate of a 100-member set is about
/// 220 KB, so a page is bounded by bytes as well as by count.
pub const APP_HASH_CERT_RESPONSE_V2_MAX_BYTES: usize = 8 * 1024 * 1024;

/// A retrieval response that may carry hybrid certificates. At most
/// [`crate::APP_HASH_CERT_RESPONSE_LIMIT`] certificates and
/// [`APP_HASH_CERT_RESPONSE_V2_MAX_BYTES`] bytes; a short page is not the end of history.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AppHashCertResponseV2 {
    pub certificates: Vec<AppHashCertificate>,
}

/// Response validation failure for [`AppHashCertResponseV2`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppHashCertResponseV2Error {
    TooManyCertificates(usize),
    TooManyBytes(usize),
}

impl AppHashCertResponseV2 {
    pub fn new(certificates: Vec<AppHashCertificate>) -> Result<Self, AppHashCertResponseV2Error> {
        let response = Self { certificates };
        response.validate()?;
        Ok(response)
    }

    /// Validates both bounds after decoding untrusted wire bytes.
    pub fn validate(&self) -> Result<(), AppHashCertResponseV2Error> {
        if self.certificates.len() > usize::from(crate::APP_HASH_CERT_RESPONSE_LIMIT) {
            return Err(AppHashCertResponseV2Error::TooManyCertificates(
                self.certificates.len(),
            ));
        }
        let bytes = borsh::object_length(self).unwrap_or(usize::MAX);
        if bytes > APP_HASH_CERT_RESPONSE_V2_MAX_BYTES {
            return Err(AppHashCertResponseV2Error::TooManyBytes(bytes));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::{Member, PqPublicKey};

    fn member(tag: u8, pq: bool) -> Member {
        let base = Member::new(
            NodeId([tag; 20]),
            vec![tag; 33],
            vec![tag; 48],
            vec![tag; 96],
            1,
        );
        if pq {
            base.with_pq_keys(vec![PqPublicKey {
                alg: PQ_ALG_ML_DSA_65,
                pubkey: vec![tag; ML_DSA_65_PUBLIC_KEY_BYTES],
            }])
            .unwrap()
        } else {
            base
        }
    }

    #[test]
    fn hybrid_is_required_only_when_every_member_has_an_ml_dsa_65_key() {
        assert!(!hybrid_required(&ValidatorSet::new_members(vec![])));
        assert!(!hybrid_required(&ValidatorSet::new_members(vec![
            member(1, false),
            member(2, false)
        ])));
        assert!(!hybrid_required(&ValidatorSet::new_members(vec![
            member(1, true),
            member(2, false)
        ])));
        assert!(hybrid_required(&ValidatorSet::new_members(vec![
            member(1, true),
            member(2, true)
        ])));
        // Another algorithm does not count.
        let other = Member::new(NodeId([3; 20]), vec![3; 33], vec![3; 48], vec![3; 96], 1)
            .with_pq_keys(vec![PqPublicKey {
                alg: 0x0101,
                pubkey: vec![3; 1312],
            }])
            .unwrap();
        assert!(!hybrid_required(&ValidatorSet::new_members(vec![
            member(1, true),
            other
        ])));
    }

    #[test]
    fn hybrid_certificate_layout_is_the_spec_layout() {
        let qc = HybridQuorumCertV1 {
            cert_version: HYBRID_CERT_VERSION_V1,
            combo: HYBRID_COMBO_BLS_ML_DSA_65,
            block_id: Hash([7; 32]),
            round: Round(9),
            classical: BlsAgg {
                agg_sig: [5; BLS_SIGNATURE_BYTES],
                signers: SignerBitmap::from_indices(4, [0, 2, 3]).unwrap(),
            },
            pq_signers: SignerBitmap::from_indices(4, [0, 2, 3]).unwrap(),
            pq_sigs: vec![[1; ML_DSA_65_SIGNATURE_BYTES]; 3],
        };
        let bytes = borsh::to_vec(&qc).unwrap();
        // u8 version ‖ u16 LE combo ‖ block id ‖ u64 round ‖ BlsAgg ‖ bitmap ‖ u32 n ‖ n × 3309.
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..3], &0x0202u16.to_le_bytes());
        assert_eq!(&bytes[3..35], &[7; 32]);
        assert_eq!(&bytes[35..43], &9u64.to_le_bytes());
        assert_eq!(&bytes[43..139], &[5; 96]);
        assert_eq!(&bytes[139..144], &[1, 0, 0, 0, 0b1101]);
        assert_eq!(&bytes[144..149], &[1, 0, 0, 0, 0b1101]);
        assert_eq!(&bytes[149..153], &3u32.to_le_bytes());
        assert_eq!(bytes.len(), 153 + 3 * ML_DSA_65_SIGNATURE_BYTES);
        assert_eq!(borsh::from_slice::<HybridQuorumCertV1>(&bytes).unwrap(), qc);
        // A truncated signature does not decode.
        assert!(borsh::from_slice::<HybridQuorumCertV1>(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn response_v2_is_bounded_by_count_and_bytes() {
        let statement = AppHashStatementV1 {
            chain_id: 1,
            genesis_hash: Hash([1; 32]),
            epoch: 0,
            validator_set_hash: Hash([2; 32]),
            height: 1,
            app_hash: Hash([3; 32]),
        };
        let hybrid = AppHashCertificate::Hybrid(HybridAppHashCertV1 {
            cert_version: 1,
            combo: HYBRID_COMBO_BLS_ML_DSA_65,
            statement: statement.clone(),
            classical: BlsAgg::empty(),
            pq_signers: SignerBitmap::default(),
            pq_sigs: vec![[0; ML_DSA_65_SIGNATURE_BYTES]; 67],
        });
        assert!(AppHashCertResponseV2::new(vec![hybrid.clone(); 30]).is_ok());
        assert!(matches!(
            AppHashCertResponseV2::new(vec![hybrid; 40]),
            Err(AppHashCertResponseV2Error::TooManyBytes(_))
        ));
        let v1 = AppHashCertificate::V1(AppHashCertV1 {
            statement,
            agg: BlsAgg::empty(),
        });
        assert!(matches!(
            AppHashCertResponseV2::new(vec![v1; 65]),
            Err(AppHashCertResponseV2Error::TooManyCertificates(65))
        ));
    }
}
