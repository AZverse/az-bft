//! Hybrid BLS12-381 + ML-DSA-65 certificates (AZ L1 PQ M6): valid and invalid cases, and the
//! golden vector file `fixtures/pq-m6/hybrid_certs_v1.json` (regenerate with
//! `AZBFT_WRITE_FIXTURES=1 cargo test -p azbft-crypto --test hybrid_cert_v1`).

mod support;

use azbft_crypto::aggregator::{aggregate, AggError};
use azbft_crypto::apphash::{
    verify_app_hash_cert_v1, verify_app_hash_certificate, verify_hybrid_app_hash_cert_v1,
    AppHashCertError, AppHashCertScope,
};
use azbft_crypto::bls::BlsSecretKey;
use azbft_crypto::domain::Domain;
use azbft_crypto::hybrid::{
    aggregate_hybrid, form_hybrid_qc, hybrid_message, verify_hybrid_qc, verify_hybrid_signature,
    HybridError, NoPqVerifier, HYBRID_DST,
};
use azbft_crypto::keypair::Keypair;
use azbft_types::{
    validator_set_hash, vote_digest, AppHashCertV1, AppHashCertificate, AppHashStatementV1, Hash,
    HybridAppHashCertV1, HybridQuorumCertV1, HybridSignatureV1, Member, NodeId, PqPublicKey, Round,
    SignerBitmap, ValidatorSet, HYBRID_COMBO_BLS_ML_DSA_65, HYBRID_PQ_CONTEXT, PQ_ALG_ML_DSA_65,
};
use support::pq::{TestPqKey, TestPqVerifier};

struct Validator {
    secp: Keypair,
    bls: BlsSecretKey,
    pq: TestPqKey,
    tag: u8,
}

fn validator(tag: u8) -> Validator {
    let mut bytes = [0u8; 32];
    bytes[0] = tag;
    bytes[31] = 1;
    Validator {
        secp: Keypair::from_sk_bytes(&bytes).expect("valid test scalar"),
        bls: BlsSecretKey::from_ikm(&bytes).expect("valid ikm"),
        pq: TestPqKey::from_tag(tag),
        tag,
    }
}

fn member(v: &Validator, with_pq: bool) -> Member {
    let m = Member::new(
        v.secp.node_id(),
        v.secp.pubkey_bytes(),
        v.bls.public().to_bytes().to_vec(),
        v.bls.prove_possession().to_bytes().to_vec(),
        1,
    );
    if with_pq {
        m.with_pq_keys(vec![PqPublicKey {
            alg: PQ_ALG_ML_DSA_65,
            pubkey: v.pq.public_key(),
        }])
        .unwrap()
    } else {
        m
    }
}

/// Four validators, sorted as the set sorts them (by node id).
fn validators() -> Vec<Validator> {
    let mut all: Vec<Validator> = (1..=4).map(validator).collect();
    all.sort_by_key(|v| v.secp.node_id());
    all
}

fn set(validators: &[Validator], with_pq: &[bool]) -> ValidatorSet {
    ValidatorSet::new_members(
        validators
            .iter()
            .zip(with_pq)
            .map(|(v, pq)| member(v, *pq))
            .collect(),
    )
}

/// The vectors' AppHash checkpoint interval: the certificate's height is a checkpoint height.
const CHECKPOINT_INTERVAL: u64 = 2_000;

const SCOPE: AppHashCertScope = AppHashCertScope {
    chain_id: 7227,
    genesis_hash: Hash([0x5e; 32]),
    epoch: 20,
    checkpoint_interval: CHECKPOINT_INTERVAL,
};

fn statement(vset: &ValidatorSet) -> AppHashStatementV1 {
    AppHashStatementV1 {
        chain_id: SCOPE.chain_id,
        genesis_hash: SCOPE.genesis_hash,
        epoch: SCOPE.epoch,
        validator_set_hash: validator_set_hash(vset),
        height: 1_000_000,
        app_hash: Hash([0x27; 32]),
    }
}

fn hybrid_sig(v: &Validator, d: Domain, msg: &[u8]) -> HybridSignatureV1 {
    let m_prime = hybrid_message(HYBRID_COMBO_BLS_ML_DSA_65, d, msg);
    HybridSignatureV1 {
        combo: HYBRID_COMBO_BLS_ML_DSA_65,
        bls_signature: v.bls.sign_hybrid(d, &m_prime).to_bytes(),
        pq_signature: v.pq.sign(&m_prime, HYBRID_PQ_CONTEXT),
    }
}

fn hybrid_app_hash_cert(
    validators: &[Validator],
    vset: &ValidatorSet,
    signers: &[usize],
) -> HybridAppHashCertV1 {
    let statement = statement(vset);
    let sigs: Vec<(NodeId, HybridSignatureV1)> = signers
        .iter()
        .map(|i| {
            let v = &validators[*i];
            (
                v.secp.node_id(),
                hybrid_sig(v, Domain::AppHash, &statement.id().0),
            )
        })
        .collect();
    let parts = aggregate_hybrid(vset, &sigs).unwrap();
    HybridAppHashCertV1 {
        cert_version: 1,
        combo: HYBRID_COMBO_BLS_ML_DSA_65,
        statement,
        classical: parts.classical,
        pq_signers: parts.pq_signers,
        pq_sigs: parts.pq_sigs,
    }
}

const CHAIN: Hash = Hash([0xa5; 32]);
const QC_EPOCH: u64 = 19;
const QC_BLOCK: Hash = Hash([0x42; 32]);
const QC_ROUND: Round = Round(77);

fn hybrid_qc(
    validators: &[Validator],
    vset: &ValidatorSet,
    signers: &[usize],
) -> HybridQuorumCertV1 {
    let digest = vote_digest(&CHAIN, QC_EPOCH, &QC_BLOCK, QC_ROUND);
    let sigs: Vec<(NodeId, HybridSignatureV1)> = signers
        .iter()
        .map(|i| {
            let v = &validators[*i];
            (v.secp.node_id(), hybrid_sig(v, Domain::Vote, &digest.0))
        })
        .collect();
    form_hybrid_qc(vset, QC_BLOCK, QC_ROUND, &sigs).unwrap()
}

#[test]
fn m_prime_has_the_spec_layout() {
    let m = hybrid_message(0x0202, Domain::AppHash, b"abc");
    assert_eq!(&m[..13], b"AZ-HYBRID-V1\0");
    assert_eq!(&m[13..15], &[0x02, 0x02]);
    assert_eq!(m[15], 6);
    assert_eq!(
        &m[16..],
        &azbft_crypto::domain::digest(Domain::AppHash, b"abc")
    );
    assert_eq!(
        HYBRID_DST,
        b"AZ_HYBRID_V1_BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
    );
}

#[test]
fn a_hybrid_app_hash_certificate_verifies_when_the_set_requires_it() {
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let cert = hybrid_app_hash_cert(&vs, &vset, &[0, 1, 3]);
    assert!(verify_hybrid_app_hash_cert_v1(&cert, &SCOPE, &vset, &TestPqVerifier).is_ok());
    assert!(verify_app_hash_certificate(
        &AppHashCertificate::Hybrid(cert.clone()),
        &SCOPE,
        &vset,
        &TestPqVerifier
    )
    .is_ok());
    // All four sign: also valid.
    let all = hybrid_app_hash_cert(&vs, &vset, &[0, 1, 2, 3]);
    assert!(verify_hybrid_app_hash_cert_v1(&all, &SCOPE, &vset, &TestPqVerifier).is_ok());
    // A host without a PQ verifier never accepts one.
    assert!(matches!(
        verify_hybrid_app_hash_cert_v1(&cert, &SCOPE, &vset, &NoPqVerifier),
        Err(AppHashCertError::Hybrid(HybridError::BadPq(_)))
    ));
}

fn hybrid_err(cert: &HybridAppHashCertV1, vset: &ValidatorSet) -> HybridError {
    match verify_hybrid_app_hash_cert_v1(cert, &SCOPE, vset, &TestPqVerifier) {
        Err(AppHashCertError::Hybrid(error)) => error,
        other => panic!("expected a hybrid error, got {other:?}"),
    }
}

#[test]
fn invalid_hybrid_certificates_are_refused_whole() {
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let good = hybrid_app_hash_cert(&vs, &vset, &[0, 1, 3]);

    // Bitmap mismatch: the PQ bitmap names another signer.
    let mut c = good.clone();
    c.pq_signers = SignerBitmap::from_indices(4, [0, 1, 2]).unwrap();
    assert_eq!(hybrid_err(&c, &vset), HybridError::BitmapMismatch);

    // One bad ML-DSA signature.
    let mut c = good.clone();
    c.pq_sigs[1][100] ^= 1;
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadPq(1));

    // A missing PQ signature.
    let mut c = good.clone();
    c.pq_sigs.pop();
    assert_eq!(
        hybrid_err(&c, &vset),
        HybridError::PqCount { got: 2, signers: 3 }
    );

    // PQ signatures out of member order.
    let mut c = good.clone();
    c.pq_sigs.swap(0, 1);
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadPq(0));

    // An extra PQ signature.
    let mut c = good.clone();
    c.pq_sigs.push(c.pq_sigs[0]);
    assert!(matches!(hybrid_err(&c, &vset), HybridError::PqCount { .. }));

    // Combo relabelled to the reserved ML-DSA-44 hybrid, and an unknown version.
    let mut c = good.clone();
    c.combo = 0x0205;
    assert_eq!(hybrid_err(&c, &vset), HybridError::Combo(0x0205));
    let mut c = good.clone();
    c.cert_version = 2;
    assert_eq!(hybrid_err(&c, &vset), HybridError::Version(2));

    // Below quorum (2 of 4, quorum 3).
    let c = hybrid_app_hash_cert(&vs, &vset, &[0, 1]);
    assert!(matches!(
        hybrid_err(&c, &vset),
        HybridError::Aggregate(AggError::BelowQuorum { got: 2, need: 3 })
    ));

    // Non-canonical bitmaps (an extra trailing byte), equal on both sides.
    let mut c = good.clone();
    let mut bytes = c.classical.signers.as_bytes().to_vec();
    bytes.push(0);
    c.classical.signers = SignerBitmap::from_bytes(bytes.clone());
    c.pq_signers = SignerBitmap::from_bytes(bytes);
    assert_eq!(
        hybrid_err(&c, &vset),
        HybridError::Aggregate(AggError::NonCanonical)
    );

    // A BLS component that is a v0 aggregate (consensus DST) does not pass.
    let statement = good.statement.clone();
    let v0_sigs: Vec<(NodeId, Vec<u8>)> = [0usize, 1, 3]
        .iter()
        .map(|i| {
            (
                vs[*i].secp.node_id(),
                vs[*i]
                    .bls
                    .sign(Domain::AppHash, &statement.id().0)
                    .to_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let v0 = aggregate(&vset, &v0_sigs).unwrap();
    let mut c = good.clone();
    c.classical = v0.clone();
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadBls);

    // The statement changed under the signatures.
    let mut c = good.clone();
    c.statement.app_hash = Hash([0x28; 32]);
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadBls);

    // A PQ signature from the right key over another domain (vote instead of app hash).
    let mut c = good.clone();
    let m_vote = hybrid_message(0x0202, Domain::Vote, &statement.id().0);
    let first = vset.index_of(&vs[0].secp.node_id()).unwrap();
    assert_eq!(first, 0);
    c.pq_sigs[0] = vs[0].pq.sign(&m_vote, HYBRID_PQ_CONTEXT);
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadPq(0));

    // A PQ signature over M' under another FIPS 204 context.
    let mut c = good.clone();
    let m = hybrid_message(0x0202, Domain::AppHash, &statement.id().0);
    c.pq_sigs[0] = vs[0].pq.sign(&m, b"AZ_BIND_PQ_KEY_V1");
    assert_eq!(hybrid_err(&c, &vset), HybridError::BadPq(0));
}

#[test]
fn no_downgrade_and_no_upgrade() {
    let vs = validators();
    let hybrid_set = set(&vs, &[true; 4]);
    let partial_set = set(&vs, &[true, true, true, false]);

    // At a checkpoint height, a BLS-only certificate for a set that requires hybrid is invalid,
    // even with valid signatures (BLS-only certificate after activation).
    let statement = statement(&hybrid_set);
    let v0_sigs: Vec<(NodeId, Vec<u8>)> = vs
        .iter()
        .map(|v| {
            (
                v.secp.node_id(),
                v.bls
                    .sign(Domain::AppHash, &statement.id().0)
                    .to_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let v1 = AppHashCertV1 {
        statement: statement.clone(),
        agg: aggregate(&hybrid_set, &v0_sigs).unwrap(),
    };
    assert!(matches!(
        verify_app_hash_cert_v1(&v1, &SCOPE, &hybrid_set),
        Err(AppHashCertError::HybridRequired)
    ));
    assert!(matches!(
        verify_app_hash_certificate(
            &AppHashCertificate::V1(v1),
            &SCOPE,
            &hybrid_set,
            &TestPqVerifier
        ),
        Err(AppHashCertError::HybridRequired)
    ));

    // While one member lacks a key, BLS-only certificates stay valid and hybrid ones do not.
    let statement = AppHashStatementV1 {
        validator_set_hash: validator_set_hash(&partial_set),
        ..statement
    };
    let v0_sigs: Vec<(NodeId, Vec<u8>)> = vs
        .iter()
        .map(|v| {
            (
                v.secp.node_id(),
                v.bls
                    .sign(Domain::AppHash, &statement.id().0)
                    .to_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let v1 = AppHashCertV1 {
        statement: statement.clone(),
        agg: aggregate(&partial_set, &v0_sigs).unwrap(),
    };
    assert!(verify_app_hash_cert_v1(&v1, &SCOPE, &partial_set).is_ok());
    let hybrid = hybrid_app_hash_cert(&vs, &partial_set, &[0, 1, 2]);
    assert_eq!(hybrid_err(&hybrid, &partial_set), HybridError::NotRequired);

    // A stripped hybrid: its BLS component presented as a v0 certificate never verifies (DST).
    let hybrid = hybrid_app_hash_cert(&vs, &hybrid_set, &[0, 1, 2]);
    let stripped = AppHashCertV1 {
        statement: hybrid.statement.clone(),
        agg: hybrid.classical.clone(),
    };
    let set_without_pq = set(&vs, &[false; 4]);
    let stripped_scope_set = AppHashCertV1 {
        statement: AppHashStatementV1 {
            validator_set_hash: validator_set_hash(&set_without_pq),
            ..stripped.statement.clone()
        },
        ..stripped
    };
    assert!(matches!(
        verify_app_hash_cert_v1(&stripped_scope_set, &SCOPE, &set_without_pq),
        Err(AppHashCertError::Aggregate(AggError::BadSig))
    ));
}

#[test]
fn app_hash_certificates_are_hybrid_only_at_checkpoint_heights() {
    let vs = validators();
    let hybrid_set = set(&vs, &[true; 4]);
    let hybrid = hybrid_app_hash_cert(&vs, &hybrid_set, &[0, 1, 2]);
    assert!(azbft_types::is_app_hash_checkpoint(
        1_000_000,
        CHECKPOINT_INTERVAL
    ));
    assert!(!azbft_types::is_app_hash_checkpoint(
        1_000_001,
        CHECKPOINT_INTERVAL
    ));
    assert!(!azbft_types::is_app_hash_checkpoint(0, CHECKPOINT_INTERVAL));
    assert!(!azbft_types::is_app_hash_checkpoint(1_000_000, 0));
    assert!(azbft_types::app_hash_cert_requires_hybrid(
        &hybrid_set,
        1_000_000,
        CHECKPOINT_INTERVAL
    ));
    assert!(!azbft_types::app_hash_cert_requires_hybrid(
        &hybrid_set,
        1_000_001,
        CHECKPOINT_INTERVAL
    ));
    assert!(!azbft_types::app_hash_cert_requires_hybrid(
        &set(&vs, &[true, true, true, false]),
        1_000_000,
        CHECKPOINT_INTERVAL
    ));

    // The same certificate under a scope where its height is not a checkpoint height.
    let off = AppHashCertScope {
        checkpoint_interval: 3,
        ..SCOPE
    };
    assert!(matches!(
        verify_hybrid_app_hash_cert_v1(&hybrid, &off, &hybrid_set, &TestPqVerifier),
        Err(AppHashCertError::HybridNotExpected)
    ));
    assert!(matches!(
        verify_app_hash_certificate(
            &AppHashCertificate::Hybrid(hybrid.clone()),
            &AppHashCertScope {
                checkpoint_interval: 0,
                ..SCOPE
            },
            &hybrid_set,
            &TestPqVerifier
        ),
        Err(AppHashCertError::HybridNotExpected)
    ));
    assert!(verify_hybrid_app_hash_cert_v1(&hybrid, &SCOPE, &hybrid_set, &TestPqVerifier).is_ok());

    // At a non-checkpoint height of a hybrid set the BLS-only certificate is the valid one.
    let statement = AppHashStatementV1 {
        height: 1_000_001,
        ..statement(&hybrid_set)
    };
    let v0_sigs: Vec<(NodeId, Vec<u8>)> = vs
        .iter()
        .map(|v| {
            (
                v.secp.node_id(),
                v.bls
                    .sign(Domain::AppHash, &statement.id().0)
                    .to_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let v1 = AppHashCertV1 {
        statement,
        agg: aggregate(&hybrid_set, &v0_sigs).unwrap(),
    };
    assert!(verify_app_hash_cert_v1(&v1, &SCOPE, &hybrid_set).is_ok());
    assert!(verify_app_hash_certificate(
        &AppHashCertificate::V1(v1),
        &SCOPE,
        &hybrid_set,
        &TestPqVerifier
    )
    .is_ok());
}

#[test]
fn single_hybrid_signatures_verify_component_by_component() {
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let msg = [9u8; 32];
    let sig = hybrid_sig(&vs[2], Domain::AppHash, &msg);
    let voter = vs[2].secp.node_id();
    assert!(
        verify_hybrid_signature(&vset, &voter, &sig, Domain::AppHash, &msg, &TestPqVerifier)
            .is_ok()
    );
    // Another voter's keys.
    assert!(matches!(
        verify_hybrid_signature(
            &vset,
            &vs[1].secp.node_id(),
            &sig,
            Domain::AppHash,
            &msg,
            &TestPqVerifier
        ),
        Err(HybridError::BadBls)
    ));
    // Swapped components (BLS valid, PQ from another signer).
    let mut mixed = sig.clone();
    mixed.pq_signature = hybrid_sig(&vs[1], Domain::AppHash, &msg).pq_signature;
    assert!(matches!(
        verify_hybrid_signature(
            &vset,
            &voter,
            &mixed,
            Domain::AppHash,
            &msg,
            &TestPqVerifier
        ),
        Err(HybridError::BadPq(_))
    ));
    // Another domain.
    assert!(matches!(
        verify_hybrid_signature(&vset, &voter, &sig, Domain::Vote, &msg, &TestPqVerifier),
        Err(HybridError::BadBls)
    ));
    // Not a member.
    assert!(matches!(
        verify_hybrid_signature(
            &vset,
            &NodeId([0xee; 20]),
            &sig,
            Domain::AppHash,
            &msg,
            &TestPqVerifier
        ),
        Err(HybridError::UnknownVoter(_))
    ));
}

#[test]
fn hybrid_qcs_bind_chain_epoch_block_and_round() {
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let qc = hybrid_qc(&vs, &vset, &[1, 2, 3]);
    assert!(verify_hybrid_qc(&CHAIN, QC_EPOCH, &qc, &vset, &TestPqVerifier).is_ok());
    assert!(verify_hybrid_qc(&CHAIN, QC_EPOCH + 1, &qc, &vset, &TestPqVerifier).is_err());
    assert!(verify_hybrid_qc(&Hash([0xa6; 32]), QC_EPOCH, &qc, &vset, &TestPqVerifier).is_err());
    let mut other = qc.clone();
    other.round = Round(78);
    assert!(verify_hybrid_qc(&CHAIN, QC_EPOCH, &other, &vset, &TestPqVerifier).is_err());
    let mut other = qc.clone();
    other.block_id = Hash([0x43; 32]);
    assert!(verify_hybrid_qc(&CHAIN, QC_EPOCH, &other, &vset, &TestPqVerifier).is_err());
}

// ---------------------------------------------------------------------------------------------
// Golden vectors
// ---------------------------------------------------------------------------------------------

fn hexs(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/pq-m6/hybrid_certs_v1.json")
}

fn render_fixture() -> String {
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let cert = hybrid_app_hash_cert(&vs, &vset, &[0, 1, 3]);
    let qc = hybrid_qc(&vs, &vset, &[1, 2, 3]);
    let statement = &cert.statement;
    let app_m = hybrid_message(0x0202, Domain::AppHash, &statement.id().0);
    let vote = vote_digest(&CHAIN, QC_EPOCH, &QC_BLOCK, QC_ROUND);
    let vote_m = hybrid_message(0x0202, Domain::Vote, &vote.0);
    let cert_bytes = borsh::to_vec(&cert).unwrap();
    let qc_bytes = borsh::to_vec(&qc).unwrap();
    let members: Vec<String> = vs
        .iter()
        .map(|v| {
            format!(
                "    {{\"tag\": {}, \"node_id_hex\": \"{}\", \"bls_public_hex\": \"{}\", \"ml_dsa_65_seed_hex\": \"{}\", \"ml_dsa_65_public_blake3_hex\": \"{}\"}}",
                v.tag,
                hexs(&v.secp.node_id().0),
                hexs(&v.bls.public().to_bytes()),
                hexs(&[v.tag; 32]),
                hexs(blake3::hash(&v.pq.public_key()).as_bytes()),
            )
        })
        .collect();
    format!(
        r#"{{
  "schema": "az-crypto-vectors/v1",
  "alg": "hybrid-bls12-381-min-pk+ml-dsa-65",
  "alg_id": "0x0202",
  "context": {{"bls_dst": "AZ_HYBRID_V1_BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_", "ml_dsa_ctx": "AZ-HYBRID-V1"}},
  "note": "Generated by az-bft crates/azbft-crypto/tests/hybrid_cert_v1.rs. Keys: secp and BLS from the 32-byte scalar/IKM [tag, 0 x 30, 1]; ML-DSA-65 from the seed xi = [tag; 32], signed deterministically (rnd = 0). Members are in set order (ascending node id); every member has stake 1.",
  "app_hash_checkpoint_interval": {interval},
  "validator_set_hash_hex": "{vset_hash}",
  "validators": [
{members}
  ],
  "app_hash_certificate": {{
    "statement_borsh_hex": "{statement}",
    "statement_id_hex": "{statement_id}",
    "m_prime_hex": "{app_m}",
    "signer_indices": [0, 1, 3],
    "certificate_borsh_len": {cert_len},
    "certificate_blake3_hex": "{cert_hash}",
    "certificate_borsh_hex": "{cert_hex}"
  }},
  "epoch_change_qc": {{
    "chain_hex": "{chain}",
    "epoch": {epoch},
    "block_id_hex": "{block}",
    "round": {round},
    "vote_digest_hex": "{vote}",
    "m_prime_hex": "{vote_m}",
    "signer_indices": [1, 2, 3],
    "certificate_borsh_len": {qc_len},
    "certificate_blake3_hex": "{qc_hash}",
    "certificate_borsh_hex": "{qc_hex}"
  }},
  "invalid_mutations": [
    {{"name": "bitmap-mismatch", "mutate": "pq_signers := bitmap of [0, 1, 2]", "expect": "invalid"}},
    {{"name": "bad-ml-dsa-sig", "mutate": "pq_sigs[1][100] ^= 1", "expect": "invalid"}},
    {{"name": "missing-pq-sig", "mutate": "drop the last pq_sigs entry", "expect": "invalid"}},
    {{"name": "combo-relabelled", "mutate": "combo := 0x0205", "expect": "invalid"}},
    {{"name": "version", "mutate": "cert_version := 2", "expect": "invalid"}},
    {{"name": "bls-only-after-activation", "mutate": "AppHashCertV1 {{ statement, agg: classical }}", "expect": "invalid"}},
    {{"name": "not-a-checkpoint", "mutate": "verify with app_hash_checkpoint_interval := 3 (the height is no longer a checkpoint height)", "expect": "invalid"}}
  ]
}}
"#,
        interval = CHECKPOINT_INTERVAL,
        vset_hash = hexs(&validator_set_hash(&vset).0),
        members = members.join(",\n"),
        statement = hexs(&borsh::to_vec(statement).unwrap()),
        statement_id = hexs(&statement.id().0),
        app_m = hexs(&app_m),
        cert_len = cert_bytes.len(),
        cert_hash = hexs(blake3::hash(&cert_bytes).as_bytes()),
        cert_hex = hexs(&cert_bytes),
        chain = hexs(&CHAIN.0),
        epoch = QC_EPOCH,
        block = hexs(&QC_BLOCK.0),
        round = QC_ROUND.0,
        vote = hexs(&vote.0),
        vote_m = hexs(&vote_m),
        qc_len = qc_bytes.len(),
        qc_hash = hexs(blake3::hash(&qc_bytes).as_bytes()),
        qc_hex = hexs(&qc_bytes),
    )
}

#[test]
fn golden_vectors_are_pinned() {
    let rendered = render_fixture();
    let path = fixture_path();
    if std::env::var_os("AZBFT_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
    }
    let pinned = std::fs::read_to_string(&path).expect("fixture present");
    assert_eq!(rendered, pinned, "hybrid certificate vectors drifted");

    // The pinned bytes decode and verify.
    let vs = validators();
    let vset = set(&vs, &[true; 4]);
    let value: Vec<&str> = pinned
        .lines()
        .filter(|l| l.contains("\"certificate_borsh_hex\""))
        .map(|l| l.split('"').nth(3).unwrap())
        .collect();
    let cert: HybridAppHashCertV1 = borsh::from_slice(&hex::decode(value[0]).unwrap()).unwrap();
    assert!(verify_hybrid_app_hash_cert_v1(&cert, &SCOPE, &vset, &TestPqVerifier).is_ok());
    // not-a-checkpoint
    let off = AppHashCertScope {
        checkpoint_interval: 3,
        ..SCOPE
    };
    assert!(matches!(
        verify_hybrid_app_hash_cert_v1(&cert, &off, &vset, &TestPqVerifier),
        Err(AppHashCertError::HybridNotExpected)
    ));
    let qc: HybridQuorumCertV1 = borsh::from_slice(&hex::decode(value[1]).unwrap()).unwrap();
    assert!(verify_hybrid_qc(&CHAIN, QC_EPOCH, &qc, &vset, &TestPqVerifier).is_ok());
}
