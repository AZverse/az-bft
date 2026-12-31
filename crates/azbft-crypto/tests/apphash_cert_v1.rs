use azbft_crypto::aggregator::{aggregate, AggError};
use azbft_crypto::apphash::{verify_app_hash_cert_v1, AppHashCertError, AppHashCertScope};
use azbft_crypto::bls::BlsSecretKey;
use azbft_crypto::domain::Domain;
use azbft_crypto::keypair::Keypair;
use azbft_types::{
    validator_set_hash, AppHashCertV1, AppHashStatementV1, BlsAgg, Hash, Member, NodeId,
    SignerBitmap, ValidatorSet,
};

/// A validator's identity key and vote key, derived from `seed` without the
/// test-key feature.
fn test_validator(seed: u64) -> (Keypair, BlsSecretKey) {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes[31] = 1;
    (
        Keypair::from_sk_bytes(&bytes).expect("valid test scalar"),
        BlsSecretKey::from_ikm(&bytes).expect("valid ikm"),
    )
}

fn member((secp, bls): &(Keypair, BlsSecretKey)) -> Member {
    Member::new(
        secp.node_id(),
        secp.pubkey_bytes(),
        bls.public().to_bytes().to_vec(),
        bls.prove_possession().to_bytes().to_vec(),
        1,
    )
}

fn setup() -> (
    Vec<(Keypair, BlsSecretKey)>,
    ValidatorSet,
    AppHashStatementV1,
) {
    let validators = (0..4)
        .map(|seed| test_validator(100 + seed))
        .collect::<Vec<_>>();
    let vset = ValidatorSet::new_members(validators.iter().map(member).collect());
    let statement = AppHashStatementV1 {
        chain_id: 1337,
        genesis_hash: Hash([0x5e; 32]),
        epoch: 7,
        validator_set_hash: validator_set_hash(&vset),
        height: 10_000,
        app_hash: Hash([0x27; 32]),
    };
    (validators, vset, statement)
}

/// The scope `setup`'s statement belongs to.
const SCOPE: AppHashCertScope = AppHashCertScope {
    chain_id: 1337,
    genesis_hash: Hash([0x5e; 32]),
    epoch: 7,
    checkpoint_interval: 2_000,
};

fn votes(
    validators: &[(Keypair, BlsSecretKey)],
    statement: &AppHashStatementV1,
    domain: Domain,
    count: usize,
) -> Vec<(NodeId, Vec<u8>)> {
    validators
        .iter()
        .take(count)
        .map(|(secp, bls)| {
            (
                secp.node_id(),
                bls.sign(domain, &statement.id().0).to_bytes().to_vec(),
            )
        })
        .collect()
}

fn cert(
    vset: &ValidatorSet,
    statement: AppHashStatementV1,
    votes: &[(NodeId, Vec<u8>)],
) -> AppHashCertV1 {
    AppHashCertV1 {
        statement,
        agg: aggregate(vset, votes).expect("aggregate"),
    }
}

#[test]
fn apphash_certificate_v1_accepts_three_of_four_stake() {
    let (validators, vset, statement) = setup();
    let cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 3),
    );
    assert!(verify_app_hash_cert_v1(&cert, &SCOPE, &vset).is_ok());
}

#[test]
fn apphash_certificate_v1_rejects_mismatched_validator_set_hash() {
    let (validators, vset, statement) = setup();
    let mut cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 3),
    );
    cert.statement.validator_set_hash = Hash([0xff; 32]);
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::ValidatorSetHashMismatch)
    ));
}

#[test]
fn apphash_certificate_v1_rejects_below_quorum() {
    let (validators, vset, statement) = setup();
    let cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 2),
    );
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::Aggregate(AggError::BelowQuorum {
            got: 2,
            need: 3
        }))
    ));
}

#[test]
fn apphash_certificate_v1_rejects_non_canonical_signers() {
    let (validators, vset, statement) = setup();
    let mut cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 3),
    );
    let mut bytes = cert.agg.signers.as_bytes().to_vec();
    bytes.push(0);
    cert.agg.signers = SignerBitmap::from_bytes(bytes);
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::Aggregate(AggError::NonCanonical))
    ));
}

#[test]
fn apphash_certificate_v1_rejects_a_non_signer_named_as_signer() {
    let (validators, vset, statement) = setup();
    let mut cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 3),
    );
    cert.agg.signers = SignerBitmap::from_indices(4, [0, 1, 2, 3]).unwrap();
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::Aggregate(AggError::BadSig))
    ));
}

#[test]
fn apphash_certificate_v1_rejects_malformed_signature() {
    let (_, vset, statement) = setup();
    let cert = AppHashCertV1 {
        statement,
        agg: BlsAgg {
            agg_sig: [0x01; 96],
            signers: SignerBitmap::from_indices(4, [0, 1, 2]).unwrap(),
        },
    };
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::Aggregate(AggError::Malformed(_)))
    ));
}

#[test]
fn apphash_certificate_v1_rejects_vote_domain_signature() {
    let (validators, vset, statement) = setup();
    let cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::Vote, 3),
    );
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &SCOPE, &vset),
        Err(AppHashCertError::Aggregate(AggError::BadSig))
    ));
}

#[test]
fn apphash_certificate_v1_rejects_another_chain_genesis_or_epoch() {
    let (validators, vset, statement) = setup();
    let cert = cert(
        &vset,
        statement.clone(),
        &votes(&validators, &statement, Domain::AppHash, 3),
    );
    let scope = |chain_id, genesis_hash, epoch| AppHashCertScope {
        chain_id,
        genesis_hash,
        epoch,
        checkpoint_interval: 2_000,
    };
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &scope(1338, SCOPE.genesis_hash, 7), &vset),
        Err(AppHashCertError::ChainIdMismatch)
    ));
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &scope(1337, Hash([0x5f; 32]), 7), &vset),
        Err(AppHashCertError::GenesisHashMismatch)
    ));
    assert!(matches!(
        verify_app_hash_cert_v1(&cert, &scope(1337, SCOPE.genesis_hash, 8), &vset),
        Err(AppHashCertError::EpochMismatch)
    ));
}
