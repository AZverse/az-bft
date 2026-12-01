//! Deterministic public conformance artifacts for the alpha protocol.

use crate::{devnet_chain, run_devnet, DevnetConfig, DevnetError};
use azbft_core::{verify_equivocation_proof, verify_reconfig_authorized};
use azbft_crypto::aggregator::{aggregate_timeout_cert, verify_agg, verify_timeout_cert};
use azbft_crypto::domain::Domain;
use azbft_crypto::test_keys::{validator_set, TestValidator};
use azbft_types::{
    timeout_digest, vote_digest, BlsAgg, EquivocationProof, Hash, HighExtend, NodeId, OperatorSet,
    QuorumCert, Reconfig, Round, Signed, TimeoutCert, TimeoutInfo, ValidatorSet, Vote,
};
use borsh::BorshSerialize;
use std::fmt::Write as _;

/// One generated file relative to `fixtures/v0.1.0-alpha/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureArtifact {
    pub relative_path: &'static str,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    #[error(transparent)]
    Devnet(#[from] DevnetError),
    #[error("failed to encode {0}")]
    Encoding(&'static str),
    #[error("fixture invariant failed: {0}")]
    Invariant(&'static str),
}

/// The genesis hash every standalone fixture signature is bound to.
pub fn fixture_chain() -> Hash {
    devnet_chain(0)
}

fn encode<T: BorshSerialize>(name: &'static str, value: &T) -> Result<Vec<u8>, FixtureError> {
    borsh::to_vec(value).map_err(|_| FixtureError::Encoding(name))
}

fn aggregate(
    vset: &ValidatorSet,
    validators: &[TestValidator],
    signers: usize,
    domain: Domain,
    message: &[u8],
) -> Result<BlsAgg, FixtureError> {
    let signatures = validators
        .iter()
        .take(signers)
        .map(|validator| (validator.node_id(), validator.sign_bls(domain, message)))
        .collect::<Vec<_>>();
    azbft_crypto::aggregator::aggregate(vset, &signatures)
        .ok_or(FixtureError::Invariant("nothing to aggregate"))
}

fn timeout_cert(
    vset: &ValidatorSet,
    validators: &[TestValidator],
    signers: usize,
    round: Round,
    high_qc: &QuorumCert,
) -> Result<TimeoutCert, FixtureError> {
    let chain = fixture_chain();
    let entries = validators
        .iter()
        .take(signers)
        .map(|validator| {
            let info = TimeoutInfo {
                epoch: 0,
                round,
                high_qc_round: high_qc.round,
                high_tip_round: Round(0),
            };
            (
                validator.node_id(),
                info,
                validator.sign_bls(Domain::Timeout, &timeout_digest(&chain, &info).0),
            )
        })
        .collect::<Vec<(NodeId, TimeoutInfo, Vec<u8>)>>();
    aggregate_timeout_cert(vset, 0, round, &entries, HighExtend::Qc(high_qc.clone()))
        .ok_or(FixtureError::Invariant("timeout certificate did not form"))
}

fn signed_vote(validator: &TestValidator, block_id: Hash, round: Round) -> Signed<Vote> {
    let vote = Vote {
        epoch: 0,
        block_id,
        round,
        voter: validator.node_id(),
    };
    let digest = vote_digest(&fixture_chain(), vote.epoch, &vote.block_id, vote.round);
    Signed {
        inner: vote,
        sig: validator.sign_bls(Domain::Vote, &digest.0),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("write to String");
    }
    output
}

/// Build all generated files committed under `fixtures/v0.1.0-alpha/`.
///
/// Test identities are derived from low-entropy seeds and must never be used for
/// production keys.
pub fn build_fixture_set() -> Result<Vec<FixtureArtifact>, FixtureError> {
    let valid_transcript = run_devnet(DevnetConfig {
        validators: 4,
        blocks: 5,
        seed: 42,
    })?;
    if valid_transcript.finalized.len() != 5 {
        return Err(FixtureError::Invariant(
            "valid transcript must finalize five blocks",
        ));
    }
    let valid_transcript_bytes = encode("valid transcript", &valid_transcript)?;

    let mut invalid_transcript = valid_transcript.clone();
    invalid_transcript
        .finalized
        .last_mut()
        .ok_or(FixtureError::Invariant("transcript is empty"))?
        .certificate
        .commit_qc
        .agg
        .agg_sig[0] ^= 1;
    let invalid_transcript_bytes = encode("invalid transcript", &invalid_transcript)?;

    let chain = fixture_chain();
    let mut validators = (1..=4).map(TestValidator::from_seed).collect::<Vec<_>>();
    // Signer bitmaps index the set in NodeId order; keep the same order here.
    validators.sort_by_key(TestValidator::node_id);
    let validator_set = validator_set(&validators, 1);
    if validator_set.quorum() != 3 {
        return Err(FixtureError::Invariant(
            "four equal validators must require three signatures",
        ));
    }

    let certified_block = Hash([0x42; 32]);
    let qc_round = Round(7);
    let qc_digest = vote_digest(&chain, 0, &certified_block, qc_round);
    let valid_qc = QuorumCert {
        block_id: certified_block,
        round: qc_round,
        agg: aggregate(&validator_set, &validators, 3, Domain::Vote, &qc_digest.0)?,
    };
    let invalid_qc = QuorumCert {
        block_id: certified_block,
        round: qc_round,
        agg: aggregate(&validator_set, &validators, 2, Domain::Vote, &qc_digest.0)?,
    };
    if verify_agg(&valid_qc.agg, &qc_digest, Domain::Vote, &validator_set).is_err() {
        return Err(FixtureError::Invariant("valid QC did not verify"));
    }
    if verify_agg(&invalid_qc.agg, &qc_digest, Domain::Vote, &validator_set).is_ok() {
        return Err(FixtureError::Invariant("below-quorum QC verified"));
    }

    let tc_round = Round(9);
    let valid_tc = timeout_cert(&validator_set, &validators, 3, tc_round, &valid_qc)?;
    let invalid_tc = timeout_cert(&validator_set, &validators, 2, tc_round, &valid_qc)?;
    // Signers reported QC round 7; a certificate presenting a lower high QC
    // (here the genesis QC) is invalid.
    let mut lower_high_qc_tc = valid_tc.clone();
    lower_high_qc_tc.high_extend = HighExtend::Qc(QuorumCert::genesis());
    if verify_timeout_cert(&chain, &valid_tc, &validator_set).is_err() {
        return Err(FixtureError::Invariant("valid TC did not verify"));
    }
    if verify_timeout_cert(&chain, &invalid_tc, &validator_set).is_ok() {
        return Err(FixtureError::Invariant("below-quorum TC verified"));
    }
    if verify_timeout_cert(&chain, &lower_high_qc_tc, &validator_set).is_ok() {
        return Err(FixtureError::Invariant("TC with a lower high QC verified"));
    }

    let vote = Vote {
        epoch: 0,
        block_id: certified_block,
        round: qc_round,
        voter: validators[0].node_id(),
    };
    let vote_bytes = encode("vote", &vote)?;
    let vote_digest_bytes = vote_digest(&chain, vote.epoch, &vote.block_id, vote.round)
        .0
        .to_vec();
    let vote_signature = validators[0].sign_bls(Domain::Vote, &vote_digest_bytes);

    let proof = EquivocationProof::new(
        signed_vote(&validators[0], Hash([0x11; 32]), Round(11)),
        signed_vote(&validators[0], Hash([0x22; 32]), Round(11)),
    );
    if !verify_equivocation_proof(&chain, &proof, &validator_set) {
        return Err(FixtureError::Invariant("equivocation proof did not verify"));
    }
    let reconfiguration = Reconfig {
        next_set: validator_set.without(&validators[0].node_id()),
        evidence: vec![proof.clone()],
        operator_sig: None,
        jail: None,
    };
    let unused_operator = OperatorSet::single(validators[3].secp.pubkey_bytes());
    if !verify_reconfig_authorized(
        &chain,
        &validator_set,
        &reconfiguration,
        0,
        &unused_operator,
    ) {
        return Err(FixtureError::Invariant(
            "evidence removal reconfiguration was rejected",
        ));
    }

    let mut manifest = String::new();
    writeln!(&mut manifest, "azbft_conformance_version=0.1.0-alpha").unwrap();
    writeln!(
        &mut manifest,
        "warning=low-entropy public test identities; never use in production"
    )
    .unwrap();
    writeln!(&mut manifest, "validator_count=4").unwrap();
    writeln!(&mut manifest, "stake_per_validator=1").unwrap();
    writeln!(&mut manifest, "quorum_stake=3").unwrap();
    writeln!(&mut manifest, "chain_genesis_hash={}", hex(&chain.0)).unwrap();
    writeln!(
        &mut manifest,
        "transcript_chain_genesis_hash={}",
        hex(&valid_transcript.chain.0)
    )
    .unwrap();
    for (index, validator) in validators.iter().enumerate() {
        let seed = (1..=4)
            .find(|seed| TestValidator::from_seed(*seed).node_id() == validator.node_id())
            .unwrap_or_default();
        writeln!(&mut manifest, "validator_{}_seed={}", index + 1, seed).unwrap();
        writeln!(
            &mut manifest,
            "validator_{}_node_id={}",
            index + 1,
            hex(&validator.node_id().0)
        )
        .unwrap();
        writeln!(
            &mut manifest,
            "validator_{}_secp_public_key={}",
            index + 1,
            hex(&validator.secp.pubkey_bytes())
        )
        .unwrap();
        writeln!(
            &mut manifest,
            "validator_{}_bls_public_key={}",
            index + 1,
            hex(&validator.bls.public().to_bytes())
        )
        .unwrap();
    }
    writeln!(&mut manifest, "finality-valid.azbft=valid").unwrap();
    writeln!(&mut manifest, "finality-invalid-qc.azbft=invalid").unwrap();
    writeln!(&mut manifest, "qc-valid.borsh=valid").unwrap();
    writeln!(&mut manifest, "qc-invalid-below-quorum.borsh=invalid").unwrap();
    writeln!(&mut manifest, "tc-valid-epoch-0.borsh=valid").unwrap();
    writeln!(
        &mut manifest,
        "tc-invalid-below-quorum-epoch-0.borsh=invalid"
    )
    .unwrap();
    writeln!(
        &mut manifest,
        "tc-invalid-lower-high-qc-epoch-0.borsh=invalid"
    )
    .unwrap();
    writeln!(&mut manifest, "equivocation-proof.borsh=valid").unwrap();
    writeln!(
        &mut manifest,
        "reconfiguration-evidence-removal.borsh=valid"
    )
    .unwrap();

    let mut artifacts = vec![
        FixtureArtifact {
            relative_path: "finality-valid.azbft",
            bytes: valid_transcript_bytes,
        },
        FixtureArtifact {
            relative_path: "finality-invalid-qc.azbft",
            bytes: invalid_transcript_bytes,
        },
        FixtureArtifact {
            relative_path: "validator-set.borsh",
            bytes: encode("validator set", &validator_set)?,
        },
        FixtureArtifact {
            relative_path: "vote.borsh",
            bytes: vote_bytes,
        },
        FixtureArtifact {
            relative_path: "vote-digest.bin",
            bytes: vote_digest_bytes,
        },
        FixtureArtifact {
            relative_path: "vote-signature.bin",
            bytes: vote_signature,
        },
        FixtureArtifact {
            relative_path: "qc-valid.borsh",
            bytes: encode("valid QC", &valid_qc)?,
        },
        FixtureArtifact {
            relative_path: "qc-invalid-below-quorum.borsh",
            bytes: encode("invalid QC", &invalid_qc)?,
        },
        FixtureArtifact {
            relative_path: "tc-valid-epoch-0.borsh",
            bytes: encode("valid TC", &valid_tc)?,
        },
        FixtureArtifact {
            relative_path: "tc-invalid-below-quorum-epoch-0.borsh",
            bytes: encode("invalid TC", &invalid_tc)?,
        },
        FixtureArtifact {
            relative_path: "tc-invalid-lower-high-qc-epoch-0.borsh",
            bytes: encode("TC with a lower high QC", &lower_high_qc_tc)?,
        },
        FixtureArtifact {
            relative_path: "equivocation-proof.borsh",
            bytes: encode("equivocation proof", &proof)?,
        },
        FixtureArtifact {
            relative_path: "reconfiguration-evidence-removal.borsh",
            bytes: encode("evidence removal reconfiguration", &reconfiguration)?,
        },
        FixtureArtifact {
            relative_path: "MANIFEST.txt",
            bytes: manifest.into_bytes(),
        },
    ];

    let mut checksums = String::new();
    for artifact in &artifacts {
        writeln!(
            &mut checksums,
            "{}  {}",
            blake3::hash(&artifact.bytes).to_hex(),
            artifact.relative_path
        )
        .unwrap();
    }
    artifacts.push(FixtureArtifact {
        relative_path: "BLAKE3SUMS",
        bytes: checksums.into_bytes(),
    });
    Ok(artifacts)
}
