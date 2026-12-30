//! Hybrid epoch-change certificates (AZ L1 PQ M6): a transition whose signing set requires hybrid
//! certificates needs a hybrid QC over the child block that commits it; no other transition may
//! carry one.

#[path = "../../azbft-crypto/tests/support/pq.rs"]
mod pq;

use azbft_core::{
    verify_checkpoint, verify_checkpoint_epoch_chain, verify_checkpoint_epoch_chain_classical,
    verify_checkpoint_epoch_chain_hybrid, verify_checkpoint_hybrid, verify_epoch_change_cert,
    verify_epoch_change_cert_classical, verify_epoch_transition, verify_hybrid_epoch_change_cert,
};
use azbft_crypto::aggregator::aggregate;
use azbft_crypto::domain::Domain;
use azbft_crypto::hybrid::{form_hybrid_qc, hybrid_message, NoPqVerifier};
use azbft_crypto::test_keys::TestValidator;
use azbft_types::*;
use pq::{TestPqKey, TestPqVerifier};

const CHAIN: Hash = Hash([0xa5; 32]);

struct V {
    classical: TestValidator,
    pq: TestPqKey,
}

fn validators(from: u64) -> Vec<V> {
    (from..from + 4)
        .map(|seed| V {
            classical: TestValidator::from_seed(seed),
            pq: TestPqKey::from_tag(seed as u8),
        })
        .collect()
}

fn set(vs: &[V], with_pq: bool) -> ValidatorSet {
    ValidatorSet::new_members(
        vs.iter()
            .map(|v| {
                let m = v.classical.member(1);
                if with_pq {
                    m.with_pq_keys(vec![PqPublicKey {
                        alg: PQ_ALG_ML_DSA_65,
                        pubkey: v.pq.public_key(),
                    }])
                    .unwrap()
                } else {
                    m
                }
            })
            .collect(),
    )
}

fn qc(vset: &ValidatorSet, vs: &[V], epoch: u64, block_id: Hash, round: Round) -> QuorumCert {
    let sigs: Vec<(NodeId, Vec<u8>)> = vs
        .iter()
        .take(3)
        .map(|v| {
            (
                v.classical.node_id(),
                v.classical.sign_bls(
                    Domain::Vote,
                    &vote_digest(&CHAIN, epoch, &block_id, round).0,
                ),
            )
        })
        .collect();
    QuorumCert {
        block_id,
        round,
        agg: aggregate(vset, &sigs).unwrap(),
    }
}

fn hybrid_qc(
    vset: &ValidatorSet,
    vs: &[V],
    signers: &[usize],
    epoch: u64,
    block_id: Hash,
    round: Round,
) -> HybridQuorumCertV1 {
    let digest = vote_digest(&CHAIN, epoch, &block_id, round);
    let m_prime = hybrid_message(HYBRID_COMBO_BLS_ML_DSA_65, Domain::Vote, &digest.0);
    let sigs: Vec<(NodeId, HybridSignatureV1)> = signers
        .iter()
        .map(|i| {
            let v = &vs[*i];
            let bls = &v.classical.bls;
            (
                v.classical.node_id(),
                HybridSignatureV1 {
                    combo: HYBRID_COMBO_BLS_ML_DSA_65,
                    bls_signature: bls.sign_hybrid(Domain::Vote, &m_prime).to_bytes(),
                    pq_signature: v.pq.sign(&m_prime, HYBRID_PQ_CONTEXT),
                },
            )
        })
        .collect();
    form_hybrid_qc(vset, block_id, round, &sigs).unwrap()
}

/// The epoch-change certificate ending `epoch`, signed by `vs` (set `vset`), handing over to
/// `next`.
fn ecc(vset: &ValidatorSet, vs: &[V], epoch: u64, next: ValidatorSet) -> EpochChangeCert {
    let r0 = 5u64;
    let recfg = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch,
        round: Round(r0),
        parent_qc: QuorumCert::genesis(),
        payload_hash: blake3_id(&format!("recfg-{epoch}")),
        author: NodeId::default(),
        reconfig: Some(Reconfig {
            next_set: next,
            evidence: vec![],
            operator_sig: None,
            jail: None,
        }),
    };
    let child = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch,
        round: Round(r0 + 1),
        parent_qc: qc(vset, vs, epoch, recfg.id(), Round(r0)),
        payload_hash: blake3_id(&format!("child-{epoch}")),
        author: NodeId::default(),
        reconfig: None,
    };
    let commit_qc = qc(vset, vs, epoch, child.id(), Round(r0 + 1));
    EpochChangeCert {
        reconfig_block: recfg,
        child_block: child,
        commit_qc,
    }
}

struct Chain {
    genesis: ValidatorSet,
    eccs: Vec<EpochChangeCert>,
    hybrid_qcs: Vec<HybridQuorumCertV1>,
    checkpoint: Checkpoint,
}

/// Genesis set without PQ keys (epoch 0), then two sets that require hybrid (epochs 1 and 2).
fn chain() -> Chain {
    let g = validators(10);
    let s1 = validators(20);
    let s2 = validators(30);
    let genesis = set(&g, false);
    let set1 = set(&s1, true);
    let set2 = set(&s2, true);
    let e0 = ecc(&genesis, &g, 0, set1.clone());
    let e1 = ecc(&set1, &s1, 1, set2.clone());
    let h1 = hybrid_qc(
        &set1,
        &s1,
        &[0, 2, 3],
        1,
        e1.child_block.id(),
        e1.child_block.round,
    );
    let checkpoint = Checkpoint {
        height: 1,
        epoch: 2,
        validator_set: set2,
        chain_anchor: ChainAnchorV2::from_block(&e1.reconfig_block),
        commit_cert: CommitCert {
            block: e1.reconfig_block.clone(),
            child: e1.child_block.clone(),
            commit_qc: e1.commit_qc.clone(),
        },
    };
    Chain {
        genesis,
        eccs: vec![e0, e1],
        hybrid_qcs: vec![h1],
        checkpoint,
    }
}

#[test]
fn a_set_without_pq_keys_certifies_epoch_changes_as_before() {
    let c = chain();
    let e0 = &c.eccs[0];
    assert!(verify_epoch_change_cert(&CHAIN, e0, &c.genesis, 0));
    assert!(verify_epoch_transition(
        &CHAIN,
        e0,
        None,
        &c.genesis,
        0,
        &NoPqVerifier
    ));
    // Nothing hybrid is accepted for it.
    let s1 = validators(20);
    let set1 = set(&s1, true);
    let foreign = hybrid_qc(
        &set1,
        &s1,
        &[0, 1, 2],
        0,
        e0.child_block.id(),
        e0.child_block.round,
    );
    assert!(!verify_epoch_transition(
        &CHAIN,
        e0,
        Some(&foreign),
        &c.genesis,
        0,
        &TestPqVerifier
    ));
    // A checkpoint chain of only such sets verifies identically with and without the hybrid API.
    let g = validators(10);
    let genesis = c.genesis.clone();
    let next = set(&validators(40), false);
    let only = ecc(&genesis, &g, 0, next.clone());
    let cp = Checkpoint {
        height: 1,
        epoch: 1,
        validator_set: next,
        chain_anchor: ChainAnchorV2::from_block(&only.reconfig_block),
        commit_cert: CommitCert {
            block: only.reconfig_block.clone(),
            child: only.child_block.clone(),
            commit_qc: only.commit_qc.clone(),
        },
    };
    assert!(verify_checkpoint(
        &CHAIN,
        &cp,
        &genesis,
        std::slice::from_ref(&only)
    ));
    assert!(verify_checkpoint_hybrid(
        &CHAIN,
        &cp,
        &genesis,
        std::slice::from_ref(&only),
        &[],
        &TestPqVerifier
    ));
}

#[test]
fn a_set_that_requires_hybrid_needs_the_hybrid_commit_qc() {
    let c = chain();
    let set1 = c.eccs[0].next_set().clone();
    let e1 = &c.eccs[1];
    let h1 = &c.hybrid_qcs[0];

    // BLS-only after activation: refused (no downgrade), although its BLS proof is sound.
    assert!(!verify_epoch_change_cert(&CHAIN, e1, &set1, 1));
    assert!(verify_epoch_change_cert_classical(&CHAIN, e1, &set1, 1));
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        None,
        &set1,
        1,
        &TestPqVerifier
    ));

    let hybrid = HybridEpochChangeCertV1 {
        ecc: e1.clone(),
        hybrid_qc: h1.clone(),
    };
    assert!(verify_hybrid_epoch_change_cert(
        &CHAIN,
        &hybrid,
        &set1,
        1,
        &TestPqVerifier
    ));
    assert!(!verify_hybrid_epoch_change_cert(
        &CHAIN,
        &hybrid,
        &set1,
        1,
        &NoPqVerifier
    ));
    assert!(!verify_hybrid_epoch_change_cert(
        &CHAIN,
        &hybrid,
        &set1,
        2,
        &TestPqVerifier
    ));

    // The hybrid QC must certify the child block: not the reconfiguration block, not another round.
    let s1 = validators(20);
    let wrong_block = hybrid_qc(
        &set1,
        &s1,
        &[0, 1, 2],
        1,
        e1.reconfig_block.id(),
        e1.child_block.round,
    );
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        Some(&wrong_block),
        &set1,
        1,
        &TestPqVerifier
    ));
    let wrong_round = hybrid_qc(
        &set1,
        &s1,
        &[0, 1, 2],
        1,
        e1.child_block.id(),
        Round(e1.child_block.round.0 + 1),
    );
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        Some(&wrong_round),
        &set1,
        1,
        &TestPqVerifier
    ));

    // One bad ML-DSA signature, a missing one, a bitmap mismatch.
    let mut bad = h1.clone();
    bad.pq_sigs[2][7] ^= 0x80;
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        Some(&bad),
        &set1,
        1,
        &TestPqVerifier
    ));
    let mut missing = h1.clone();
    missing.pq_sigs.truncate(2);
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        Some(&missing),
        &set1,
        1,
        &TestPqVerifier
    ));
    let mut mismatch = h1.clone();
    mismatch.pq_signers = SignerBitmap::from_indices(4, [0, 1, 2, 3]).unwrap();
    assert!(!verify_epoch_transition(
        &CHAIN,
        e1,
        Some(&mismatch),
        &set1,
        1,
        &TestPqVerifier
    ));
}

#[test]
fn checkpoint_chains_carry_exactly_one_hybrid_qc_per_hybrid_transition() {
    let c = chain();
    let cp = &c.checkpoint;
    // The BLS-only API refuses a chain that crosses a hybrid set.
    assert!(verify_checkpoint_epoch_chain(&CHAIN, &c.genesis, 2, &c.eccs).is_none());
    assert!(!verify_checkpoint(&CHAIN, cp, &c.genesis, &c.eccs));
    // With its hybrid QC it verifies.
    let verified = verify_checkpoint_epoch_chain_hybrid(
        &CHAIN,
        &c.genesis,
        2,
        &c.eccs,
        &c.hybrid_qcs,
        &TestPqVerifier,
    )
    .expect("hybrid chain verifies");
    assert_eq!(verified.validator_set(), &cp.validator_set);
    assert!(verify_checkpoint_hybrid(
        &CHAIN,
        cp,
        &c.genesis,
        &c.eccs,
        &c.hybrid_qcs,
        &TestPqVerifier
    ));
    // Missing, extra, or unverifiable hybrid QCs fail the whole chain.
    assert!(!verify_checkpoint_hybrid(
        &CHAIN,
        cp,
        &c.genesis,
        &c.eccs,
        &[],
        &TestPqVerifier
    ));
    let extra = vec![c.hybrid_qcs[0].clone(), c.hybrid_qcs[0].clone()];
    assert!(!verify_checkpoint_hybrid(
        &CHAIN,
        cp,
        &c.genesis,
        &c.eccs,
        &extra,
        &TestPqVerifier
    ));
    assert!(!verify_checkpoint_hybrid(
        &CHAIN,
        cp,
        &c.genesis,
        &c.eccs,
        &c.hybrid_qcs,
        &NoPqVerifier
    ));
    let mut tampered = c.hybrid_qcs.clone();
    tampered[0].pq_sigs[0][0] ^= 1;
    assert!(!verify_checkpoint_hybrid(
        &CHAIN,
        cp,
        &c.genesis,
        &c.eccs,
        &tampered,
        &TestPqVerifier
    ));
    // A node's own durable transitions are re-checked as BLS two-chains only, and still must
    // be a valid chain.
    let own = verify_checkpoint_epoch_chain_classical(&CHAIN, &c.genesis, 2, &c.eccs)
        .expect("own durable chain verifies");
    assert_eq!(own.validator_set(), &cp.validator_set);
    let mut broken = c.eccs.clone();
    broken[1].commit_qc.round = Round(broken[1].commit_qc.round.0 + 1);
    assert!(verify_checkpoint_epoch_chain_classical(&CHAIN, &c.genesis, 2, &broken).is_none());
    assert!(verify_checkpoint_epoch_chain_classical(&CHAIN, &c.genesis, 1, &c.eccs).is_none());
}
