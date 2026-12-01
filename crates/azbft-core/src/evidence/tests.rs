use super::*;
use azbft_crypto::test_keys::TestValidator;
use azbft_types::evidence::EquivocationProof;
use azbft_types::{
    blake3_id, operator_multisig_encode, reconfig_signing_bytes, Hash, Member, NodeId, OperatorSet,
    Reconfig, Round, Signed, ValidatorSet, Vote,
};

/// The genesis hash bound into the test signatures.
const CHAIN: Hash = Hash([0xa5; 32]);

/// A test identity whose `sign` uses the BLS vote key for votes and the
/// secp256k1 identity key otherwise.
#[derive(Clone)]
struct Kp(TestValidator);
impl Kp {
    fn from_seed(seed: u64) -> Self {
        Kp(TestValidator::from_seed(seed))
    }
    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }
    fn pubkey_bytes(&self) -> Vec<u8> {
        self.0.secp.pubkey_bytes()
    }
    fn sign(&self, d: Domain, msg: &[u8]) -> Vec<u8> {
        match d {
            Domain::Vote | Domain::Timeout => self.0.sign_bls(d, msg),
            _ => self.0.secp.sign(d, msg),
        }
    }
}

/// A validator set of test identities (seeds 1..=64 and 99) with BLS keys.
fn vset_from(members: Vec<(NodeId, Vec<u8>, u64)>) -> ValidatorSet {
    ValidatorSet::new_members(
        members
            .into_iter()
            .map(|(id, _, stake)| {
                (1..=64u64)
                    .chain([99])
                    .map(Kp::from_seed)
                    .find(|k| k.node_id() == id)
                    .expect("a test identity")
                    .0
                    .member(stake)
            })
            .collect(),
    )
}

/// Build a single-validator set from a keypair.
fn single_vset(kp: &Kp) -> ValidatorSet {
    vset_from(vec![(kp.node_id(), kp.pubkey_bytes(), 1u64)])
}

/// Build a valid Signed<Vote> for a given keypair, block_id, epoch and round.
fn signed_vote(kp: &Kp, block_id: Hash, epoch: u64, round: Round) -> Signed<Vote> {
    Signed {
        inner: Vote {
            epoch,
            block_id,
            round,
            voter: kp.node_id(),
        },
        sig: kp.sign(
            Domain::Vote,
            &azbft_types::vote_digest(&CHAIN, epoch, &block_id, round).0,
        ),
    }
}

fn block_ids() -> (Hash, Hash) {
    let a = blake3_id(&b"a".to_vec());
    let b = blake3_id(&b"b".to_vec());
    // Ensure canonical order: return (smaller, larger)
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

#[test]
fn valid_proof_verifies() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    let proof = EquivocationProof::new(sv_a, sv_b);
    assert!(verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn tampered_sig_a_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    let mut proof = EquivocationProof::new(sv_a, sv_b);
    // Flip one byte in vote_a's sig
    if let Some(byte) = proof.vote_a.sig.first_mut() {
        *byte ^= 0xff;
    }
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn tampered_sig_b_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    let mut proof = EquivocationProof::new(sv_a, sv_b);
    // Flip one byte in vote_b's sig
    if let Some(byte) = proof.vote_b.sig.first_mut() {
        *byte ^= 0xff;
    }
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn same_block_id_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let id = blake3_id(&b"same".to_vec());
    let sv_a = signed_vote(&kp, id, 0, Round(3));
    let sv_b = signed_vote(&kp, id, 0, Round(3));
    // Bypass new() to force same block_id
    let proof = EquivocationProof {
        vote_a: sv_a,
        vote_b: sv_b,
    };
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn different_voter_fails() {
    let kp_a = Kp::from_seed(1);
    let kp_b = Kp::from_seed(2);
    let vset = vset_from(vec![
        (kp_a.node_id(), kp_a.pubkey_bytes(), 1u64),
        (kp_b.node_id(), kp_b.pubkey_bytes(), 1u64),
    ]);
    let (id_a, id_b) = block_ids();
    // vote_a is from kp_a, vote_b is from kp_b — different voters
    let sv_a = signed_vote(&kp_a, id_a, 0, Round(3));
    let sv_b = Signed {
        inner: Vote {
            epoch: 0,
            block_id: id_b,
            round: Round(3),
            voter: kp_b.node_id(),
        },
        sig: kp_b.sign(
            Domain::Vote,
            &azbft_types::vote_digest(&CHAIN, 0, &id_b, Round(3)).0,
        ),
    };
    let proof = EquivocationProof {
        vote_a: sv_a,
        vote_b: sv_b,
    };
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn different_epoch_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 1, Round(3)); // different epoch
    let proof = EquivocationProof {
        vote_a: sv_a,
        vote_b: sv_b,
    };
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn different_round_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(4)); // different round
    let proof = EquivocationProof {
        vote_a: sv_a,
        vote_b: sv_b,
    };
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn non_canonical_order_fails() {
    let kp = Kp::from_seed(1);
    let vset = single_vset(&kp);
    let (id_a, id_b) = block_ids(); // id_a <= id_b
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    // Directly construct with vote_a having the LARGER block_id — non-canonical
    let proof = EquivocationProof {
        vote_a: sv_b,
        vote_b: sv_a,
    };
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn voter_not_in_vset_fails() {
    let kp = Kp::from_seed(1);
    let other_kp = Kp::from_seed(99);
    // vset only contains `other_kp`, not `kp`
    let vset = single_vset(&other_kp);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    let proof = EquivocationProof::new(sv_a, sv_b);
    assert!(!verify_equivocation_proof(&CHAIN, &proof, &vset));
}

#[test]
fn canonicalization_is_order_independent() {
    let kp = Kp::from_seed(1);
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(&kp, id_a, 0, Round(3));
    let sv_b = signed_vote(&kp, id_b, 0, Round(3));
    let proof_xy = EquivocationProof::new(sv_a.clone(), sv_b.clone());
    let proof_yx = EquivocationProof::new(sv_b, sv_a);
    assert_eq!(proof_xy, proof_yx);
}

// ---- verify_removal_justified tests ----

/// Build a valid EquivocationProof for `kp` against the given vset.
fn valid_proof(kp: &Kp) -> EquivocationProof {
    let (id_a, id_b) = block_ids();
    let sv_a = signed_vote(kp, id_a, 0, Round(3));
    let sv_b = signed_vote(kp, id_b, 0, Round(3));
    EquivocationProof::new(sv_a, sv_b)
}

#[test]
fn removal_justified_empty_evidence_trusted() {
    // Empty evidence always returns true (trusted operator reconfig, operator-authorized path).
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    assert!(verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn removal_justified_valid_relevant_evidence() {
    // Valid proof for a voter that is in current but not next_set → true.
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn removal_justified_bad_sig_fails() {
    // Tampered sig in the proof → false.
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let mut proof = valid_proof(&kp);
    if let Some(byte) = proof.vote_a.sig.first_mut() {
        *byte ^= 0xff;
    }
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn removal_justified_voter_still_in_next_set_fails() {
    // Voter appears in both current and next_set → evidence is irrelevant → false.
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    // Keep the voter in next_set (no actual removal).
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set: current.clone(),
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn removal_justified_voter_not_in_current_fails() {
    // Voter is not in current set at all → irrelevant → false.
    let kp_current = Kp::from_seed(10);
    let kp_outsider = Kp::from_seed(99);
    let current = single_vset(&kp_current);
    // next_set also has only kp_current (kp_outsider removed from nowhere)
    let next_set = current.clone();
    let proof = valid_proof(&kp_outsider);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn reconfig_borsh_roundtrip() {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set: current.without(&kp.node_id()),
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let bytes = borsh::to_vec(&rc).unwrap();
    let back: Reconfig = borsh::from_slice(&bytes).unwrap();
    assert_eq!(rc, back);
}

// ---- Reconfiguration authorization tests ----

const OP_SEED: u64 = 999_999;

/// Sign the canonical reconfig bytes with the operator key.
fn op_sign(next_set: &ValidatorSet, epoch: u64) -> Vec<u8> {
    let op = Kp::from_seed(OP_SEED);
    op.sign(
        Domain::Reconfig,
        &reconfig_signing_bytes(&CHAIN, next_set, epoch),
    )
}

#[test]
fn reconfig_authorized_valid_operator_sig() {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id()); // a change
    let epoch = 5u64;
    let sig = op_sign(&next_set, epoch);
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        epoch,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

/// Consumed-evidence replay protection (ledger-poisoning fix): an operator-signed reconfig that ALSO
/// carries evidence must NOT be authorized via the operator path (Path 1 now
/// requires empty evidence). Here the proof is IRRELEVANT (its voter kp2 is NOT
/// punished by next_set), so the pure-evidence path (Path 2) also fails and the
/// whole reconfig is rejected. BEFORE the fix, Path 1 authorized it on the valid
/// operator_sig alone — letting a Byzantine proposer piggyback a garbage act key
/// that would poison the insert-only consumed-evidence ledger on commit.
#[test]
fn operator_sig_with_irrelevant_evidence_not_authorized() {
    let kp = Kp::from_seed(1);
    let kp2 = Kp::from_seed(2);
    let current = vset_from(vec![
        (kp.node_id(), kp.pubkey_bytes(), 1u64),
        (kp2.node_id(), kp2.pubkey_bytes(), 1u64),
    ]);
    // A legitimate operator change: remove kp. Operator signs THIS next_set.
    let next_set = current.without(&kp.node_id());
    let epoch = 4u64;
    let sig = op_sign(&next_set, epoch);
    // Attach an irrelevant proof (voter kp2 is NOT removed by next_set).
    let proof = valid_proof(&kp2);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(
        !verify_reconfig_authorized(
            &CHAIN,
            &current,
            &rc,
            epoch,
            &azbft_types::OperatorSet::single(op_pk.clone())
        ),
        "operator_sig + irrelevant evidence must be rejected (Path 1 needs empty \
             evidence; Path 2 fails on the unpunished voter)"
    );
}

#[test]
fn reconfig_authorized_flipped_sig_fails() {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let epoch = 5u64;
    let mut sig = op_sign(&next_set, epoch);
    if let Some(b) = sig.first_mut() {
        *b ^= 0xff;
    }
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        epoch,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_sig_over_different_next_set_fails() {
    let kp = Kp::from_seed(1);
    let kp2 = Kp::from_seed(2);
    let current = vset_from(vec![
        (kp.node_id(), kp.pubkey_bytes(), 1u64),
        (kp2.node_id(), kp2.pubkey_bytes(), 1u64),
    ]);
    let next_set_for_sig = current.without(&kp.node_id());
    let next_set_in_rc = current.without(&kp2.node_id()); // different set
    let epoch = 3u64;
    let sig = op_sign(&next_set_for_sig, epoch); // signed for a different set
    let rc = Reconfig {
        next_set: next_set_in_rc,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        epoch,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_sig_for_different_epoch_fails() {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let epoch = 7u64;
    let sig = op_sign(&next_set, epoch + 1); // signed for wrong epoch
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        epoch,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_pure_evidence_removal() {
    // next_set = current.without(X), evidence=[valid proof_X], operator_sig=None → true
    let kp = Kp::from_seed(1);
    let other = Kp::from_seed(2);
    let current = vset_with_stakes(&[(&kp, 1), (&other, 1)]);
    let next_set = current.without(&kp.node_id());
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_evidence_irrelevant_voter_still_in_next_set_fails() {
    // evidence with irrelevant proof (voter still in next_set) → false
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let proof = valid_proof(&kp);
    // next_set keeps the voter: evidence is irrelevant
    let rc = Reconfig {
        next_set: current.clone(),
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_partial_coverage_fails() {
    // Remove X and Y but evidence only for X → Y not covered → false
    let kp_x = Kp::from_seed(10);
    let kp_y = Kp::from_seed(11);
    let current = vset_from(vec![
        (kp_x.node_id(), kp_x.pubkey_bytes(), 1u64),
        (kp_y.node_id(), kp_y.pubkey_bytes(), 1u64),
    ]);
    // Remove both X and Y from next_set
    let next_set = vset_from(vec![]);
    // Only provide evidence for X
    let proof_x = valid_proof(&kp_x);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof_x],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_addition_present_fails() {
    // next_set has a member NOT in current (an addition) → path 2 fails
    let kp = Kp::from_seed(1);
    let kp_new = Kp::from_seed(42);
    let current = single_vset(&kp);
    // next_set has a new member not in current
    let next_set = vset_from(vec![
        (kp.node_id(), kp.pubkey_bytes(), 1u64),
        (kp_new.node_id(), kp_new.pubkey_bytes(), 1u64),
    ]);
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn reconfig_authorized_empty_evidence_no_sig_fails() {
    // empty evidence + no sig → rejected (closes unauthorized-reconfig gap)
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

// ---- Stake slashing: stake-slash tests ----

/// Helper: build a vset with given stake values for each keypair.
fn vset_with_stakes(pairs: &[(&Kp, u64)]) -> ValidatorSet {
    vset_from(
        pairs
            .iter()
            .map(|(kp, s)| (kp.node_id(), kp.pubkey_bytes(), *s))
            .collect(),
    )
}

#[test]
fn slash_justified_stake_reduced_passes() {
    // Valid evidence for a voter whose stake is strictly lower in next_set → true.
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 50)]); // stake halved
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_justified_stake_same_fails() {
    // Offender stays in next_set with SAME stake (no slash) → false ("fake slash").
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 100)]); // unchanged
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_justified_stake_increased_fails() {
    // Offender stays but stake INCREASED → should be rejected (not a punishment).
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 150)]); // increased — not a slash
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_justified_invalid_sig_fails() {
    // Stake is reduced but the equivocation proof sig is tampered → false.
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 50)]);
    let mut proof = valid_proof(&kp);
    if let Some(byte) = proof.vote_a.sig.first_mut() {
        *byte ^= 0xff;
    }
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_justified_honest_validator_no_evidence_fails() {
    // Slashing an honest validator (no evidence for them) → false.
    // Two-member set: kp1 (honest, no equivocation), kp2 (offender).
    let kp1 = Kp::from_seed(1);
    let kp2 = Kp::from_seed(2);
    let current = vset_with_stakes(&[(&kp1, 100), (&kp2, 100)]);
    // next_set slashes kp1 (the honest one) — kp2 proof is irrelevant to kp1.
    let next_set = vset_with_stakes(&[(&kp1, 50), (&kp2, 100)]);
    // Evidence is for kp2, not kp1 — so slashing kp1 is unjustified.
    let proof_kp2 = valid_proof(&kp2);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof_kp2],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_justified_voter_not_in_current_fails() {
    // Evidence for a validator not in current set → false.
    let kp_in = Kp::from_seed(1);
    let kp_out = Kp::from_seed(99);
    let current = vset_with_stakes(&[(&kp_in, 100)]);
    // next_set keeps kp_in at reduced stake (kp_out not in either set).
    let next_set = vset_with_stakes(&[(&kp_in, 50)]);
    let proof_outsider = valid_proof(&kp_out);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof_outsider],
        operator_sig: None,
        jail: None,
    };
    assert!(!verify_removal_justified(&CHAIN, &current, &rc));
}

#[test]
fn slash_authorized_operator_signed_passes() {
    // Operator-signed slash: Path 1 (operator sig) covers any vset change.
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 50)]); // slash
    let epoch = 0u64;
    let op = Kp::from_seed(OP_SEED);
    let sig = op.sign(
        Domain::Reconfig,
        &reconfig_signing_bytes(&CHAIN, &next_set, epoch),
    );
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(sig),
        jail: None,
    };
    let op_pk = op.pubkey_bytes();
    assert!(verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        epoch,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn slash_authorized_pure_evidence_path_passes() {
    // Pure-evidence slash (Path 2): no operator sig, but valid proof + stake reduced.
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 50)]);
    let proof = valid_proof(&kp);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn slash_authorized_no_evidence_no_sig_fails() {
    // Slash with no evidence and no operator sig → rejected.
    let kp = Kp::from_seed(1);
    let current = vset_with_stakes(&[(&kp, 100)]);
    let next_set = vset_with_stakes(&[(&kp, 50)]);
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(!verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

#[test]
fn slash_and_removal_coexist_in_same_reconfig() {
    // Two offenders: one removed, one slash. Both covered by evidence → true.
    let kp1 = Kp::from_seed(1);
    let kp2 = Kp::from_seed(2);
    let current = vset_with_stakes(&[(&kp1, 100), (&kp2, 100)]);
    // kp1 removed, kp2 slashed.
    let next_set = vset_with_stakes(&[(&kp2, 50)]);
    let proof1 = valid_proof(&kp1);
    let proof2 = valid_proof(&kp2);
    let rc = Reconfig {
        next_set,
        evidence: vec![proof1, proof2],
        operator_sig: None,
        jail: None,
    };
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    assert!(verify_reconfig_authorized(
        &CHAIN,
        &current,
        &rc,
        0,
        &azbft_types::OperatorSet::single(op_pk.clone())
    ));
}

// ---- M-of-N operator multisig tests (verify_operator_multisig) ----

/// Three distinct operator keypairs. Seeds are chosen to not collide with the
/// validator keypairs used above (which use small seeds like 1, 2, 10, 42, 99).
fn op_keypairs_3() -> (Kp, Kp, Kp) {
    (Kp::from_seed(700), Kp::from_seed(701), Kp::from_seed(702))
}

/// Common fixture for the M-of-N tests: a real vset change plus the canonical
/// operator-signing bytes over it. Returns `(current, next_set, epoch, msg)`.
fn multisig_ctx() -> (ValidatorSet, ValidatorSet, u64, Vec<u8>) {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let next_set = current.without(&kp.node_id());
    let epoch = 5u64;
    let msg = reconfig_signing_bytes(&CHAIN, &next_set, epoch);
    (current, next_set, epoch, msg)
}

#[test]
fn operator_multisig_2of3_accepts_two_distinct() {
    // 2-of-3: two distinct valid signatures (indices 0 and 1) meet threshold 2.
    let (current, next_set, epoch, msg) = multisig_ctx();
    let (op0, op1, op2) = op_keypairs_3();
    let op_set = OperatorSet::new(
        vec![op0.pubkey_bytes(), op1.pubkey_bytes(), op2.pubkey_bytes()],
        2,
    )
    .expect("valid 2-of-3 set");
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    let sig1 = op1.sign(Domain::Reconfig, &msg);
    let operator_sig = operator_multisig_encode(&[(0u16, sig0), (1u16, sig1)]);
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(operator_sig),
        jail: None,
    };
    assert!(verify_reconfig_authorized(
        &CHAIN, &current, &rc, epoch, &op_set
    ));
}

#[test]
fn operator_multisig_1of3_insufficient_rejected() {
    // Only one valid signature against a threshold-2 set → rejected.
    let (current, next_set, epoch, msg) = multisig_ctx();
    let (op0, op1, op2) = op_keypairs_3();
    let op_set = OperatorSet::new(
        vec![op0.pubkey_bytes(), op1.pubkey_bytes(), op2.pubkey_bytes()],
        2,
    )
    .expect("valid 2-of-3 set");
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    let operator_sig = operator_multisig_encode(&[(0u16, sig0)]);
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(operator_sig),
        jail: None,
    };
    assert!(!verify_reconfig_authorized(
        &CHAIN, &current, &rc, epoch, &op_set
    ));
}

#[test]
fn operator_multisig_duplicate_index_counts_once() {
    // Same valid index twice → distinct count is 1 < threshold 2 → rejected.
    let (_current, _next_set, _epoch, msg) = multisig_ctx();
    let (op0, op1, op2) = op_keypairs_3();
    let op_set = OperatorSet::new(
        vec![op0.pubkey_bytes(), op1.pubkey_bytes(), op2.pubkey_bytes()],
        2,
    )
    .expect("valid 2-of-3 set");
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    let sig_bytes = operator_multisig_encode(&[(0u16, sig0.clone()), (0u16, sig0)]);
    assert!(!verify_operator_multisig(&op_set, &msg, &sig_bytes));
}

#[test]
fn operator_multisig_wrong_key_rejected() {
    // Index 1 carries a signature from a NON-operator key → that pair fails
    // verify against op1's pubkey → only 1 distinct valid < threshold 2.
    let (_current, _next_set, _epoch, msg) = multisig_ctx();
    let (op0, op1, op2) = op_keypairs_3();
    let op_set = OperatorSet::new(
        vec![op0.pubkey_bytes(), op1.pubkey_bytes(), op2.pubkey_bytes()],
        2,
    )
    .expect("valid 2-of-3 set");
    let non_operator = Kp::from_seed(888); // not in the set
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    let bad_sig = non_operator.sign(Domain::Reconfig, &msg); // placed at index 1
    let sig_bytes = operator_multisig_encode(&[(0u16, sig0), (1u16, bad_sig)]);
    assert!(!verify_operator_multisig(&op_set, &msg, &sig_bytes));
}

#[test]
fn operator_multisig_out_of_range_index_skipped() {
    // Index 99 is out of range and skipped → only 1 distinct valid < threshold 2.
    let (_current, _next_set, _epoch, msg) = multisig_ctx();
    let (op0, op1, op2) = op_keypairs_3();
    let op_set = OperatorSet::new(
        vec![op0.pubkey_bytes(), op1.pubkey_bytes(), op2.pubkey_bytes()],
        2,
    )
    .expect("valid 2-of-3 set");
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    let sig_anything = op0.sign(Domain::Reconfig, &msg);
    let sig_bytes = operator_multisig_encode(&[(0u16, sig0), (99u16, sig_anything)]);
    assert!(!verify_operator_multisig(&op_set, &msg, &sig_bytes));
}

#[test]
fn operator_multisig_bloated_list_rejected() {
    // A pairs list longer than keys.len() is rejected outright, even if the
    // pairs would otherwise satisfy the threshold (fail-closed on N cap).
    let (_current, _next_set, _epoch, msg) = multisig_ctx();
    let (op0, op1, _op2) = op_keypairs_3();
    let op_set = OperatorSet::new(vec![op0.pubkey_bytes(), op1.pubkey_bytes()], 1)
        .expect("valid 1-of-2 set");
    let sig0 = op0.sign(Domain::Reconfig, &msg);
    // Length 3 > keys.len() == 2 → rejected before counting.
    let sig_bytes =
        operator_multisig_encode(&[(0u16, sig0.clone()), (0u16, sig0.clone()), (0u16, sig0)]);
    assert!(!verify_operator_multisig(&op_set, &msg, &sig_bytes));
}

#[test]
fn operator_multisig_malformed_bytes_rejected() {
    // operator_sig that is not valid borsh for the pairs list → decode None → false.
    let (current, next_set, epoch, _msg) = multisig_ctx();
    let (op0, op1, _op2) = op_keypairs_3();
    let op_set = OperatorSet::new(vec![op0.pubkey_bytes(), op1.pubkey_bytes()], 2)
        .expect("valid 2-of-2 set");
    let rc = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(vec![0xFF, 0x00, 0x13, 0x37]),
        jail: None,
    };
    assert!(!verify_reconfig_authorized(
        &CHAIN, &current, &rc, epoch, &op_set
    ));
}

#[test]
fn operator_multisig_single_key_accepts_raw_signature() {
    // A one-key authority accepts the raw secp256k1 signature encoding.
    let (current, next_set, epoch, msg) = multisig_ctx();
    let (op0, _op1, _op2) = op_keypairs_3();
    let op_set = OperatorSet::single(op0.pubkey_bytes());
    let raw_sig0 = op0.sign(Domain::Reconfig, &msg);
    let rc_raw = Reconfig {
        next_set: next_set.clone(),
        evidence: vec![],
        operator_sig: Some(raw_sig0.clone()),
        jail: None,
    };
    assert!(verify_reconfig_authorized(
        &CHAIN, &current, &rc_raw, epoch, &op_set
    ));

    // The SAME legacy set given a LIST-encoded operator_sig must be REJECTED:
    // the legacy path only accepts a raw single sig, not the pair encoding.
    let list_encoded = operator_multisig_encode(&[(0u16, raw_sig0)]);
    let rc_list = Reconfig {
        next_set,
        evidence: vec![],
        operator_sig: Some(list_encoded),
        jail: None,
    };
    assert!(!verify_reconfig_authorized(
        &CHAIN, &current, &rc_list, epoch, &op_set
    ));
}

// --- AZverse/layer1_infra#61: evidence may only change its offender ---

fn four_with_bls() -> (Vec<Kp>, ValidatorSet) {
    let keys: Vec<_> = (41..45).map(Kp::from_seed).collect();
    let members = keys
        .iter()
        .enumerate()
        .map(|(i, kp)| {
            let _ = i;
            kp.0.member(1)
        })
        .collect();
    (keys, ValidatorSet::new_members(members))
}

fn evidence_reconfig(next: Vec<Member>, offender: &Kp) -> Reconfig {
    Reconfig {
        next_set: ValidatorSet::new_members(next),
        evidence: vec![valid_proof(offender)],
        operator_sig: None,
        jail: None,
    }
}

fn authorized(current: &ValidatorSet, rc: &Reconfig) -> bool {
    let op_pk = Kp::from_seed(OP_SEED).pubkey_bytes();
    verify_reconfig_authorized(
        &CHAIN,
        current,
        rc,
        0,
        &azbft_types::OperatorSet::single(op_pk),
    )
}

fn survivors(current: &ValidatorSet, offender: &Kp) -> Vec<Member> {
    current
        .members()
        .iter()
        .filter(|m| m.node_id != offender.node_id())
        .cloned()
        .collect()
}

fn change(members: &mut [Member], id: NodeId, edit: impl FnOnce(&mut Member)) {
    edit(members.iter_mut().find(|m| m.node_id == id).unwrap());
}

#[test]
fn evidence_removal_of_the_offender_alone_is_authorized() {
    let (keys, current) = four_with_bls();
    let rc = evidence_reconfig(survivors(&current, &keys[0]), &keys[0]);
    assert!(authorized(&current, &rc));
}

#[test]
fn evidence_slash_of_the_offender_alone_is_authorized() {
    let (keys, current) = four_with_bls();
    let mut next = current.members().to_vec();
    change(&mut next, keys[0].node_id(), |m| m.stake = 0);
    let rc = evidence_reconfig(next, &keys[0]);
    assert!(authorized(&current, &rc));
}

#[test]
fn evidence_cannot_raise_another_members_stake() {
    let (keys, current) = four_with_bls();
    let mut next = survivors(&current, &keys[0]);
    change(&mut next, keys[1].node_id(), |m| m.stake = 100);
    assert!(!authorized(&current, &evidence_reconfig(next, &keys[0])));
}

#[test]
fn evidence_cannot_lower_another_members_stake() {
    let (keys, current) = four_with_bls();
    let mut next = survivors(&current, &keys[0]);
    change(&mut next, keys[1].node_id(), |m| m.stake = 0);
    assert!(!authorized(&current, &evidence_reconfig(next, &keys[0])));
}

#[test]
fn evidence_cannot_replace_another_members_secp_key() {
    let (keys, current) = four_with_bls();
    let mut next = survivors(&current, &keys[0]);
    let attacker = Kp::from_seed(99).pubkey_bytes();
    change(&mut next, keys[1].node_id(), |m| m.pubkey = attacker);
    assert!(!authorized(&current, &evidence_reconfig(next, &keys[0])));
}

#[test]
fn evidence_cannot_replace_another_members_bls_key_or_pop() {
    let (keys, current) = four_with_bls();
    for edit in [
        (|m: &mut Member| m.bls_pubkey = vec![0xee; 48]) as fn(&mut Member),
        |m: &mut Member| m.bls_pop = vec![0xee; 96],
    ] {
        let mut next = survivors(&current, &keys[0]);
        change(&mut next, keys[1].node_id(), edit);
        assert!(!authorized(&current, &evidence_reconfig(next, &keys[0])));
    }
}

#[test]
fn a_slashed_offender_keeps_its_keys() {
    let (keys, current) = four_with_bls();
    let mut next = current.members().to_vec();
    let replacement = Kp::from_seed(98).pubkey_bytes();
    change(&mut next, keys[0].node_id(), |m| {
        m.stake = 0;
        m.pubkey = replacement;
    });
    assert!(!authorized(&current, &evidence_reconfig(next, &keys[0])));
}

#[test]
fn evidence_cannot_empty_the_validator_set() {
    let kp = Kp::from_seed(1);
    let current = single_vset(&kp);
    let rc = evidence_reconfig(Vec::new(), &kp);
    assert!(!authorized(&current, &rc));
}

#[test]
fn operator_signed_reconfig_may_still_change_any_member() {
    let (keys, current) = four_with_bls();
    let mut next = current.members().to_vec();
    change(&mut next, keys[1].node_id(), |m| m.stake = 100);
    let next_set = ValidatorSet::new_members(next);
    let sig = op_sign(&next_set, 0);
    let rc = Reconfig {
        next_set,
        evidence: Vec::new(),
        operator_sig: Some(sig),
        jail: None,
    };
    assert!(authorized(&current, &rc));
}
