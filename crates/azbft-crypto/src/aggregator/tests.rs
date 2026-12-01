use super::*;
use crate::bls::BlsSecretKey;
use crate::test_keys::{validator_set, TestValidator};
use azbft_types::{Member, BLS_SIGNATURE_BYTES};

const CHAIN: Hash = Hash([0xc7; 32]);

fn setup(n: u64) -> (Vec<TestValidator>, ValidatorSet) {
    let validators: Vec<_> = (0..n).map(|i| TestValidator::from_seed(500 + i)).collect();
    let vset = validator_set(&validators, 1);
    // Index order is NodeId order; return validators in that order.
    let mut ordered = validators;
    ordered.sort_by_key(|v| v.node_id());
    (ordered, vset)
}

fn votes(validators: &[TestValidator], msg: &Hash, take: usize) -> Vec<(NodeId, Vec<u8>)> {
    validators
        .iter()
        .take(take)
        .map(|v| (v.node_id(), v.sign_bls(Domain::Vote, &msg.0)))
        .collect()
}

#[test]
fn quorum_aggregate_round_trips() {
    let (validators, vset) = setup(4); // quorum 3
    let msg = Hash([42; 32]);
    let agg = aggregate(&vset, &votes(&validators, &msg, 3)).unwrap();
    assert_eq!(agg.signers.indices(), vec![0, 1, 2]);
    assert!(verify_agg(&agg, &msg, Domain::Vote, &vset).is_ok());
}

#[test]
fn aggregate_is_independent_of_input_order_and_skips_junk() {
    let (validators, vset) = setup(4);
    let msg = Hash([42; 32]);
    let mut input = votes(&validators, &msg, 3);
    let forward = aggregate(&vset, &input).unwrap();
    input.reverse();
    input.push(input[0].clone()); // repeated member
    input.push((NodeId([0xee; 20]), vec![1; 96])); // non-member
    input.push((validators[3].node_id(), vec![0; 7])); // undecodable
    assert_eq!(aggregate(&vset, &input).unwrap(), forward);
    assert!(aggregate(&vset, &[]).is_none());
}

#[test]
fn below_quorum_tampered_wrong_domain_and_wrong_message_fail() {
    let (validators, vset) = setup(4);
    let msg = Hash([42; 32]);
    let two = aggregate(&vset, &votes(&validators, &msg, 2)).unwrap();
    assert!(matches!(
        verify_agg(&two, &msg, Domain::Vote, &vset),
        Err(AggError::BelowQuorum { got: 2, need: 3 })
    ));
    let mut agg = aggregate(&vset, &votes(&validators, &msg, 3)).unwrap();
    assert!(verify_agg(&agg, &msg, Domain::Timeout, &vset).is_err());
    assert!(verify_agg(&agg, &Hash([43; 32]), Domain::Vote, &vset).is_err());
    agg.agg_sig[40] ^= 1;
    assert!(verify_agg(&agg, &msg, Domain::Vote, &vset).is_err());
}

#[test]
fn signer_bitmap_must_match_the_signatures_and_be_canonical() {
    let (validators, vset) = setup(4);
    let msg = Hash([42; 32]);
    let agg = aggregate(&vset, &votes(&validators, &msg, 3)).unwrap();
    // claim a different signer set for the same aggregate
    let relabelled = BlsAgg {
        signers: SignerBitmap::from_indices(4, [0, 1, 3]).unwrap(),
        ..agg.clone()
    };
    assert_eq!(
        verify_agg(&relabelled, &msg, Domain::Vote, &vset),
        Err(AggError::BadSig)
    );
    // add a signer that did not sign
    let padded = BlsAgg {
        signers: SignerBitmap::from_indices(4, [0, 1, 2, 3]).unwrap(),
        ..agg.clone()
    };
    assert!(verify_agg(&padded, &msg, Domain::Vote, &vset).is_err());
    // non-canonical encodings of the same set
    for bytes in [vec![0b0000_0111, 0], vec![0b1000_0111], vec![]] {
        let bad = BlsAgg {
            signers: SignerBitmap::from_bytes(bytes),
            ..agg.clone()
        };
        assert_eq!(
            verify_agg(&bad, &msg, Domain::Vote, &vset),
            Err(AggError::NonCanonical)
        );
    }
}

#[test]
fn member_without_a_bls_key_cannot_be_counted() {
    let (validators, _) = setup(4);
    let mut members: Vec<Member> = validators.iter().map(|v| v.member(1)).collect();
    members[0].bls_pubkey.clear();
    let vset = ValidatorSet::new_members(members);
    let msg = Hash([42; 32]);
    let agg = aggregate(&vset, &votes(&validators, &msg, 3)).unwrap();
    let index = vset.index_of(&validators[0].node_id()).unwrap();
    assert_eq!(
        verify_agg(&agg, &msg, Domain::Vote, &vset),
        Err(AggError::UnknownSigner(index))
    );
}

#[test]
fn genesis_aggregate_never_verifies() {
    let (_, vset) = setup(4);
    assert!(verify_agg(&BlsAgg::empty(), &Hash::default(), Domain::Vote, &vset).is_err());
}

#[test]
fn vset_pops_require_a_valid_proof_for_every_member() {
    let (validators, vset) = setup(4);
    assert!(verify_vset_pops(&vset));

    let mut members: Vec<Member> = validators.iter().map(|v| v.member(1)).collect();
    members[2].bls_pop = BlsSecretKey::from_seed(9_999)
        .prove_possession()
        .to_bytes()
        .to_vec();
    assert!(
        !verify_vset_pops(&ValidatorSet::new_members(members.clone())),
        "a proof by another key"
    );
    members[2] = validators[2].member(1);
    members[1].bls_pop = vec![0; 96];
    assert!(!verify_vset_pops(&ValidatorSet::new_members(
        members.clone()
    )));
    members[1] = Member::secp_only(
        validators[1].node_id(),
        validators[1].secp.pubkey_bytes(),
        1,
    );
    assert!(
        !verify_vset_pops(&ValidatorSet::new_members(members)),
        "a member without a BLS key"
    );
}

#[test]
fn vset_pops_refuse_a_vote_key_held_by_two_members() {
    let (validators, _) = setup(4);
    let mut members: Vec<Member> = validators.iter().map(|v| v.member(1)).collect();
    // Member 3 presents member 1's vote key and proof under its own identity.
    members[3].bls_pubkey = members[1].bls_pubkey.clone();
    members[3].bls_pop = members[1].bls_pop.clone();
    assert!(!verify_vset_pops(&ValidatorSet::new_members(members)));
}

// ---- timeout certificates ----

fn info(epoch: u64, round: u64, high_qc_round: u64) -> TimeoutInfo {
    TimeoutInfo {
        epoch,
        round: Round(round),
        high_qc_round: Round(high_qc_round),
        high_tip_round: Round(0),
    }
}

fn qc(validators: &[TestValidator], vset: &ValidatorSet, epoch: u64, round: u64) -> QuorumCert {
    let block_id = Hash([round as u8; 32]);
    let digest = vote_digest(&CHAIN, epoch, &block_id, Round(round));
    QuorumCert {
        block_id,
        round: Round(round),
        agg: aggregate(vset, &votes(validators, &digest, 3)).unwrap(),
    }
}

fn timeout(v: &TestValidator, info: &TimeoutInfo) -> (NodeId, TimeoutInfo, Vec<u8>) {
    (
        v.node_id(),
        *info,
        v.sign_bls(Domain::Timeout, &timeout_digest(&CHAIN, info).0),
    )
}

/// Validators 0 and 1 report high QC round 3, validator 2 reports round 5.
fn two_group_tc(validators: &[TestValidator], vset: &ValidatorSet) -> TimeoutCert {
    let entries = vec![
        timeout(&validators[0], &info(1, 7, 3)),
        timeout(&validators[2], &info(1, 7, 5)),
        timeout(&validators[1], &info(1, 7, 3)),
    ];
    aggregate_timeout_cert(vset, 1, Round(7), &entries, qc(validators, vset, 1, 5)).unwrap()
}

#[test]
fn grouped_timeout_cert_round_trips() {
    let (validators, vset) = setup(4);
    let tc = two_group_tc(&validators, &vset);
    assert_eq!(tc.groups.len(), 2);
    assert_eq!(tc.groups[0].high_qc_round, Round(3));
    assert_eq!(tc.groups[0].signers.indices(), vec![0, 1]);
    assert_eq!(tc.groups[1].signers.indices(), vec![2]);
    assert_eq!(tc.max_high_qc_round(), Some(Round(5)));
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

#[test]
fn timeout_cert_with_a_lower_high_qc_than_reported_is_rejected() {
    let (validators, vset) = setup(4);
    let mut tc = two_group_tc(&validators, &vset);
    tc.high_qc = qc(&validators, &vset, 1, 3);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &tc, &vset),
        Err(AggError::Malformed("high QC is not the highest reported"))
    );
    // nor can the former build one
    let entries = vec![
        timeout(&validators[0], &info(1, 7, 3)),
        timeout(&validators[2], &info(1, 7, 5)),
        timeout(&validators[1], &info(1, 7, 3)),
    ];
    assert!(
        aggregate_timeout_cert(&vset, 1, Round(7), &entries, qc(&validators, &vset, 1, 3))
            .is_none()
    );
}

#[test]
fn timeout_cert_rank_relabelling_is_rejected() {
    let (validators, vset) = setup(4);
    let tc = two_group_tc(&validators, &vset);
    // move the round-5 reporter into the round-3 group and drop the round-5 group
    let mut relabelled = tc.clone();
    relabelled.groups = vec![TcGroup {
        high_qc_round: Round(3),
        high_tip_round: Round(0),
        signers: SignerBitmap::from_indices(4, [0, 1, 2]).unwrap(),
    }];
    relabelled.high_qc = qc(&validators, &vset, 1, 3);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &relabelled, &vset),
        Err(AggError::BadSig)
    );
    // lower the reported round of a group
    let mut lowered = tc.clone();
    lowered.groups[1].high_qc_round = Round(4);
    lowered.high_qc = qc(&validators, &vset, 1, 4);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &lowered, &vset),
        Err(AggError::BadSig)
    );
}

#[test]
fn timeout_cert_shape_violations_are_rejected() {
    let (validators, vset) = setup(4);
    let tc = two_group_tc(&validators, &vset);

    let mut duplicate = tc.clone();
    duplicate.groups[1].signers = SignerBitmap::from_indices(4, [1, 2]).unwrap();
    assert_eq!(
        verify_timeout_cert(&CHAIN, &duplicate, &vset),
        Err(AggError::Duplicate(validators[1].node_id()))
    );

    let mut unsorted = tc.clone();
    unsorted.groups.swap(0, 1);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &unsorted, &vset),
        Err(AggError::Malformed("groups not strictly sorted"))
    );

    let mut empty_group = tc.clone();
    empty_group.groups.push(TcGroup {
        high_qc_round: Round(6),
        high_tip_round: Round(0),
        signers: SignerBitmap::zeros(4),
    });
    assert_eq!(
        verify_timeout_cert(&CHAIN, &empty_group, &vset),
        Err(AggError::Malformed("empty group"))
    );

    let mut no_groups = tc.clone();
    no_groups.groups.clear();
    assert!(verify_timeout_cert(&CHAIN, &no_groups, &vset).is_err());

    let mut tip_reported = tc.clone();
    tip_reported.groups[1].high_tip_round = Round(6);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &tip_reported, &vset),
        Err(AggError::Malformed("timeout statement"))
    );

    let mut not_below = tc.clone();
    not_below.round = Round(5);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &not_below, &vset),
        Err(AggError::Malformed("timeout statement"))
    );

    let mut non_canonical = tc.clone();
    non_canonical.groups[1].signers = SignerBitmap::from_bytes(vec![0b0000_0100, 0]);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &non_canonical, &vset),
        Err(AggError::NonCanonical)
    );
}

#[test]
fn timeout_cert_below_quorum_or_wrong_context_is_rejected() {
    let (validators, vset) = setup(4);
    let entries = vec![
        timeout(&validators[0], &info(1, 7, 3)),
        timeout(&validators[1], &info(1, 7, 3)),
    ];
    let short =
        aggregate_timeout_cert(&vset, 1, Round(7), &entries, qc(&validators, &vset, 1, 3)).unwrap();
    assert_eq!(
        verify_timeout_cert(&CHAIN, &short, &vset),
        Err(AggError::BelowQuorum { got: 2, need: 3 })
    );

    let tc = two_group_tc(&validators, &vset);
    assert!(
        verify_timeout_cert(&Hash([0xc8; 32]), &tc, &vset).is_err(),
        "another chain's genesis hash"
    );
    let mut other_epoch = tc.clone();
    other_epoch.epoch = 2;
    assert!(verify_timeout_cert(&CHAIN, &other_epoch, &vset).is_err());
    let mut other_round = tc.clone();
    other_round.round = Round(8);
    assert!(verify_timeout_cert(&CHAIN, &other_round, &vset).is_err());
    let mut tampered = tc.clone();
    tampered.agg_sig = [0; BLS_SIGNATURE_BYTES];
    assert!(verify_timeout_cert(&CHAIN, &tampered, &vset).is_err());
    let mut forged_qc = tc;
    forged_qc.high_qc.agg.agg_sig[10] ^= 1;
    assert!(verify_timeout_cert(&CHAIN, &forged_qc, &vset).is_err());
}

#[test]
fn timeout_cert_over_genesis_requires_the_exact_genesis_qc() {
    let (validators, vset) = setup(4);
    let entries: Vec<_> = validators
        .iter()
        .take(3)
        .map(|v| timeout(v, &info(0, 1, 0)))
        .collect();
    let tc = aggregate_timeout_cert(&vset, 0, Round(1), &entries, QuorumCert::genesis()).unwrap();
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
    let mut fake = tc;
    fake.high_qc.block_id = Hash([1; 32]);
    assert!(verify_timeout_cert(&CHAIN, &fake, &vset).is_err());
}

#[test]
fn timeout_cert_former_skips_foreign_and_malformed_entries() {
    let (validators, vset) = setup(4);
    let mut entries: Vec<_> = validators
        .iter()
        .take(3)
        .map(|v| timeout(v, &info(1, 7, 3)))
        .collect();
    entries.push(timeout(&validators[3], &info(1, 6, 3))); // other round
    entries.push(timeout(&validators[3], &info(1, 7, 7))); // not below the round
    entries.push(entries[0].clone()); // repeat
    let tc =
        aggregate_timeout_cert(&vset, 1, Round(7), &entries, qc(&validators, &vset, 1, 3)).unwrap();
    assert_eq!(tc.groups.len(), 1);
    assert_eq!(tc.groups[0].signers.count(), 3);
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
}

#[test]
fn timeout_cert_with_a_cancelling_pair_of_keys_in_one_group_verifies() {
    // n = 7: five honest validators and two whose BLS secret keys sum to zero.
    // The pair reports a genesis high QC that no honest validator signs, so the
    // pair forms a group of its own whose aggregate key is the identity.
    let honest: Vec<_> = (0..5u64)
        .map(|i| TestValidator::from_seed(700 + i))
        .collect();
    let a = TestValidator::from_seed(710);
    let b = crate::test_keys::cancelling_validator(711, &a);
    let mut all = honest.clone();
    all.push(a.clone());
    all.push(b.clone());
    let vset = validator_set(&all, 1);
    assert!(
        verify_vset_pops(&vset),
        "both cancelling keys carry valid proofs"
    );

    let block_id = Hash([3; 32]);
    let digest = vote_digest(&CHAIN, 1, &block_id, Round(3));
    let high_qc = QuorumCert {
        block_id,
        round: Round(3),
        agg: aggregate(&vset, &votes(&honest, &digest, 5)).unwrap(),
    };
    let mut entries = vec![timeout(&a, &info(1, 7, 0)), timeout(&b, &info(1, 7, 0))];
    entries.extend(honest.iter().take(3).map(|h| timeout(h, &info(1, 7, 3))));
    let tc = aggregate_timeout_cert(&vset, 1, Round(7), &entries, high_qc).unwrap();
    assert_eq!(tc.groups.len(), 2);
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));

    // The identity group cannot stand in for missing honest signers.
    let mut short = tc.clone();
    short.groups[1].signers = vset
        .bitmap_of([&honest[0].node_id(), &honest[1].node_id()])
        .unwrap();
    assert!(verify_timeout_cert(&CHAIN, &short, &vset).is_err());
}

#[test]
fn timeout_cert_groups_with_an_equal_rank_are_rejected_as_unsorted() {
    // Two groups with the same statement: rejected by the strict-sort check
    // before the signature is ever examined.
    let (validators, vset) = setup(4);
    let tc = two_group_tc(&validators, &vset);
    let mut equal = tc.clone();
    equal.groups[1].high_qc_round = Round(3);
    equal.high_qc = qc(&validators, &vset, 1, 3);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &equal, &vset),
        Err(AggError::Malformed("groups not strictly sorted"))
    );
}

#[test]
fn timeout_cert_with_more_groups_than_members_is_rejected_up_front() {
    let (validators, vset) = setup(4);
    let tc = two_group_tc(&validators, &vset);
    let mut many = tc.clone();
    many.groups = (0..5u64)
        .map(|r| TcGroup {
            high_qc_round: Round(r),
            high_tip_round: Round(0),
            signers: SignerBitmap::from_indices(4, [r as usize % 4]).unwrap(),
        })
        .collect();
    assert_eq!(
        verify_timeout_cert(&CHAIN, &many, &vset),
        Err(AggError::Malformed("group count"))
    );
}
