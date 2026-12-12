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
    aggregate_timeout_cert(
        vset,
        1,
        Round(7),
        &entries,
        HighExtend::Qc(qc(validators, vset, 1, 5)),
    )
    .unwrap()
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
    tc.high_extend = HighExtend::Qc(qc(&validators, &vset, 1, 3));
    assert_eq!(
        verify_timeout_cert(&CHAIN, &tc, &vset),
        Err(AggError::Malformed(
            "high extension is not the highest reported"
        ))
    );
    // nor can the former build one
    let entries = vec![
        timeout(&validators[0], &info(1, 7, 3)),
        timeout(&validators[2], &info(1, 7, 5)),
        timeout(&validators[1], &info(1, 7, 3)),
    ];
    assert!(aggregate_timeout_cert(
        &vset,
        1,
        Round(7),
        &entries,
        HighExtend::Qc(qc(&validators, &vset, 1, 3))
    )
    .is_none());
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
    relabelled.high_extend = HighExtend::Qc(qc(&validators, &vset, 1, 3));
    assert_eq!(
        verify_timeout_cert(&CHAIN, &relabelled, &vset),
        Err(AggError::BadSig)
    );
    // lower the reported round of a group
    let mut lowered = tc.clone();
    lowered.groups[1].high_qc_round = Round(4);
    lowered.high_extend = HighExtend::Qc(qc(&validators, &vset, 1, 4));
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

    let mut tip_above_round = tc.clone();
    tip_above_round.groups[1].high_tip_round = Round(8);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &tip_above_round, &vset),
        Err(AggError::Malformed("timeout statement"))
    );
    let mut tip_not_above_qc = tc.clone();
    tip_not_above_qc.groups[1].high_tip_round = Round(5);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &tip_not_above_qc, &vset),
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
    let short = aggregate_timeout_cert(
        &vset,
        1,
        Round(7),
        &entries,
        HighExtend::Qc(qc(&validators, &vset, 1, 3)),
    )
    .unwrap();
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
    if let HighExtend::Qc(qc) = &mut forged_qc.high_extend {
        qc.agg.agg_sig[10] ^= 1;
    }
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
    let tc = aggregate_timeout_cert(
        &vset,
        0,
        Round(1),
        &entries,
        HighExtend::Qc(QuorumCert::genesis()),
    )
    .unwrap();
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
    let mut fake = tc;
    if let HighExtend::Qc(qc) = &mut fake.high_extend {
        qc.block_id = Hash([1; 32]);
    }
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
    let tc = aggregate_timeout_cert(
        &vset,
        1,
        Round(7),
        &entries,
        HighExtend::Qc(qc(&validators, &vset, 1, 3)),
    )
    .unwrap();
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
    let tc = aggregate_timeout_cert(&vset, 1, Round(7), &entries, HighExtend::Qc(high_qc)).unwrap();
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
    equal.high_extend = HighExtend::Qc(qc(&validators, &vset, 1, 3));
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

// ---- tips, no-tip certificates, NECs and rank-max timeout certificates ----

fn block_on(author: &TestValidator, round: u64, parent_qc: QuorumCert) -> azbft_types::Block {
    azbft_types::Block {
        header_version: azbft_types::BLOCK_HEADER_VERSION_V2,
        height: 2,
        timestamp_ms: 20,
        epoch: 1,
        round: Round(round),
        parent_qc,
        payload_hash: Hash([round as u8; 32]),
        author: author.node_id(),
        reconfig: None,
    }
}

fn tip_of(author: &TestValidator, block: azbft_types::Block, fresh: Option<FreshCert>) -> Tip {
    let author_sig = author.secp.sign(
        Domain::Tip,
        &tip_signing_bytes(&CHAIN, block.epoch, &block.id()),
    );
    Tip {
        block,
        author_sig,
        fresh: fresh.map(Box::new),
    }
}

fn tip_info(round: u64, q: u64, t: u64) -> TimeoutInfo {
    TimeoutInfo {
        epoch: 1,
        round: Round(round),
        high_qc_round: Round(q),
        high_tip_round: Round(t),
    }
}

fn nec(validators: &[TestValidator], vset: &ValidatorSet, round: u64, q: u64) -> NoEndorsementCert {
    let msg = azbft_types::NoEndorsement {
        epoch: 1,
        round: Round(round),
        tip_qc_round: Round(q),
    };
    let digest = no_endorsement_digest(&CHAIN, &msg);
    let sigs: Vec<_> = validators
        .iter()
        .take(3)
        .map(|v| (v.node_id(), v.sign_bls(Domain::NoEndorsement, &digest.0)))
        .collect();
    NoEndorsementCert {
        msg,
        agg: aggregate(vset, &sigs).unwrap(),
    }
}

#[test]
fn a_consecutive_tip_verifies_and_needs_no_fresh_certificate() {
    let (validators, vset) = setup(4);
    let parent = qc(&validators, &vset, 1, 3);
    let tip = tip_of(
        &validators[1],
        block_on(&validators[1], 4, parent.clone()),
        None,
    );
    assert_eq!(verify_tip(&CHAIN, &tip, &vset), Ok(()));
    assert_eq!(
        tip.rank(),
        Rank::Tip {
            round: Round(4),
            qc_round: Round(3)
        }
    );

    // Signed by someone other than the author.
    let mut forged = tip.clone();
    forged.author_sig = validators[2]
        .secp
        .sign(Domain::Tip, &tip_signing_bytes(&CHAIN, 1, &tip.block.id()));
    assert_eq!(verify_tip(&CHAIN, &forged, &vset), Err(AggError::BadSig));
    // Signed for another chain.
    let mut other_chain = tip.clone();
    other_chain.author_sig = validators[1].secp.sign(
        Domain::Tip,
        &tip_signing_bytes(&Hash([0xc8; 32]), 1, &tip.block.id()),
    );
    assert_eq!(
        verify_tip(&CHAIN, &other_chain, &vset),
        Err(AggError::BadSig)
    );
    // A consecutive tip carrying a fresh certificate is malformed.
    let mut extra = tip.clone();
    extra.fresh = Some(Box::new(FreshCert::Nec(nec(&validators, &vset, 4, 3))));
    assert_eq!(
        verify_tip(&CHAIN, &extra, &vset),
        Err(AggError::Malformed("tip round justification"))
    );
    // A non-member author.
    let outsider = TestValidator::from_seed(9_999);
    let stranger = tip_of(&outsider, block_on(&outsider, 4, parent.clone()), None);
    assert!(verify_tip(&CHAIN, &stranger, &vset).is_err());
    // A parent QC that does not verify.
    let mut bad_parent = parent.clone();
    bad_parent.agg.agg_sig[7] ^= 1;
    let bad = tip_of(
        &validators[1],
        block_on(&validators[1], 4, bad_parent),
        None,
    );
    assert_eq!(verify_tip(&CHAIN, &bad, &vset), Err(AggError::BadSig));
    // A round not above the parent QC.
    let low = tip_of(&validators[1], block_on(&validators[1], 3, parent), None);
    assert!(verify_tip(&CHAIN, &low, &vset).is_err());
}

#[test]
fn a_non_consecutive_tip_needs_its_justifying_certificate() {
    let (validators, vset) = setup(4);
    let parent = qc(&validators, &vset, 1, 3);
    let block = block_on(&validators[1], 6, parent.clone());
    // No certificate at all.
    let bare = tip_of(&validators[1], block.clone(), None);
    assert_eq!(
        verify_tip(&CHAIN, &bare, &vset),
        Err(AggError::Malformed("tip round justification"))
    );
    // A no-tip certificate: a TC for round 5 whose highest rank is QC3.
    let entries: Vec<_> = validators
        .iter()
        .take(3)
        .map(|v| timeout(v, &tip_info(5, 3, 0)))
        .collect();
    let tc5 = aggregate_timeout_cert(&vset, 1, Round(5), &entries, HighExtend::Qc(parent.clone()))
        .unwrap();
    let no_tip = tc5.to_no_tip().unwrap();
    let justified = tip_of(
        &validators[1],
        block.clone(),
        Some(FreshCert::NoTip(no_tip.clone())),
    );
    assert_eq!(verify_tip(&CHAIN, &justified, &vset), Ok(()));
    // A no-tip certificate for the wrong round.
    let mut wrong_round = no_tip.clone();
    wrong_round.round = Round(4);
    let tip = tip_of(
        &validators[1],
        block.clone(),
        Some(FreshCert::NoTip(wrong_round)),
    );
    assert!(verify_tip(&CHAIN, &tip, &vset).is_err());
    // A no-tip certificate whose highest reported rank is a tip.
    let entries = vec![
        timeout(&validators[0], &tip_info(5, 3, 0)),
        timeout(&validators[2], &tip_info(5, 3, 0)),
        timeout(&validators[3], &tip_info(5, 2, 4)),
    ];
    let (groups, agg_sig) = aggregate_timeout_groups(&vset, 1, Round(5), &entries).unwrap();
    let tipped = NoTipCert {
        epoch: 1,
        round: Round(5),
        groups,
        agg_sig,
        high_qc: parent.clone(),
    };
    let tip = tip_of(
        &validators[1],
        block.clone(),
        Some(FreshCert::NoTip(tipped)),
    );
    assert_eq!(
        verify_tip(&CHAIN, &tip, &vset),
        Err(AggError::Malformed("highest reported rank is not the QC"))
    );
    // An NEC for (round 6, tip QC round 3).
    let good = tip_of(
        &validators[1],
        block.clone(),
        Some(FreshCert::Nec(nec(&validators, &vset, 6, 3))),
    );
    assert_eq!(verify_tip(&CHAIN, &good, &vset), Ok(()));
    // An NEC with the wrong tip QC round, or for another round.
    for (round, q) in [(6, 2), (5, 3)] {
        let tip = tip_of(
            &validators[1],
            block.clone(),
            Some(FreshCert::Nec(nec(&validators, &vset, round, q))),
        );
        assert_eq!(
            verify_tip(&CHAIN, &tip, &vset),
            Err(AggError::Malformed("NEC does not justify the tip"))
        );
    }
    // An NEC signed by too few validators.
    let mut short = nec(&validators, &vset, 6, 3);
    let digest = no_endorsement_digest(&CHAIN, &short.msg);
    short.agg = aggregate(
        &vset,
        &validators
            .iter()
            .take(2)
            .map(|v| (v.node_id(), v.sign_bls(Domain::NoEndorsement, &digest.0)))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let tip = tip_of(&validators[1], block, Some(FreshCert::Nec(short)));
    assert!(matches!(
        verify_tip(&CHAIN, &tip, &vset),
        Err(AggError::BelowQuorum { .. })
    ));
}

#[test]
fn a_no_endorsement_signature_does_not_verify_as_a_timeout_or_vote() {
    let (validators, vset) = setup(4);
    let cert = nec(&validators, &vset, 6, 3);
    assert_eq!(verify_no_endorsement_cert(&CHAIN, &cert, &vset), Ok(()));
    let digest = no_endorsement_digest(&CHAIN, &cert.msg);
    assert!(verify_agg(&cert.agg, &digest, Domain::Vote, &vset).is_err());
    assert!(verify_agg(&cert.agg, &digest, Domain::Timeout, &vset).is_err());
    assert!(verify_no_endorsement_cert(&Hash([0xc8; 32]), &cert, &vset).is_err());
}

/// A TC whose signers report a tip above every QC must carry that tip as its
/// high extension; a QC or a lower tip in its place is rejected.
#[test]
fn a_timeout_cert_carries_its_highest_ranked_tip() {
    let (validators, vset) = setup(4);
    let qc3 = qc(&validators, &vset, 1, 3);
    let qc4 = qc(&validators, &vset, 1, 4);
    let tip5 = tip_of(
        &validators[1],
        block_on(&validators[1], 4, qc3.clone()),
        None,
    );
    // tip5 is round 4 on QC3: rank Tip{4,3}. Another reports QC4 (rank Qc4,
    // which wins the tie with tip round 4), another Tip{4,3}.
    let entries = vec![
        timeout(&validators[0], &tip_info(6, 3, 4)),
        timeout(&validators[2], &tip_info(6, 3, 4)),
        timeout(&validators[3], &tip_info(6, 4, 0)),
    ];
    // The QC4 report outranks the tip: the TC's extension is QC4.
    assert!(aggregate_timeout_cert(
        &vset,
        1,
        Round(6),
        &entries,
        HighExtend::Tip(Box::new(tip5.clone()))
    )
    .is_none());
    let tc =
        aggregate_timeout_cert(&vset, 1, Round(6), &entries, HighExtend::Qc(qc4.clone())).unwrap();
    assert_eq!(tc.max_rank(), Some(Rank::Qc(Round(4))));
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));

    // Without the QC4 report, the tip is the highest.
    let higher_tip = tip_of(
        &validators[1],
        block_on(&validators[1], 5, qc4.clone()),
        None,
    );
    let entries = vec![
        timeout(&validators[0], &tip_info(6, 3, 4)),
        timeout(&validators[2], &tip_info(6, 4, 5)),
        timeout(&validators[3], &tip_info(6, 4, 0)),
    ];
    let tc = aggregate_timeout_cert(
        &vset,
        1,
        Round(6),
        &entries,
        HighExtend::Tip(Box::new(higher_tip.clone())),
    )
    .unwrap();
    assert_eq!(
        tc.max_rank(),
        Some(Rank::Tip {
            round: Round(5),
            qc_round: Round(4)
        })
    );
    assert_eq!(verify_timeout_cert(&CHAIN, &tc, &vset), Ok(()));
    assert_eq!(tc.high_qc(), &qc4);

    // Relabelling it with the QC, or a lower tip, does not verify.
    let mut as_qc = tc.clone();
    as_qc.high_extend = HighExtend::Qc(qc4);
    assert_eq!(
        verify_timeout_cert(&CHAIN, &as_qc, &vset),
        Err(AggError::Malformed(
            "high extension is not the highest reported"
        ))
    );
    let mut lower = tc.clone();
    lower.high_extend = HighExtend::Tip(Box::new(tip5));
    assert!(verify_timeout_cert(&CHAIN, &lower, &vset).is_err());
    // A tip of the right rank whose author signature is forged.
    let mut forged = tc.clone();
    if let HighExtend::Tip(tip) = &mut forged.high_extend {
        tip.author_sig[3] ^= 1;
    }
    assert!(verify_timeout_cert(&CHAIN, &forged, &vset).is_err());
    // A tip of another epoch.
    let mut other_epoch = tc;
    if let HighExtend::Tip(tip) = &mut other_epoch.high_extend {
        tip.block.epoch = 2;
    }
    assert_eq!(
        verify_timeout_cert(&CHAIN, &other_epoch, &vset),
        Err(AggError::Malformed("tip epoch"))
    );
}

#[test]
fn extend_aggregate_matches_full_aggregate_and_skips_duplicates_and_junk() {
    let (validators, vset) = setup(4);
    let msg = Hash([77; 32]);
    let all_votes = votes(&validators, &msg, 4);

    // Base 3-of-4 quorum aggregate extended with the 4th (late) vote.
    let base = aggregate(&vset, &all_votes[..3]).unwrap();
    let extended = extend_aggregate(&vset, &base, &all_votes[3..]).unwrap();
    let full = aggregate(&vset, &all_votes).unwrap();
    assert_eq!(extended, full);
    assert_eq!(extended.signers.indices(), vec![0, 1, 2, 3]);
    assert!(verify_agg(&extended, &msg, Domain::Vote, &vset).is_ok());

    // Already-present signers, repeated extra entries, non-members and bad
    // encodings are skipped; when nothing new remains, `base` is returned as-is.
    let mut noisy = vec![
        all_votes[0].clone(),
        all_votes[3].clone(),
        all_votes[3].clone(),
        (NodeId([0xee; 20]), vec![1; 96]),
        (validators[3].node_id(), vec![0; 7]),
    ];
    assert_eq!(extend_aggregate(&vset, &base, &noisy).unwrap(), full);
    noisy.retain(|(id, _)| *id != validators[3].node_id());
    assert_eq!(extend_aggregate(&vset, &base, &noisy).unwrap(), base);

    // Multi-signer extension on a larger set (5-of-7 + 2 late votes).
    let (v7, vset7) = setup(7);
    let votes7 = votes(&v7, &msg, 7);
    let base7 = aggregate(&vset7, &votes7[..5]).unwrap();
    let extended7 = extend_aggregate(&vset7, &base7, &votes7[5..]).unwrap();
    assert_eq!(extended7, aggregate(&vset7, &votes7).unwrap());
    assert!(verify_agg(&extended7, &msg, Domain::Vote, &vset7).is_ok());

    // Non-canonical base bitmap fails closed.
    let bad_base = BlsAgg {
        signers: SignerBitmap::from_bytes(vec![0b0000_0111, 0]),
        ..base
    };
    assert!(extend_aggregate(&vset, &bad_base, &all_votes[3..]).is_none());
}
