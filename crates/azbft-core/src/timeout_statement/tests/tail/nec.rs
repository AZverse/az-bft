use super::*;

#[derive(Clone)]
struct Fields {
    genesis: Hash,
    epoch: u64,
    roster: Hash,
    block: Hash,
    ballot: Round,
    parent: TimeoutQcRef,
    timeout: Round,
    selection: Hash,
    recovering: Round,
}

impl Fields {
    // Independent fixture encoder. No product operation can sign one of these.
    fn message(&self) -> Hash {
        blake3_id(&(
            b"AZ/NoEndorsement/v1",
            self.genesis,
            self.epoch,
            self.roster,
            self.block,
            self.ballot,
            self.parent,
            self.timeout,
            self.selection,
            self.recovering,
        ))
    }
}

fn weighted() -> Fixture {
    let mut f = Fixture::new();
    let mut members = f.set.members().to_vec();
    for (k, stake) in f.keys.iter().zip([1, 1, 6, 2]) {
        members
            .iter_mut()
            .find(|m| m.node_id == k.node_id())
            .unwrap()
            .stake = stake;
    }
    f.set = ValidatorSet::new_members(members);
    assert_eq!(f.set.quorum(), 7);
    f
}

fn context(f: &Fixture, case: &Case) -> (ConsensusCore, TailEvidence, Fields) {
    let mut peer = f.core(3, GENESIS, 0, &f.set);
    for t in &case.signed_timeouts {
        peer.handle(Event::RemoteTimeout(t.clone()), 1);
    }
    assert_eq!(peer.high_tc.as_ref(), Some(&case.tc));
    let side = peer.collect_tail_evidence(&case.tc, &case.reports).unwrap();
    let (p, v) = &case.votes[0];
    assert!(peer.authentic_reported_proposal(&case.tc, &side, p, v));
    let b = &p.inner.block;
    let fields = Fields {
        genesis: GENESIS,
        epoch: peer.epoch(),
        roster: validator_set_hash(&f.set),
        block: b.id(),
        ballot: v.inner.round,
        parent: (&b.parent_qc).into(),
        timeout: case.tc.round,
        selection: blake3_id(&(b"AZ/NESelection/v1", &case.tc, &side)),
        recovering: peer.round(),
    };
    (peer, side, fields)
}

fn signed(f: &Fixture, fields: &Fields, who: &[usize], domain: Domain) -> BlsAgg {
    let sigs: Vec<_> = who
        .iter()
        .map(|&i| {
            (
                f.keys[i].node_id(),
                f.keys[i]
                    .1
                    .sign(domain, &fields.message().0)
                    .to_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let AggSig::Bls(agg) = BlsMultiSig::aggregate(&sigs) else {
        unreachable!()
    };
    agg
}

#[test]
fn nec_receipt_accepts_real_stake_quorum_only_without_contradiction() {
    let f = weighted();
    let c = run(&f, [Some(11), None, None]);
    let (peer, side, fields) = context(&f, &c);
    let (p, v) = &c.votes[0];
    let ok = signed(&f, &fields, &[1, 2], Domain::NoEndorsement);
    assert!(
        peer.verifies_nec(&side, p, v, &ok),
        "two different keys hold stake 7/10"
    );
    assert!(
        !peer.verifies_nec(
            &side,
            p,
            v,
            &signed(&f, &fields, &[0, 2], Domain::NoEndorsement)
        ),
        "a known positive voter contradicted its own authenticated tip"
    );
    let mut duplicate = ok.clone();
    duplicate.signers.insert(0, duplicate.signers[0]);
    assert!(!peer.verifies_nec(&side, p, v, &duplicate));
    let mut reversed = ok.clone();
    reversed.signers.reverse();
    assert!(!peer.verifies_nec(&side, p, v, &reversed));
    let mut damaged = ok;
    damaged.agg_sig[35] ^= 1;
    assert!(!peer.verifies_nec(&side, p, v, &damaged));
    let c = run(&f, [None, None, Some(11)]);
    let (peer, side, fields) = context(&f, &c);
    let (p, v) = &c.votes[0];
    assert!(
        !peer.verifies_nec(
            &side,
            p,
            v,
            &signed(&f, &fields, &[0, 1, 3], Domain::NoEndorsement)
        ),
        "three independent negative signers have only 4/10 stake"
    );
}

#[test]
fn nec_receipt_binds_each_signed_field_and_the_operation_domain() {
    let f = weighted();
    let c = run(&f, [Some(11), None, None]);
    let (peer, side, fields) = context(&f, &c);
    let (p, v) = &c.votes[0];
    assert!(peer.verifies_nec(
        &side,
        p,
        v,
        &signed(&f, &fields, &[1, 2], Domain::NoEndorsement)
    ));
    for (name, alter) in [
        (
            "genesis",
            (|x: &mut Fields| x.genesis = Hash([91; 32])) as fn(&mut Fields),
        ),
        ("epoch", |x| x.epoch += 1),
        ("roster", |x| x.roster = Hash([92; 32])),
        ("block identity", |x| x.block = Hash([93; 32])),
        ("endorsement ballot", |x| x.ballot.0 += 1),
        ("target parent QC id", |x| {
            x.parent.block_id = Hash([94; 32])
        }),
        ("target parent QC ballot", |x| x.parent.round.0 += 1),
        ("timeout", |x| x.timeout.0 += 1),
        ("selection", |x| x.selection = Hash([95; 32])),
        ("recovering view", |x| x.recovering.0 += 1),
    ] {
        let mut other = fields.clone();
        alter(&mut other);
        assert!(
            !peer.verifies_nec(
                &side,
                p,
                v,
                &signed(&f, &other, &[1, 2], Domain::NoEndorsement)
            ),
            "{name}"
        );
    }
    for domain in [Domain::Vote, Domain::TimeoutStatement] {
        assert!(!peer.verifies_nec(&side, p, v, &signed(&f, &fields, &[1, 2], domain)));
    }
}

#[test]
fn nec_receipt_requires_current_authenticated_selection_not_raw_target() {
    let f = weighted();
    let c = run(&f, [Some(11), None, None]);
    let (mut peer, side, fields) = context(&f, &c);
    let (p, v) = &c.votes[0];
    let ok = signed(&f, &fields, &[1, 2], Domain::NoEndorsement);
    assert!(peer.verifies_nec(&side, p, v, &ok));
    let side_bound = signed(&f, &fields, &[2, 3], Domain::NoEndorsement);
    assert!(peer.verifies_nec(&side, p, v, &side_bound));
    let additional = run(&f, [Some(11), Some(11), None]);
    assert_eq!(additional.tc, c.tc, "the primary TC bytes are identical");
    let side2 = peer
        .collect_tail_evidence(&additional.tc, &additional.reports)
        .unwrap();
    assert!(peer.authentic_reported_proposal(&additional.tc, &side2, p, v));
    assert!(
        !peer.verifies_nec(&side2, p, v, &side_bound),
        "same installed TC and target, independently signed but different positive observations"
    );
    let no_votes = run(&f, [None; 3]);
    assert_eq!(no_votes.tc, c.tc);
    let unknown = peer
        .collect_tail_evidence(&no_votes.tc, &no_votes.reports)
        .unwrap();
    assert!(!peer.verifies_nec(&unknown, p, v, &side_bound));
    let competing = run(&f, [Some(11), Some(22), None]);
    assert_eq!(competing.tc, c.tc);
    let ambiguous = peer
        .collect_tail_evidence(&competing.tc, &competing.reports)
        .unwrap();
    assert!(!peer.verifies_nec(&ambiguous, p, v, &side_bound));
    let mut bad_vote = v.clone();
    bad_vote.sig = f.keys[3].sign_bls_vote(&vote_digest(&v.inner.block_id, v.inner.round).0);
    assert!(
        !peer.verifies_nec(&side, p, &bad_vote, &ok),
        "real BLS vote but not the reporter's"
    );
    let mut bad_author = p.clone();
    bad_author.sig = f
        .keys
        .iter()
        .find(|k| k.node_id() != p.inner.block.author)
        .unwrap()
        .sign(Domain::Proposal, &borsh::to_vec(&p.inner).unwrap());
    assert!(!peer.verifies_nec(&side, &bad_author, v, &ok));
    // Same original block and selected reporter but a different TC and genuine
    // set of tip reports. Keep the new positive outside the negative signers.
    let mut changed = c.reports.clone();
    let mut voter = f.core(3, GENESIS, 0, &f.set);
    assert!(voter
        .handle(Event::Proposal(p.clone()), 1)
        .iter()
        .any(|cmd| matches!(cmd, Command::Send(_, ConsensusMessage::Vote(_)))));
    // A changed selection from another real three-signer TC/evidence context.
    let report = voter
        .handle(Event::LocalTimeout(Round(1)), 1)
        .into_iter()
        .find_map(|cmd| match cmd {
            Command::Broadcast(ConsensusMessage::Timeout(t)) => Some(t),
            _ => None,
        })
        .unwrap();
    changed[1] = voter.local_tail_observation(&report).unwrap();
    let mut other_peer = f.core(3, GENESIS, 0, &f.set);
    for t in [
        c.signed_timeouts[0].clone(),
        report,
        c.signed_timeouts[2].clone(),
    ] {
        other_peer.handle(Event::RemoteTimeout(t), 1);
    }
    let other_tc = other_peer.high_tc.as_ref().unwrap();
    let other_side = other_peer
        .collect_tail_evidence(other_tc, &changed)
        .unwrap();
    assert!(other_peer.authentic_reported_proposal(other_tc, &other_side, p, v));
    assert!(
        !other_peer.verifies_nec(&other_side, p, v, &ok),
        "co-valid TC/sidecar with same selected block"
    );
    let mut wrong = side.clone();
    wrong.signature[0] ^= 1;
    assert!(!peer.verifies_nec(&wrong, p, v, &ok));
    peer.round.0 += 1;
    assert!(
        !peer.verifies_nec(&side, p, v, &ok),
        "do not reuse a past recovery certificate in a later ballot"
    );
    let mut late = fields;
    late.recovering = peer.round();
    assert!(
        !peer.verifies_nec(
            &side,
            p,
            v,
            &signed(&f, &late, &[1, 2], Domain::NoEndorsement)
        ),
        "even a freshly signed matching local round cannot extend this old TC"
    );
}

#[test]
fn nec_receipt_rejects_a_bad_roster_pop_even_with_actual_signatures() {
    let mut f = weighted();
    let mut members = f.set.members().to_vec();
    let bad = members
        .iter_mut()
        .find(|m| m.node_id == f.keys[1].node_id())
        .unwrap();
    bad.bls_pop = f.keys[2].1.prove_possession().to_bytes().to_vec();
    f.set = ValidatorSet::new_members(members);
    let c = run(&f, [Some(11), None, None]);
    let (peer, side, fields) = context(&f, &c);
    let (p, v) = &c.votes[0];
    let sig = signed(&f, &fields, &[1, 2], Domain::NoEndorsement);
    assert!(BlsMultiSig::verify(
        &AggSig::Bls(sig.clone()),
        &fields.message(),
        Domain::NoEndorsement,
        &f.set
    )
    .is_ok());
    assert!(
        !peer.verifies_nec(&side, p, v, &sig),
        "registered BLS key lacks its own proof of possession"
    );
}
