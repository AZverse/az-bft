use super::*;
use crate::opportunity::interval::closing::opening::PostSlice;

struct After {
    new: ConsensusCore,
    first: Box<CommittedBlock>,
    second: Box<CommittedBlock>,
    later: Vec<CommittedBlock>,
}
fn next_commits(boundary: &Boundary) -> After {
    let keys = (1..=5)
        .map(|i| Key(Keypair::from_seed(i), BlsSecretKey::from_seed(i + 800)))
        .collect();
    let net = Network {
        keys,
        set: boundary.next.clone(),
    };
    let anchor = ChainAnchorV2::from_block(&boundary.event.block);
    let mut cores = (0..5)
        .map(|i| net.core(i, 1, &net.set, anchor))
        .collect::<Vec<_>>();
    let mut core = net.core(0, 1, &net.set, anchor);
    for c in cores.iter_mut().chain([&mut core]) {
        c.set_execution_reconfig_from(1)
    }
    let mut q = QuorumCert::genesis();
    let mut events = Vec::new();
    let body = borsh::to_vec(&Vec::<u8>::new()).unwrap();
    for round in 1..=5 {
        let mut block = net.block(&mut core, round, q, None);
        block.payload_hash = blake3_id(&body);
        core.tree.insert(block.clone());
        q = net.voted_qc(&mut cores, &block, None);
        for cmd in core.handle(
            Event::SyncApply {
                blocks: vec![],
                commit_qc: q.clone(),
            },
            block.timestamp_ms,
        ) {
            if let Command::Commit(e) = cmd {
                if e.two_chain {
                    events.push(e)
                }
            }
        }
    }
    assert_eq!(events.len(), 4);
    let first = events.remove(0);
    let second = events.remove(0);
    assert_eq!(
        (
            first.block.height,
            first.block.round,
            second.block.height,
            second.block.round
        ),
        (4, Round(1), 5, Round(2))
    );
    After {
        new: core,
        first,
        second,
        later: events.into_iter().map(|e| *e).collect(),
    }
}
fn close(b: &Boundary) -> ClosedEpoch {
    let ClosingSlice::Complete(c) = b.start().unwrap().work(NonZeroU16::MAX).unwrap() else {
        panic!()
    };
    c
}
#[test]
fn native_post_repeats_with_verified_previous_and_retained_recovery_identity() {
    let b = live_boundary();
    let c = close(&b);
    let a = next_commits(&b);
    let initial = || {
        let o = c
            .opening(&b.old, c.cursor(), &a.new, &a.first, None)
            .unwrap();
        let z = o.zero().cursor();
        let PostSlice::Complete(p) = o
            .start_post(z, &a.second, None)
            .unwrap()
            .work(&a.new, NonZeroU16::MAX)
            .unwrap()
        else {
            panic!()
        };
        p
    };
    let mut p = initial();
    let h5_cursor = p.first().cursor();
    assert!(matches!(
        initial().start_retained(c.cursor(), &a.later[0].cert),
        Err(Rejected::Predecessor)
    ));
    assert!(initial()
        .start_retained(h5_cursor, &a.later[1].cert)
        .is_err());
    assert!(initial().start_retained(h5_cursor, &a.second.cert).is_err());
    let mut other = a.later[0].cert.clone();
    other.block.timestamp_ms += 1;
    assert!(matches!(
        initial().start_retained(h5_cursor, &other),
        Err(Rejected::Proof)
    ));
    let mut altered = a.later[0].cert.clone();
    let AggSig::Bls(ref mut sig) = altered.commit_qc.agg else {
        panic!()
    };
    sig.agg_sig = [0; 96];
    if let Ok(scan) = initial().start_retained(h5_cursor, &altered) {
        assert!(matches!(
            scan.work(&a.new, NonZeroU16::MAX),
            Err(Rejected::Proof)
        ));
    }
    let mut prev = &a.first.block;
    let mut target = &a.second.block;
    for event in &a.later {
        let expected = p.first().cursor();
        let scan = p
            .start_retained(expected, &event.cert)
            .expect("the next ordinary direct commit must resume after H5");
        let PostSlice::Complete(next) = scan.work(&a.new, NonZeroU16::new(1).unwrap()).unwrap()
        else {
            panic!()
        };
        assert_eq!(next.previous(), (prev.id(), prev.height, prev.round));
        assert_eq!(next.first().source_cursor(), expected);
        assert_eq!(next.first().anchor().0, target.id());
        assert_eq!(next.first().through(), target.round);
        assert_eq!(next.delivery(), &event.block);
        assert_eq!(next.close_cursor(), c.cursor());
        for (id, n) in next.first().counts() {
            assert_eq!(
                *n,
                (1..=target.round.0)
                    .filter(|r| a.new.vset().leader_weighted(Round(*r)) == *id)
                    .count() as u64
            )
        }
        prev = target;
        target = &event.block;
        p = next;
    }
    if let Some(path) = std::env::var_os("AZ_TEST_EXPORT_ORDINARY_CERTS") {
        use std::io::Write;
        let bytes = borsh::to_vec(&(
            h5_cursor,
            a.later.iter().map(|e| e.cert.clone()).collect::<Vec<_>>(),
            p.first().cursor(),
        ))
        .unwrap();
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .unwrap()
            .write_all(&bytes)
            .unwrap()
    }
}
#[test]
fn native_open_starts_zero_then_settles_only_the_first_new_immutable_round_on_post() {
    let b = live_boundary();
    let c = close(&b);
    let a = next_commits(&b);
    let open = c
        .opening(&b.old, c.cursor(), &a.new, &a.first, None)
        .expect("certified opening after exact close");
    assert_eq!(open.close_cursor(), c.cursor());
    assert_eq!(open.old_anchor(), &b.event.block);
    assert_eq!(open.first(), &a.first.block);
    assert_eq!(
        open.zero().domain(),
        (GENESIS, 1, b.event.block.id(), validator_set_hash(&b.next))
    );
    assert_eq!(open.zero().through(), Round(0));
    assert!(open.zero().counts().iter().all(|row| row.1 == 0));
    let zero = open.zero().cursor();
    assert_ne!(zero, c.cursor());
    let scan = open
        .start_post(zero, &a.second, None)
        .expect("separate actual committed delivery, not the old T child");
    let PostSlice::Complete(post) = scan.work(&a.new, NonZeroU16::new(1).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(post.delivery(), &a.second.block);
    assert_eq!(post.first().source_cursor(), zero);
    assert_eq!(post.first().anchor().0, a.first.block.id());
    let winner = b.next.leader_weighted(Round(1));
    assert!(post
        .first()
        .counts()
        .iter()
        .all(|(id, n)| *n == u64::from(*id == winner)));
    assert_eq!(post.first().through(), Round(1));
    assert_ne!(post.first().cursor(), zero);
    if let Some(path) = std::env::var_os("AZ_TEST_EXPORT_OPEN_CERTS") {
        use std::io::Write;
        let bytes = borsh::to_vec(&(
            b.ecc.reconfig_block.id(),
            c.cursor(),
            a.first.cert.clone(),
            a.second.cert.clone(),
            zero,
            post.first().cursor(),
            post.first().counts().to_vec(),
        ))
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }
}
#[test]
fn native_open_post_require_close_cursor_epoch_roster_and_two_distinct_direct_commits() {
    let b = live_boundary();
    let c = close(&b);
    let a = next_commits(&b);
    let open = || {
        c.opening(&b.old, c.cursor(), &a.new, &a.first, None)
            .unwrap()
    };
    assert!(matches!(
        c.opening(&b.old, b.previous.cursor(), &a.new, &a.first, None),
        Err(Rejected::Predecessor)
    ));
    assert!(c
        .opening(&b.old, c.cursor(), &b.old, &a.first, None)
        .is_err());
    let bad_core = Network::new().core(0, 1, b.old.vset(), a.new.chain_anchor);
    assert!(c
        .opening(&b.old, c.cursor(), &bad_core, &a.first, None)
        .is_err());
    let bad_anchor = Network::new().core(
        0,
        1,
        &b.next,
        ChainAnchorV2 {
            height: 3,
            timestamp_ms: a.new.chain_anchor.timestamp_ms + 1,
        },
    );
    assert!(c
        .opening(&b.old, c.cursor(), &bad_anchor, &a.first, None)
        .is_err());
    assert!(c
        .opening(&b.old, c.cursor(), &a.new, &b.event, None)
        .is_err());
    let mut inert = (*a.first).clone();
    inert.two_chain = false;
    assert!(c.opening(&b.old, c.cursor(), &a.new, &inert, None).is_err());
    let z = open().zero().cursor();
    assert!(matches!(
        open().start_post(c.cursor(), &a.second, None),
        Err(Rejected::Predecessor)
    ));
    assert!(open().start_post(z, &a.first, None).is_err());
    let mut changed = (*a.second).clone();
    changed.block.payload_hash = Hash([19; 32]);
    assert!(open().start_post(z, &changed, None).is_err());
    let mut invalid = (*a.second).clone();
    let AggSig::Bls(ref mut sig) = invalid.cert.commit_qc.agg else {
        panic!()
    };
    sig.agg_sig = [0; 96];
    match open().start_post(z, &invalid, None) {
        Err(Rejected::Proof) => {}
        Ok(scan) => assert!(matches!(
            scan.work(&a.new, NonZeroU16::MAX),
            Err(Rejected::Proof)
        )),
        _ => panic!(),
    }
}
