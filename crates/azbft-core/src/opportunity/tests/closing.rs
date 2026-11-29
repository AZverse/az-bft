use super::*;
use crate::opportunity::interval::{closing::*, NominalPrefix, Scan, Slice};
use crate::CommittedBlock;
use std::num::NonZeroU16;
mod opening;

struct Boundary {
    old: ConsensusCore,
    previous: NominalPrefix,
    event: Box<CommittedBlock>,
    ecc: EpochChangeCert,
    next: ValidatorSet,
    ordinary: Vec<CommitCert>,
}
impl Boundary {
    fn start(&self) -> Result<ClosingScan, Rejected> {
        ClosingScan::start(
            &self.previous,
            &self.old,
            self.previous.cursor(),
            self.event.block.id(),
            ClosingEvidence {
                committed: &self.event,
                ecc: &self.ecc,
                execution_next: &self.next,
                last_tc: None,
            },
        )
    }
}
fn live_boundary() -> Boundary {
    let keys: Vec<_> = (1..=5)
        .map(|i| Key(Keypair::from_seed(i), BlsSecretKey::from_seed(i + 800)))
        .collect();
    let set = ValidatorSet::new_members(
        keys.iter()
            .zip([3, 7, 13, 19, 29])
            .map(|(k, w)| {
                Member::new(
                    k.node_id(),
                    k.0.pubkey_bytes(),
                    k.1.public().to_bytes().to_vec(),
                    k.1.prove_possession().to_bytes().to_vec(),
                    w,
                )
            })
            .collect(),
    );
    let net = Network { keys, set };
    let (mut old, zero) = net.zero();
    old.set_execution_reconfig_from(1);
    let mut peers: Vec<_> = (0..5)
        .map(|i| {
            let mut p = net.core(i, 0, &net.set, old.chain_anchor);
            p.set_execution_reconfig_from(1);
            p
        })
        .collect();
    let mut members = net.set.members().to_vec();
    members[2].stake += 1;
    let next = ValidatorSet::new_members(members);
    let rc = Reconfig {
        next_set: next.clone(),
        evidence: vec![],
        operator_sig: None,
        jail: None,
    };
    let make = |old: &mut ConsensusCore, r: u64, q: QuorumCert, rc: Option<Reconfig>| {
        let mut block = net.block(old, r, q, rc);
        block.payload_hash = blake3_id(&borsh::to_vec(&Vec::<u8>::new()).unwrap());
        old.tree.insert(block.clone());
        block
    };
    let a = make(&mut old, 1, QuorumCert::genesis(), None);
    let qa = net.voted_qc(&mut peers, &a, None);
    let parent = make(&mut old, 2, qa, None);
    let qp = net.voted_qc(&mut peers, &parent, None);
    let commit = |old: &mut ConsensusCore, qc: QuorumCert, id: Hash| {
        old.handle(
            Event::SyncApply {
                blocks: vec![],
                commit_qc: qc,
            },
            3,
        )
        .into_iter()
        .find_map(|c| match c {
            Command::Commit(cb) if cb.two_chain && cb.block.id() == id => Some(cb),
            _ => None,
        })
        .expect("core emitted a direct committed event")
    };
    let earlier = commit(&mut old, qp.clone(), a.id());
    let scan = Scan::start(&zero, &old, zero.cursor(), a.id(), &earlier.cert, None).unwrap();
    let Slice::Complete(first) = scan.work(NonZeroU16::MAX).unwrap() else {
        panic!()
    };
    let t = make(&mut old, 3, qp, Some(rc.clone()));
    let qt = net.voted_qc(&mut peers, &t, None);
    let parent_cc = commit(&mut old, qt.clone(), parent.id());
    let scan = first
        .start_next(&old, first.cursor(), parent.id(), &parent_cc.cert, None)
        .unwrap();
    let Slice::Complete(previous) = scan.work(NonZeroU16::MAX).unwrap() else {
        panic!()
    };
    let child = make(&mut old, 4, qt, Some(rc));
    let proof = net.voted_qc(&mut peers, &child, None);
    let event = commit(&mut old, proof, t.id());
    let ecc = EpochChangeCert {
        reconfig_block: event.cert.block.clone(),
        child_block: event.cert.child.clone(),
        commit_qc: event.cert.commit_qc.clone(),
    };
    assert!(verify_epoch_change_cert(&ecc, &net.set, 0));
    Boundary {
        old,
        previous,
        event,
        ecc,
        next,
        ordinary: vec![earlier.cert, parent_cc.cert],
    }
}

#[test]
fn epoch_close_certified_native_event_counts_t_once_and_not_its_commit_child() {
    let b = live_boundary();
    assert!(
        b.previous
            .start_next(
                &b.old,
                b.previous.cursor(),
                b.event.block.id(),
                &b.event.cert,
                None
            )
            .is_err(),
        "ordinary V1 must not consume a closing block"
    );
    let ClosingSlice::Complete(end) = b
        .start()
        .expect("exact old-roster ECC closes the boundary")
        .work(NonZeroU16::MAX)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(end.ecc(), &b.ecc);
    assert_eq!(end.next_set(), &b.next);
    assert_eq!(end.previous_cursor(), b.previous.cursor());
    assert_ne!(end.cursor(), end.previous_cursor());
    assert_eq!(end.domain(), b.previous.domain());
    let winner = b.old.vset().leader_weighted(Round(3));
    for ((id, after), (prior, before)) in end.counts().iter().zip(b.previous.counts()) {
        assert_eq!(id, prior);
        assert_eq!(*after, *before + u64::from(*id == winner));
    }
    assert_eq!(end.counts().iter().map(|r| r.1).sum::<u64>(), 3);
    if let Some(path) = std::env::var_os("AZ_TEST_EXPORT_NATIVE_CLOSE") {
        use std::io::Write;
        let bytes = borsh::to_vec(&(
            GENESIS,
            b.old.vset(),
            &b.next,
            &b.ordinary,
            &b.ecc,
            end.previous_cursor(),
            end.cursor(),
            end.counts().to_vec(),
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
fn epoch_close_refuses_wrong_event_ecc_old_keys_or_execution_announcement() {
    let b = live_boundary();
    let verify = |event: &CommittedBlock, ecc: &EpochChangeCert, next: &ValidatorSet| {
        ClosingScan::start(
            &b.previous,
            &b.old,
            b.previous.cursor(),
            b.event.block.id(),
            ClosingEvidence {
                committed: event,
                ecc,
                execution_next: next,
                last_tc: None,
            },
        )
    };
    assert!(verify(&b.event, &b.ecc, &b.next).is_ok());
    let minority_omitted: Vec<_> = (2..=5)
        .map(|i| Key(Keypair::from_seed(i), BlsSecretKey::from_seed(i + 800)))
        .collect();
    let digest = vote_digest(&b.ecc.child_block.id(), b.ecc.child_block.round);
    let mut alternate = b.ecc.clone();
    alternate.commit_qc.agg = BlsMultiSig::aggregate(
        &minority_omitted
            .iter()
            .map(|k| (k.node_id(), k.sign_bls_vote(&digest.0)))
            .collect::<Vec<_>>(),
    );
    assert_ne!(alternate.commit_qc, b.ecc.commit_qc);
    assert!(
        verify(&b.event, &alternate, &b.next).is_ok(),
        "first stored valid signer subset"
    );
    assert!(matches!(
        verify(&b.event, &b.ecc, b.old.vset()),
        Err(Rejected::Context)
    ));
    let mut inert = (*b.event).clone();
    inert.two_chain = false;
    assert!(matches!(
        verify(&inert, &b.ecc, &b.next),
        Err(Rejected::Proof)
    ));
    let mut sibling = b.ecc.clone();
    sibling.reconfig_block.payload_hash = Hash([0xfd; 32]);
    assert!(matches!(
        verify(&b.event, &sibling, &b.next),
        Err(Rejected::Proof)
    ));
    let mut changed = b.ecc.clone();
    let AggSig::Bls(ref mut agg) = changed.commit_qc.agg else {
        panic!()
    };
    agg.agg_sig = [0; 96];
    let mut consistent = (*b.event).clone();
    consistent.cert.commit_qc = changed.commit_qc.clone();
    assert!(
        matches!(verify(&consistent, &changed, &b.next), Err(Rejected::Proof)),
        "matching envelopes are not a valid old-roster signature"
    );
    let ev = || ClosingEvidence {
        committed: &b.event,
        ecc: &b.ecc,
        execution_next: &b.next,
        last_tc: None,
    };
    assert!(matches!(
        ClosingScan::start(&b.previous, &b.old, Hash([7; 32]), b.event.block.id(), ev()),
        Err(Rejected::Predecessor)
    ));
    assert!(matches!(
        ClosingScan::start(
            &b.previous,
            &b.old,
            b.previous.cursor(),
            Hash([7; 32]),
            ev()
        ),
        Err(Rejected::Branch)
    ));
}
