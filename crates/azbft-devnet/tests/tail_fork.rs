//! Tail-fork resistance under faults: blocks voted by more than a third of
//! the validators in their own round are finalized, and a block voted by
//! fewer is replaced through a no-endorsement certificate.

use azbft_devnet::{run_devnet_report, DevnetConfig, DevnetFault, DevnetReport};
use azbft_types::LeaderSchedule;

fn run(validators: usize, blocks: u64, seed: u64, fault: DevnetFault) -> DevnetReport {
    run_devnet_report(
        DevnetConfig {
            validators,
            blocks,
            seed,
        },
        fault.clone(),
        LeaderSchedule::RoundRobin,
    )
    .unwrap_or_else(|e| panic!("n={validators} seed {seed} {fault:?}: {e}"))
}

/// Faulty leaders collect the votes of the block before their round and keep
/// the certificate. The voters report the block as their tip with a vote for
/// it at the timed-out round, so the tip votes certify it (or the next correct
/// leader re-proposes it), and it is finalized: no voted block is dropped.
#[test]
fn withheld_certificates_do_not_drop_voted_blocks() {
    let mut view_changes = 0;
    for (n, faulty) in [(4usize, vec![1usize]), (7, vec![2, 5])] {
        for seed in 0..16 {
            let report = run(
                n,
                12,
                seed,
                DevnetFault::WithholdCertificates(faulty.clone()),
            );
            assert_eq!(report.transcript.finalized.len(), 12);
            assert!(
                report.dropped_voted_blocks.is_empty(),
                "n={n} seed {seed}: dropped {:?}",
                report.dropped_voted_blocks
            );
            view_changes += report.transcript.view_changes;
        }
    }
    assert!(view_changes > 0, "the scenario times rounds out");
}

/// Every third round's proposal reaches only its author: at most one
/// validator voted it. The next leader cannot re-propose it, asks for
/// no-endorsements, and proposes past it with the resulting certificate.
#[test]
fn a_block_withheld_from_the_next_leader_is_replaced_through_an_nec() {
    for seed in 0..16 {
        let report = run(
            4,
            12,
            seed,
            DevnetFault::PartitionedProposals {
                every: 3,
                holders: vec![],
                endorse_anything: vec![],
            },
        );
        assert_eq!(report.transcript.finalized.len(), 12, "seed {seed}");
        assert!(report.round_recoveries > 0, "seed {seed}");
        assert!(
            report.nec_proposals > 0,
            "seed {seed}: the NEC path is taken"
        );
        assert!(report.dropped_voted_blocks.is_empty(), "seed {seed}");
    }
}

/// Every third round's proposal reaches its author and one more validator
/// (two of four voted it); a third validator answers every round-recovery
/// request with a no-endorsement. Its no-endorsements and the one correct
/// validator that did not vote are short of a quorum: no certificate forms
/// against the block, which is re-proposed and finalized.
#[test]
fn no_endorsements_from_a_faulty_validator_cannot_drop_a_voted_block() {
    let mut reproposals = 0;
    for seed in 0..8 {
        for holder in 0..4usize {
            let faulty = (holder + 1) % 4;
            let report = run(
                4,
                12,
                seed,
                DevnetFault::PartitionedProposals {
                    every: 3,
                    holders: vec![holder],
                    endorse_anything: vec![faulty],
                },
            );
            assert_eq!(report.transcript.finalized.len(), 12, "seed {seed}");
            assert!(
                report.dropped_voted_blocks.is_empty(),
                "seed {seed} holder {holder}: dropped {:?}",
                report.dropped_voted_blocks
            );
            reproposals += report.reproposals;
        }
    }
    assert!(reproposals > 0, "the scenario exercises re-proposals");
}
