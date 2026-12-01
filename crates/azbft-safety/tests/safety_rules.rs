use azbft_safety::SafetyRules;
use azbft_types::{Block, BlsAgg, Hash, NodeId, QuorumCert, Round, BLOCK_HEADER_VERSION_V2};

fn block(round: u64, parent_round: u64) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: round,
        timestamp_ms: round,
        epoch: 0,
        round: Round(round),
        parent_qc: QuorumCert {
            block_id: Hash([parent_round as u8; 32]),
            round: Round(parent_round),
            agg: BlsAgg::empty(),
        },
        payload_hash: Hash([round as u8; 32]),
        author: NodeId([1; 20]),
        reconfig: None,
    }
}

#[test]
fn safety_rules_prevent_double_votes_and_keep_the_lock_as_a_monitor() {
    let voter = NodeId([9; 20]);
    let mut rules = SafetyRules::default();

    assert!(rules
        .make_vote(Round(1), &block(1, 0), None, voter)
        .is_some());
    assert!(rules
        .make_vote(Round(1), &block(1, 0), None, voter)
        .is_none());

    rules.observe_certified(&block(6, 5));
    assert!(rules.is_below_lock(&block(7, 4)));
    assert!(rules
        .make_vote(Round(7), &block(7, 4), None, voter)
        .is_some());
}
