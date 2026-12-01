use azbft_types::{
    Block, BlsAgg, ConsensusMessage, Hash, HighExtend, NoEndorsement, NoEndorsementVote, NodeId,
    Proposal, QuorumCert, Round, RoundRecovery, Signed, TcGroup, Timeout, TimeoutCert, TimeoutInfo,
    Tip, Vote, BLOCK_HEADER_VERSION_V2,
};

fn sample_block() -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 1,
        timestamp_ms: 1,
        epoch: 0,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: Hash([7; 32]),
        author: NodeId([3; 20]),
        reconfig: None,
    }
}

#[test]
fn consensus_messages_round_trip_without_host_envelopes() {
    let messages = [
        ConsensusMessage::Proposal(Signed {
            inner: Proposal::fresh(sample_block(), vec![9; 64], None, None),
            sig: vec![1, 2, 3],
        }),
        ConsensusMessage::Vote(Signed {
            inner: Vote {
                epoch: 0,
                block_id: Hash([4; 32]),
                round: Round(1),
                voter: NodeId([5; 20]),
            },
            sig: vec![4, 5, 6],
        }),
        ConsensusMessage::Timeout(Signed {
            inner: Timeout {
                info: TimeoutInfo {
                    epoch: 0,
                    round: Round(2),
                    high_qc_round: Round(0),
                    high_tip_round: Round(0),
                },
                high_extend: HighExtend::Qc(QuorumCert::genesis()),
                tip_vote: None,
                sender: NodeId([6; 20]),
            },
            sig: vec![7, 8, 9],
        }),
        ConsensusMessage::Timeout(Signed {
            inner: Timeout {
                info: TimeoutInfo {
                    epoch: 0,
                    round: Round(2),
                    high_qc_round: Round(0),
                    high_tip_round: Round(1),
                },
                high_extend: HighExtend::Tip(Box::new(Tip {
                    block: sample_block(),
                    author_sig: vec![1; 64],
                    fresh: None,
                })),
                tip_vote: Some([3; 96]),
                sender: NodeId([6; 20]),
            },
            sig: vec![7, 8, 9],
        }),
        ConsensusMessage::RoundRecovery(Signed {
            inner: RoundRecovery {
                epoch: 0,
                round: Round(3),
                tc: TimeoutCert {
                    epoch: 0,
                    round: Round(2),
                    groups: vec![TcGroup {
                        high_qc_round: Round(0),
                        high_tip_round: Round(1),
                        signers: Default::default(),
                    }],
                    agg_sig: [4; 96],
                    high_extend: HighExtend::Tip(Box::new(Tip {
                        block: sample_block(),
                        author_sig: vec![1; 64],
                        fresh: None,
                    })),
                },
            },
            sig: vec![1],
        }),
        ConsensusMessage::NoEndorsement(Signed {
            inner: NoEndorsementVote {
                msg: NoEndorsement {
                    epoch: 0,
                    round: Round(3),
                    tip_qc_round: Round(0),
                },
                sender: NodeId([2; 20]),
            },
            sig: vec![5; 96],
        }),
    ];
    let _ = BlsAgg::empty();

    for message in messages {
        let encoded = borsh::to_vec(&message).expect("encode consensus message");
        let decoded: ConsensusMessage =
            borsh::from_slice(&encoded).expect("decode consensus message");
        assert_eq!(decoded, message);
    }
}
