use azbft_core::{
    command::Command,
    event::Event,
    state::{ConsensusCore, Signer},
};
use azbft_crypto::{domain::Domain, test_keys::TestValidator};
use azbft_types::{
    Block, ChainAnchorV2, ConsensusMessage, Hash, NodeId, QuorumCert, Round, ValidatorSet,
    BLOCK_HEADER_VERSION_V2,
};

#[derive(Clone)]
struct TestSigner(TestValidator);

impl Signer for TestSigner {
    fn sign(&self, domain: Domain, message: &[u8]) -> Vec<u8> {
        self.0.secp.sign(domain, message)
    }

    fn node_id(&self) -> NodeId {
        self.0.node_id()
    }

    fn sign_bls(&self, domain: Domain, message: &[u8]) -> Vec<u8> {
        self.0.sign_bls(domain, message)
    }

    fn bls_public_key(&self) -> Vec<u8> {
        self.0.bls.public().to_bytes().to_vec()
    }
}

fn setup(epoch: u64, anchor: ChainAnchorV2) -> (TestValidator, ConsensusCore) {
    let keypair = TestValidator::from_seed(912_044);
    let vset = ValidatorSet::new_members(vec![keypair.member(1)]);
    let core = ConsensusCore::with_signer(
        Hash([0xa5; 32]),
        epoch,
        vset,
        70,
        Box::new(TestSigner(keypair.clone())),
        vec![],
    )
    .with_chain_anchor(anchor);
    (keypair, core)
}

fn proposal_from(commands: Vec<Command>) -> azbft_types::Signed<azbft_types::Proposal> {
    commands
        .into_iter()
        .find_map(|command| match command {
            Command::Broadcast(ConsensusMessage::Proposal(proposal)) => Some(proposal),
            _ => None,
        })
        .expect("proposal broadcast")
}

fn payload_ready(core: &mut ConsensusCore, payload: Vec<u8>, now: u64) -> Vec<Command> {
    let parent = core.high_qc().clone();
    let Some(context) = core.proposal_build_context(Round(1), &parent, now) else {
        return Vec::new();
    };
    core.handle(Event::PayloadReady { context, payload }, now)
}

#[test]
fn first_block_of_a_new_epoch_extends_the_carried_anchor() {
    let anchor = ChainAnchorV2 {
        height: 80,
        timestamp_ms: 1_000_000,
    };
    let (_, mut core) = setup(7, anchor);

    let proposal = proposal_from(payload_ready(&mut core, vec![1, 2, 3], 1_020_000));
    assert_eq!(
        proposal.inner.tip.block.header_version,
        BLOCK_HEADER_VERSION_V2
    );
    assert_eq!(proposal.inner.tip.block.height, 81);
    assert_eq!(proposal.inner.tip.block.timestamp_ms, 1_020_000);
    assert_eq!(proposal.inner.tip.block.epoch, 7);
}

#[test]
fn proposer_abstains_when_its_wall_clock_is_too_far_behind() {
    let (_, mut core) = setup(
        2,
        ChainAnchorV2 {
            height: 5,
            timestamp_ms: 100_000,
        },
    );
    let commands = payload_ready(&mut core, vec![4], 94_999);
    assert!(!commands
        .iter()
        .any(|command| matches!(command, Command::Broadcast(ConsensusMessage::Proposal(_)))));
}

#[test]
fn live_proposal_future_drift_is_rejected_before_tree_insertion() {
    let anchor = ChainAnchorV2 {
        height: 5,
        timestamp_ms: 100_000,
    };
    let (_, mut leader) = setup(2, anchor);
    let proposal = proposal_from(payload_ready(&mut leader, vec![5], 100_000));
    let block_id = proposal.inner.tip.block.id();

    let (_, mut receiver) = setup(2, anchor);
    let commands = receiver.handle(Event::Proposal(proposal), 94_999);
    assert!(commands.is_empty());
    assert!(!receiver.contains_block(&block_id));
}

#[test]
fn sync_replay_rejects_a_non_contiguous_height_without_partial_insertion() {
    let anchor = ChainAnchorV2 {
        height: 20,
        timestamp_ms: 200_000,
    };
    let (_, mut core) = setup(4, anchor);
    let invalid = Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height: 22,
        timestamp_ms: 200_001,
        epoch: 4,
        round: Round(1),
        parent_qc: QuorumCert::genesis(),
        payload_hash: Hash([7; 32]),
        author: core.me(),
        reconfig: None,
    };
    let invalid_id = invalid.id();
    let commands = core.handle(
        Event::SyncApply {
            blocks: vec![invalid],
            commit_qc: QuorumCert::genesis(),
        },
        0,
    );
    assert!(commands.is_empty());
    assert!(!core.contains_block(&invalid_id));
}

fn proposed(commands: &[Command]) -> bool {
    commands
        .iter()
        .any(|command| matches!(command, Command::Broadcast(ConsensusMessage::Proposal(_))))
}

#[test]
fn proposer_abstains_exactly_past_its_future_bound() {
    let anchor = ChainAnchorV2 {
        height: 5,
        timestamp_ms: 100_000,
    };
    // parent + 1 ms is the earliest legal timestamp: within the future bound of a clock 4_999 ms
    // behind it, past the bound of one 5_000 ms behind.
    let (_, mut core) = setup(2, anchor);
    assert!(core
        .proposal_build_context(Round(1), &core.high_qc().clone(), 95_000)
        .is_none());
    assert!(!proposed(&payload_ready(&mut core, vec![4], 95_000)));
    let (_, mut core) = setup(2, anchor);
    let commands = payload_ready(&mut core, vec![4], 95_001);
    assert_eq!(
        proposal_from(commands).inner.tip.block.timestamp_ms,
        100_001
    );
}

#[test]
fn a_live_proposal_is_held_to_both_bounds_of_the_voters_clock_to_the_millisecond() {
    let anchor = ChainAnchorV2 {
        height: 5,
        timestamp_ms: 100_000,
    };
    let (_, mut leader) = setup(2, anchor);
    let proposal = proposal_from(payload_ready(&mut leader, vec![5], 100_001));
    let block_id = proposal.inner.tip.block.id();
    assert_eq!(proposal.inner.tip.block.timestamp_ms, 100_001);

    // A voter clock behind the proposer: accepted up to 5 s behind.
    for (clock, accepted) in [
        (95_000, false),
        (95_001, true),
        // A voter clock ahead: accepted up to 30 s ahead.
        (130_001, true),
        (130_002, false),
    ] {
        let (_, mut receiver) = setup(2, anchor);
        receiver.handle(Event::Proposal(proposal.clone()), clock);
        assert_eq!(
            receiver.contains_block(&block_id),
            accepted,
            "voter at {clock}"
        );
    }
}

#[test]
fn a_stalled_chain_resumes_with_a_full_step_proposal_every_voter_accepts() {
    // An hour without a block: the proposer advances one full step, which a voter takes even
    // though it is far behind its clock.
    let anchor = ChainAnchorV2 {
        height: 5,
        timestamp_ms: 100_000,
    };
    let now = 100_000 + 3_600_000;
    let (_, mut leader) = setup(2, anchor);
    let proposal = proposal_from(payload_ready(&mut leader, vec![6], now));
    assert_eq!(proposal.inner.tip.block.timestamp_ms, 160_000);
    let block_id = proposal.inner.tip.block.id();
    let (_, mut receiver) = setup(2, anchor);
    receiver.handle(Event::Proposal(proposal), now + 25_000);
    assert!(receiver.contains_block(&block_id));
}
