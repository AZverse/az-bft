use crate::mock_executor::MockExecutor;
use crate::transcript::FinalizedRecord;
use azbft_core::{BlockState, CommittedBlock, ConsensusCore, Event, Signer};
use azbft_crypto::bls::BlsSecretKey;
use azbft_crypto::domain::Domain;
use azbft_crypto::keypair::Keypair;
use azbft_types::{ConsensusMessage, Hash, NodeId, Proposal, Signed};
use std::collections::BTreeMap;

/// Full proposals a node holds while their block is pending.
const HELD_PROPOSALS: usize = 64;

pub(crate) struct DeterministicSigner {
    secp: Keypair,
    bls: BlsSecretKey,
}

impl DeterministicSigner {
    pub(crate) fn from_seed(seed: u64) -> Self {
        Self {
            secp: Keypair::from_seed(seed),
            bls: BlsSecretKey::from_seed(seed),
        }
    }
}

impl Signer for DeterministicSigner {
    fn sign(&self, domain: Domain, message: &[u8]) -> Vec<u8> {
        self.secp.sign(domain, message)
    }

    fn node_id(&self) -> NodeId {
        self.secp.node_id()
    }

    fn sign_bls(&self, domain: Domain, message: &[u8]) -> Vec<u8> {
        self.bls.sign(domain, message).to_bytes().to_vec()
    }

    fn bls_public_key(&self) -> Vec<u8> {
        self.bls.public().to_bytes().to_vec()
    }
}

pub(crate) struct NodeDriver {
    pub(crate) core: ConsensusCore,
    executor: MockExecutor,
    pub(crate) finalized: Vec<FinalizedRecord>,
    pub(crate) unavailable: bool,
    /// Proposals whose block is pending, delivered again once it connects.
    pub(crate) held: BTreeMap<Hash, Signed<Proposal>>,
    /// The fill target this node is fetching and the attempt number.
    pub(crate) fill: Option<(Hash, u32)>,
    /// Rotates the peers this node asks for fills.
    pub(crate) fill_turn: usize,
}

impl NodeDriver {
    pub(crate) fn new(core: ConsensusCore, unavailable: bool) -> Self {
        Self {
            core,
            executor: MockExecutor::default(),
            finalized: Vec::new(),
            unavailable,
            held: BTreeMap::new(),
            fill: None,
            fill_turn: 0,
        }
    }

    /// Keep `proposal` when the core admitted its block as pending; the
    /// lowest round goes first when the hold is full.
    pub(crate) fn hold_if_pending(&mut self, proposal: Signed<Proposal>) {
        let id = proposal.inner.block().id();
        if self.core.block_state(&id) != Some(BlockState::Pending) {
            return;
        }
        if self.held.len() >= HELD_PROPOSALS {
            if let Some(lowest) = self
                .held
                .iter()
                .min_by_key(|(_, p)| p.inner.round)
                .map(|(id, _)| *id)
            {
                self.held.remove(&lowest);
            }
        }
        self.held.insert(id, proposal);
    }

    pub(crate) fn build_payload(&self, round: azbft_types::Round) -> Vec<u8> {
        self.executor.build_payload(round)
    }

    pub(crate) fn on_commit(&mut self, committed: CommittedBlock) {
        let application_commitment = self.executor.execute_round(committed.block.round);
        self.finalized.push(FinalizedRecord {
            block: committed.block,
            certificate: committed.cert,
            two_chain: committed.two_chain,
            application_commitment,
        });
    }
}

pub(crate) fn message_to_event(message: ConsensusMessage) -> Event {
    match message {
        ConsensusMessage::Proposal(proposal) => Event::Proposal(proposal),
        ConsensusMessage::Vote(vote) => Event::Vote(vote),
        ConsensusMessage::Timeout(timeout) => Event::RemoteTimeout(timeout),
        ConsensusMessage::RoundRecovery(request) => Event::RoundRecovery(request),
        ConsensusMessage::NoEndorsement(ne) => Event::NoEndorsement(ne),
    }
}
