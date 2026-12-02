use crate::adversary::DevnetFault;
use crate::clock::EventQueue;
use crate::driver::{message_to_event, DeterministicSigner, NodeDriver};
use crate::invariant::agreement;
use crate::net::Network;
use crate::transcript::{DevnetTranscript, TRANSCRIPT_VERSION};
use crate::{DevnetConfig, DevnetError};
use azbft_core::{Command, ConsensusCore, Event, FillOutcome, Signer};
use azbft_crypto::bls::BlsSecretKey;
use azbft_crypto::domain::Domain;
use azbft_crypto::keypair::Keypair;
use azbft_types::{
    blake3_id, no_endorsement_digest, proposal_signing_bytes, tip_signing_bytes, Block,
    ConsensusMessage, FreshCert, Hash, LeaderSchedule, Member, NoEndorsement, NoEndorsementVote,
    NodeId, Proposal, Round, Signed, ValidatorSet,
};
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use std::collections::{BTreeMap, BTreeSet};

const BASE_TIMER: u64 = 100;
/// How long a node waits for a fill page before asking the next peer.
const FILL_RETRY: u64 = 20;
/// Fill attempts before a node falls back to committed synchronization.
const FILL_ATTEMPTS: u32 = 8;

/// What the devnet schedules: a core event, or a step of the host-side fill
/// service. Most inputs are core events, so they stay inline.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub(crate) enum Input {
    Core(Event),
    /// The fill of `target` by the receiving node has had no answer.
    FillRetry {
        target: Hash,
        attempt: u32,
    },
    /// The receiving node serves `count` ancestors of `target` to
    /// `requester`.
    FillServe {
        requester: usize,
        target: Hash,
        count: u16,
    },
}

pub(crate) struct World {
    config: DevnetConfig,
    queue: EventQueue<Input>,
    nodes: Vec<NodeDriver>,
    network: Network,
    rng: ChaCha8Rng,
    validator_set: ValidatorSet,
    index_by_id: BTreeMap<NodeId, usize>,
    view_changes: u64,
    processed_events: u64,
    step_cap: u64,
    fault: DevnetFault,
    seeds: Vec<u64>,
    stats: RunStats,
}

/// What the adversarial runs measure.
#[derive(Default)]
struct RunStats {
    /// Fresh blocks proposed by correct validators, with their round.
    correct_fresh: BTreeMap<Hash, Round>,
    /// Correct validators that voted each block in the block's own round.
    correct_votes: BTreeMap<Hash, BTreeSet<usize>>,
    reproposals: BTreeSet<(Round, Hash)>,
    nec_proposals: BTreeSet<(Round, Hash)>,
    round_recoveries: BTreeSet<Round>,
    fill: FillStats,
    /// The rounds each validator voted in.
    votes: BTreeMap<usize, BTreeSet<Round>>,
}

/// What the fill path did during a run, summed over validators (maxima for
/// the pending gauges).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FillStats {
    /// Fill requests sent (first attempts and retries).
    pub requests: u64,
    /// Fill pages delivered to a core.
    pub pages: u64,
    /// The most blocks one delivered page carried.
    pub max_page: usize,
    /// Pages a core refused as malformed.
    pub peer_faults: u64,
    /// Times a core asked for committed synchronization instead.
    pub too_far: u64,
    /// Committed synchronizations performed.
    pub syncs: u64,
    /// Proposals delivered again after their block connected.
    pub redelivered: u64,
    /// Distinct-tip equivocations detected while admitting pending blocks.
    pub tip_equivocations: u64,
    /// Cores that stopped on a certified invalid block.
    pub halts: u64,
    /// The most certified pending blocks one core held.
    pub max_pending_certified: usize,
    /// The most uncertified pending blocks one core held.
    pub max_pending_uncertified: usize,
    /// The most pending bytes one core held.
    pub max_pending_bytes: usize,
}

/// The outcome of a devnet run under a fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetReport {
    pub transcript: DevnetTranscript,
    /// Distinct re-proposals broadcast.
    pub reproposals: u64,
    /// Distinct fresh proposals justified by a no-endorsement certificate.
    pub nec_proposals: u64,
    /// Rounds in which a leader asked for no-endorsements.
    pub round_recoveries: u64,
    /// Blocks proposed by a correct leader and voted in their own round by
    /// more than a third of the validators that are correct, below the last
    /// finalized round, yet not finalized.
    pub dropped_voted_blocks: Vec<(Round, Hash)>,
    /// What the fill path did.
    pub fill: FillStats,
    /// The rounds each validator voted in, by validator index.
    pub votes: BTreeMap<usize, BTreeSet<Round>>,
}

impl World {
    pub(crate) fn new(
        config: DevnetConfig,
        fault: DevnetFault,
        schedule: LeaderSchedule,
    ) -> Result<Self, DevnetError> {
        if config.validators < 4 {
            return Err(DevnetError::InvalidConfig(
                "a public devnet requires at least four validators",
            ));
        }
        if config.blocks == 0 {
            return Err(DevnetError::InvalidConfig(
                "the requested block count must be positive",
            ));
        }

        let seeds: Vec<u64> = (0..config.validators)
            .map(|index| derive_validator_seed(config.seed, index))
            .collect();
        let keys: Vec<Keypair> = seeds.iter().copied().map(Keypair::from_seed).collect();
        let members = keys
            .iter()
            .zip(seeds.iter().copied())
            .map(|(key, seed)| {
                let bls = BlsSecretKey::from_seed(seed);
                Member::new(
                    key.node_id(),
                    key.pubkey_bytes(),
                    bls.public().to_bytes().to_vec(),
                    bls.prove_possession().to_bytes().to_vec(),
                    1,
                )
            })
            .collect();
        let validator_set = ValidatorSet::new_members(members);
        let index_by_id = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (key.node_id(), index))
            .collect::<BTreeMap<_, _>>();

        let unavailable = unavailable_indices(&fault, &validator_set, &index_by_id)?;
        for index in fault.faulty() {
            if index >= config.validators {
                return Err(DevnetError::InvalidValidatorIndex(index));
            }
        }
        let available_stake = validator_set
            .members()
            .iter()
            .enumerate()
            .filter(|(index, _)| !unavailable.contains(index))
            .map(|(_, member)| member.stake)
            .sum::<u64>();
        if available_stake < validator_set.quorum() {
            return Err(DevnetError::NoFinality {
                requested: config.blocks,
                finalized: 0,
                processed_events: 0,
            });
        }

        let operator_key = Keypair::from_seed(config.seed.rotate_left(17) ^ 0xA2BF_7001);
        let operator_public_key = operator_key.pubkey_bytes();
        let nodes_seeds = seeds.clone();
        let mut nodes = nodes_seeds
            .iter()
            .copied()
            .enumerate()
            .map(|(index, seed)| {
                let mut core = ConsensusCore::with_signer(
                    crate::devnet_chain(config.seed),
                    0,
                    validator_set.clone(),
                    BASE_TIMER,
                    Box::new(DeterministicSigner::from_seed(seed)),
                    operator_public_key.clone(),
                );
                core.set_leader_mode(schedule);
                NodeDriver::new(core, unavailable.contains(&index))
            })
            .collect::<Vec<_>>();

        let step_cap = config.blocks.saturating_mul(1_000).max(4_000);
        let mut world = Self {
            queue: EventQueue::new(),
            nodes: Vec::new(),
            network: Network::local(),
            rng: ChaCha8Rng::seed_from_u64(config.seed),
            validator_set,
            index_by_id,
            view_changes: 0,
            processed_events: 0,
            step_cap,
            config,
            fault,
            seeds,
            stats: RunStats::default(),
        };

        let startup = nodes
            .iter_mut()
            .enumerate()
            .filter(|(_, node)| !node.unavailable)
            .map(|(index, node)| (index, node.core.start()))
            .collect::<Vec<_>>();
        world.nodes = nodes;
        for (index, commands) in startup {
            world.apply_commands(index, commands, 0);
        }

        Ok(world)
    }

    pub(crate) fn run(self) -> Result<DevnetTranscript, DevnetError> {
        self.run_report().map(|report| report.transcript)
    }

    pub(crate) fn run_report(mut self) -> Result<DevnetReport, DevnetError> {
        while self.processed_events < self.step_cap {
            let Some((index, input)) = self.queue.pop() else {
                break;
            };
            if self.nodes[index].unavailable {
                self.processed_events += 1;
                continue;
            }
            let now = self.queue.now();
            let event = match input {
                Input::Core(event) => event,
                Input::FillRetry { target, attempt } => {
                    self.fill_retry(index, target, attempt, now);
                    continue;
                }
                Input::FillServe {
                    requester,
                    target,
                    count,
                } => {
                    self.fill_serve(index, requester, target, count, now);
                    continue;
                }
            };
            if matches!(event, Event::LocalTimeout(_)) {
                self.view_changes += 1;
            }
            if let Event::RoundRecovery(request) = &event {
                self.endorse_anything(index, &request.inner, now);
            }
            if let Event::Proposal(proposal) = &event {
                self.flood(index, &proposal.inner, now);
            }
            let held = match &event {
                Event::Proposal(proposal) => Some(proposal.clone()),
                _ => None,
            };
            let fetched = match &event {
                Event::AncestorsFetched { blocks } => Some(blocks.len()),
                _ => None,
            };
            let commands = self.nodes[index].core.handle(event, now);
            if let Some(len) = fetched {
                self.stats.fill.pages += 1;
                self.stats.fill.max_page = self.stats.fill.max_page.max(len);
            }
            if let Some(proposal) = held {
                self.nodes[index].hold_if_pending(proposal);
            }
            self.observe_pending(index);
            self.apply_commands(index, commands, now);
            self.processed_events += 1;

            if self
                .nodes
                .iter()
                .filter(|node| !node.unavailable)
                .all(|node| node.finalized.len() as u64 >= self.config.blocks)
            {
                return self.into_report();
            }
        }

        let finalized = self
            .nodes
            .iter()
            .filter(|node| !node.unavailable)
            .map(|node| node.finalized.len() as u64)
            .max()
            .unwrap_or(0);
        Err(DevnetError::NoFinality {
            requested: self.config.blocks,
            finalized,
            processed_events: self.processed_events,
        })
    }

    fn into_report(self) -> Result<DevnetReport, DevnetError> {
        if !agreement(&self.nodes) {
            return Err(DevnetError::AgreementViolation);
        }
        let faulty = self.fault.faulty();
        let correct = self.nodes.len() - faulty.len();
        // More than a third of all validators, counted among correct ones only.
        let protected = self.nodes.len() / 3 + 1;
        debug_assert!(correct >= protected);
        let longest = self
            .nodes
            .iter()
            .filter(|node| !node.unavailable)
            .max_by_key(|node| node.finalized.len())
            .expect("validated devnet has an available quorum");
        let finalized: BTreeSet<Hash> = longest.finalized.iter().map(|r| r.block.id()).collect();
        let last_round = longest
            .finalized
            .last()
            .map_or(Round(0), |record| record.block.round);
        let dropped_voted_blocks = self
            .stats
            .correct_fresh
            .iter()
            .filter(|(id, round)| {
                **round < last_round
                    && self.stats.correct_votes.get(*id).map_or(0, BTreeSet::len) >= protected
                    && !finalized.contains(*id)
            })
            .map(|(id, round)| (*round, *id))
            .collect();
        let reproposals = self.stats.reproposals.len() as u64;
        let nec_proposals = self.stats.nec_proposals.len() as u64;
        let round_recoveries = self.stats.round_recoveries.len() as u64;
        let fill = self.stats.fill.clone();
        let votes = self.stats.votes.clone();
        let transcript = self.into_transcript()?;
        Ok(DevnetReport {
            transcript,
            reproposals,
            nec_proposals,
            round_recoveries,
            dropped_voted_blocks,
            fill,
            votes,
        })
    }

    /// A validator configured to endorse anything answers a round-recovery
    /// request with a no-endorsement, whatever it voted.
    fn endorse_anything(&mut self, index: usize, request: &azbft_types::RoundRecovery, now: u64) {
        let DevnetFault::PartitionedProposals {
            endorse_anything, ..
        } = &self.fault
        else {
            return;
        };
        if !endorse_anything.contains(&index) {
            return;
        }
        let Some(tip) = request.tc.high_tip() else {
            return;
        };
        let Some(leader) = self.nodes[index]
            .core
            .leader_after_parent(request.round, &tip.block.parent_qc)
        else {
            return;
        };
        let msg = NoEndorsement {
            epoch: request.epoch,
            round: request.round,
            tip_qc_round: tip.block.parent_qc.round,
        };
        let signer = DeterministicSigner::from_seed(self.seeds[index]);
        let sig = signer.sign_bls(
            Domain::NoEndorsement,
            &no_endorsement_digest(&crate::devnet_chain(self.config.seed), &msg).0,
        );
        let message = ConsensusMessage::NoEndorsement(Signed {
            inner: NoEndorsementVote {
                msg,
                sender: signer.node_id(),
            },
            sig,
        });
        self.send(index, leader, message, now);
    }

    fn into_transcript(self) -> Result<DevnetTranscript, DevnetError> {
        if !agreement(&self.nodes) {
            return Err(DevnetError::AgreementViolation);
        }
        let records = self
            .nodes
            .iter()
            .filter(|node| !node.unavailable)
            .max_by_key(|node| node.finalized.len())
            .expect("validated devnet has an available quorum")
            .finalized
            .iter()
            .take(self.config.blocks as usize)
            .cloned()
            .collect();

        Ok(DevnetTranscript {
            version: TRANSCRIPT_VERSION,
            seed: self.config.seed,
            chain: crate::devnet_chain(self.config.seed),
            validator_set: self.validator_set,
            finalized: records,
            view_changes: self.view_changes,
            processed_events: self.processed_events,
        })
    }

    fn apply_commands(&mut self, source: usize, commands: Vec<Command>, now: u64) {
        let faulty = self.fault.faulty();
        let withholding = matches!(self.fault, DevnetFault::WithholdCertificates(_));
        // Votes with a copy addressed to a certificate-withholding validator.
        let mut withheld_votes = BTreeSet::new();
        if withholding {
            for command in &commands {
                if let Command::Send(target, ConsensusMessage::Vote(vote)) = command {
                    if self
                        .index_by_id
                        .get(target)
                        .is_some_and(|index| faulty.contains(index))
                    {
                        withheld_votes.insert((vote.inner.block_id, vote.inner.round));
                    }
                }
            }
        }
        for command in &commands {
            self.observe(source, command, &faulty);
        }
        for command in commands {
            // Only its own votes, timers and local commits leave a withholding
            // validator.
            if withholding
                && faulty.contains(&source)
                && !matches!(
                    command,
                    Command::Send(_, ConsensusMessage::Vote(_))
                        | Command::SetTimer(..)
                        | Command::Commit(_)
                )
            {
                continue;
            }
            if let Command::Send(target, ConsensusMessage::Vote(vote)) = &command {
                let to_faulty = self
                    .index_by_id
                    .get(target)
                    .is_some_and(|index| faulty.contains(index));
                if !to_faulty && withheld_votes.contains(&(vote.inner.block_id, vote.inner.round)) {
                    continue;
                }
            }
            match command {
                Command::Broadcast(message) => self.broadcast(source, message, now),
                Command::Send(target, message) => self.send(source, target, message, now),
                Command::SetTimer(round, duration) => {
                    self.queue.schedule(
                        now.saturating_add(duration),
                        source,
                        Input::Core(Event::LocalTimeout(round)),
                    );
                }
                Command::CancelTimer => {}
                Command::CreatePayload { round, parent } => {
                    let Some(context) = self.nodes[source]
                        .core
                        .proposal_build_context(round, &parent, now)
                    else {
                        continue;
                    };
                    let payload = self.nodes[source].build_payload(round);
                    self.queue.schedule(
                        now,
                        source,
                        Input::Core(Event::PayloadReady { context, payload }),
                    );
                }
                Command::Commit(committed) => self.nodes[source].on_commit(*committed),
                Command::Persist(_) | Command::Equivocation(_) => {}
                Command::TipEquivocation(_) => self.stats.fill.tip_equivocations += 1,
                Command::SafetyHalt(_) => self.stats.fill.halts += 1,
                Command::Fill(request) => {
                    // A new step for the target already being fetched keeps its
                    // outstanding request, as a host's fill service does.
                    if self.nodes[source].fill.map(|(target, _)| target) != Some(request.target) {
                        self.nodes[source].fill = Some((request.target, 0));
                        self.fill_send(source, request.target, request.count, 0, now);
                    }
                }
                Command::PeerFault(_) => {
                    self.stats.fill.peer_faults += 1;
                    if let Some((target, attempt)) = self.nodes[source].fill {
                        self.fill_retry(source, target, attempt, now);
                    }
                }
                Command::FillTooFar { .. } => {
                    self.stats.fill.too_far += 1;
                    self.committed_sync(source, now);
                }
                Command::Connected(ids) => {
                    for id in ids {
                        if let Some(proposal) = self.nodes[source].held.remove(&id) {
                            self.stats.fill.redelivered += 1;
                            self.queue.schedule(
                                now,
                                source,
                                Input::Core(Event::Proposal(proposal)),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Record what the adversarial runs measure.
    fn observe(&mut self, source: usize, command: &Command, faulty: &[usize]) {
        let correct = !faulty.contains(&source);
        match command {
            Command::Broadcast(ConsensusMessage::Proposal(p)) => {
                let block = p.inner.block();
                if p.inner.is_reproposal() {
                    self.stats.reproposals.insert((p.inner.round, block.id()));
                } else {
                    if correct {
                        self.stats.correct_fresh.insert(block.id(), block.round);
                    }
                    if matches!(p.inner.tip.fresh.as_deref(), Some(FreshCert::Nec(_))) {
                        self.stats.nec_proposals.insert((p.inner.round, block.id()));
                    }
                }
            }
            Command::Broadcast(ConsensusMessage::RoundRecovery(r)) => {
                self.stats.round_recoveries.insert(r.inner.round);
            }
            Command::Send(_, ConsensusMessage::Vote(v)) if correct => {
                self.stats
                    .votes
                    .entry(source)
                    .or_default()
                    .insert(v.inner.round);
                if self.stats.correct_fresh.get(&v.inner.block_id) == Some(&v.inner.round) {
                    self.stats
                        .correct_votes
                        .entry(v.inner.block_id)
                        .or_default()
                        .insert(source);
                }
            }
            _ => {}
        }
    }

    fn broadcast(&mut self, source: usize, message: ConsensusMessage, now: u64) {
        let partitioned = match (&self.fault, &message) {
            (
                DevnetFault::PartitionedProposals { every, holders, .. },
                ConsensusMessage::Proposal(p),
            ) if !p.inner.is_reproposal() && *every > 0 && p.inner.round.0 % every == 0 => {
                Some(holders.clone())
            }
            _ => None,
        };
        for target in 0..self.nodes.len() {
            if self.nodes[target].unavailable {
                continue;
            }
            if let Some(holders) = &partitioned {
                if target != source && !holders.contains(&target) {
                    continue;
                }
            }
            if self.lost(source, target, &message) {
                continue;
            }
            let delay = self.network.delay(source, target, &mut self.rng);
            self.queue.schedule(
                now.saturating_add(delay),
                target,
                Input::Core(message_to_event(message.clone())),
            );
        }
    }

    /// Whether the fault keeps `message` from `source` to `target`.
    fn lost(&self, source: usize, target: usize, message: &ConsensusMessage) -> bool {
        let round = match message {
            ConsensusMessage::Proposal(p) => {
                if target != source && self.fault.drops_proposal(p.inner.round.0, target) {
                    return true;
                }
                p.inner.round
            }
            ConsensusMessage::Vote(v) => v.inner.round,
            ConsensusMessage::Timeout(t) => t.inner.info.round,
            ConsensusMessage::RoundRecovery(r) => r.inner.round,
            ConsensusMessage::NoEndorsement(n) => n.inner.msg.round,
        };
        self.fault.isolates(round.0, source, target)
    }

    fn send(&mut self, source: usize, target: NodeId, message: ConsensusMessage, now: u64) {
        let Some(&target_index) = self.index_by_id.get(&target) else {
            return;
        };
        if self.nodes[target_index].unavailable {
            return;
        }
        if self.lost(source, target_index, &message) {
            return;
        }
        let delay = self.network.delay(source, target_index, &mut self.rng);
        self.queue.schedule(
            now.saturating_add(delay),
            target_index,
            Input::Core(message_to_event(message)),
        );
    }

    fn observe_pending(&mut self, index: usize) {
        let tree = self.nodes[index].core.block_tree();
        let fill = &mut self.stats.fill;
        fill.max_pending_certified = fill.max_pending_certified.max(tree.pending_certified());
        fill.max_pending_uncertified = fill.max_pending_uncertified.max(tree.pending_uncertified());
        fill.max_pending_bytes = fill.max_pending_bytes.max(tree.pending_bytes());
    }

    /// The peer a node asks next: the other available validators in turn.
    fn fill_peer(&mut self, requester: usize) -> Option<usize> {
        let n = self.nodes.len();
        let turn = self.nodes[requester].fill_turn;
        self.nodes[requester].fill_turn = turn.wrapping_add(1);
        (1..n)
            .map(|step| (requester + step + turn) % n)
            .find(|peer| *peer != requester && !self.nodes[*peer].unavailable)
    }

    fn fill_send(&mut self, requester: usize, target: Hash, count: u16, attempt: u32, now: u64) {
        let Some(peer) = self.fill_peer(requester) else {
            return;
        };
        self.stats.fill.requests += 1;
        let delay = self.network.delay(requester, peer, &mut self.rng);
        self.queue.schedule(
            now.saturating_add(delay),
            peer,
            Input::FillServe {
                requester,
                target,
                count,
            },
        );
        self.queue.schedule(
            now.saturating_add(FILL_RETRY),
            requester,
            Input::FillRetry { target, attempt },
        );
    }

    /// No answer, or a malformed one: ask the next peer while the core still
    /// wants `target`; after `FILL_ATTEMPTS`, synchronize committed history.
    fn fill_retry(&mut self, index: usize, target: Hash, attempt: u32, now: u64) {
        if self.nodes[index].fill != Some((target, attempt)) {
            return;
        }
        let Some(FillOutcome::Fetch(request)) = self.nodes[index].core.fill_request() else {
            self.nodes[index].fill = None;
            return;
        };
        if request.target != target {
            self.nodes[index].fill = Some((request.target, 0));
            self.fill_send(index, request.target, request.count, 0, now);
            return;
        }
        if attempt + 1 >= FILL_ATTEMPTS {
            self.nodes[index].fill = None;
            self.committed_sync(index, now);
            return;
        }
        self.nodes[index].fill = Some((target, attempt + 1));
        self.fill_send(index, target, request.count, attempt + 1, now);
    }

    /// Serve a fill page from `server`'s tree, or junk from a faulty server.
    fn fill_serve(&mut self, server: usize, requester: usize, target: Hash, count: u16, now: u64) {
        let page = match &self.fault {
            DevnetFault::JunkAncestry { byzantine, .. } if byzantine.contains(&server) => {
                self.junk_page(server, target, count)
            }
            _ => self.honest_page(server, target, count),
        };
        let delay = self.network.delay(server, requester, &mut self.rng);
        self.queue.schedule(
            now.saturating_add(delay),
            requester,
            Input::Core(Event::AncestorsFetched { blocks: page }),
        );
    }

    /// Up to `count` ancestors of `target`, child first: from the server's
    /// block tree, continued from its commit log below its root.
    fn honest_page(&self, server: usize, target: Hash, count: u16) -> Vec<Block> {
        let count = usize::from(count);
        let node = &self.nodes[server];
        let mut page = node.core.ancestor_page(target, count);
        if page.len() < count {
            let next = page.last().map_or(target, |b| b.parent_qc.block_id);
            if let Some(at) = node.finalized.iter().rposition(|r| r.block.id() == next) {
                page.extend(
                    node.finalized[..=at]
                        .iter()
                        .rev()
                        .take(count - page.len())
                        .map(|r| r.block.clone()),
                );
            }
        }
        page
    }

    /// A malformed page, by turns: a block nobody asked for, an unlinked
    /// page, an oversized page, or nothing.
    fn junk_page(&mut self, server: usize, target: Hash, count: u16) -> Vec<Block> {
        let honest = self.honest_page(server, target, count);
        let turn = self.stats.fill.requests % 4;
        let Some(first) = honest.first().cloned() else {
            return Vec::new();
        };
        let mut junk = first.clone();
        junk.payload_hash = blake3_id(&(b"junk".to_vec(), self.stats.fill.requests));
        match turn {
            0 => vec![junk],
            1 => vec![first, junk],
            2 => vec![first; usize::from(azbft_core::MAX_FILL_PAGE) + 1],
            _ => Vec::new(),
        }
    }

    /// Committed synchronization: apply the committed history the most
    /// advanced available peer holds above this node's.
    fn committed_sync(&mut self, index: usize, now: u64) {
        let have = self.nodes[index].finalized.len();
        let Some(peer) = (0..self.nodes.len())
            .filter(|p| *p != index && !self.nodes[*p].unavailable)
            .max_by_key(|p| self.nodes[*p].finalized.len())
        else {
            return;
        };
        let records = &self.nodes[peer].finalized;
        if records.len() <= have {
            return;
        }
        let last = records.last().expect("non-empty").certificate.clone();
        let mut blocks: Vec<Block> = records[have..].iter().map(|r| r.block.clone()).collect();
        blocks.push(last.child.clone());
        self.stats.fill.syncs += 1;
        let delay = self.network.delay(peer, index, &mut self.rng);
        self.queue.schedule(
            now.saturating_add(delay),
            index,
            Input::Core(Event::SyncApply {
                blocks,
                commit_qc: last.commit_qc,
            }),
        );
    }

    /// Pending flood: each faulty member answers a proposal it sees with
    /// `copies` blocks of its own on the same parent certificate.
    fn flood(&mut self, index: usize, proposal: &Proposal, now: u64) {
        let DevnetFault::PendingFlood {
            byzantine, copies, ..
        } = &self.fault
        else {
            return;
        };
        let me = self.nodes[index].core.me();
        if !byzantine.contains(&index) || proposal.is_reproposal() || proposal.block().author == me
        {
            return;
        }
        let signer = DeterministicSigner::from_seed(self.seeds[index]);
        let chain = crate::devnet_chain(self.config.seed);
        for copy in 0..*copies {
            let mut block = proposal.tip.block.clone();
            block.author = signer.node_id();
            block.payload_hash = blake3_id(&(b"flood".to_vec(), copy as u64, block.round.0));
            let author_sig = signer.sign(
                azbft_crypto::domain::Domain::Tip,
                &tip_signing_bytes(&chain, block.epoch, &block.id()),
            );
            let mut tip = proposal.tip.clone();
            tip.block = block;
            tip.author_sig = author_sig;
            let prop = Proposal {
                tip,
                ..proposal.clone()
            };
            let sig = signer.sign(
                azbft_crypto::domain::Domain::Proposal,
                &proposal_signing_bytes(&chain, &prop),
            );
            self.broadcast(
                index,
                ConsensusMessage::Proposal(Signed { inner: prop, sig }),
                now,
            );
        }
    }
}

fn derive_validator_seed(seed: u64, index: usize) -> u64 {
    seed.wrapping_mul(1_000)
        .wrapping_add(index as u64)
        .wrapping_add(1)
}

fn unavailable_indices(
    fault: &DevnetFault,
    validator_set: &ValidatorSet,
    index_by_id: &BTreeMap<NodeId, usize>,
) -> Result<BTreeSet<usize>, DevnetError> {
    let indices = match fault {
        DevnetFault::None => Vec::new(),
        DevnetFault::UnavailableInitialLeader => {
            let leader = validator_set.leader(Round(1));
            vec![index_by_id[&leader]]
        }
        DevnetFault::UnavailableValidators(indices) => indices.clone(),
        DevnetFault::WithholdCertificates(_)
        | DevnetFault::PartitionedProposals { .. }
        | DevnetFault::DropProposalTo { .. }
        | DevnetFault::Isolated { .. }
        | DevnetFault::PendingFlood { .. }
        | DevnetFault::JunkAncestry { .. } => Vec::new(),
    };

    let mut result = BTreeSet::new();
    for index in indices {
        if index >= validator_set.len() {
            return Err(DevnetError::InvalidValidatorIndex(index));
        }
        result.insert(index);
    }
    Ok(result)
}
