use crate::adversary::DevnetFault;
use crate::clock::EventQueue;
use crate::driver::{message_to_event, DeterministicSigner, NodeDriver};
use crate::invariant::agreement;
use crate::net::Network;
use crate::transcript::{DevnetTranscript, TRANSCRIPT_VERSION};
use crate::{DevnetConfig, DevnetError};
use azbft_core::Signer;
use azbft_core::{Command, ConsensusCore, Event};
use azbft_crypto::bls::BlsSecretKey;
use azbft_crypto::domain::Domain;
use azbft_crypto::keypair::Keypair;
use azbft_types::{
    no_endorsement_digest, ConsensusMessage, FreshCert, Hash, LeaderSchedule, Member,
    NoEndorsement, NoEndorsementVote, NodeId, Round, Signed, ValidatorSet,
};
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use std::collections::{BTreeMap, BTreeSet};

const BASE_TIMER: u64 = 100;

pub(crate) struct World {
    config: DevnetConfig,
    queue: EventQueue<Event>,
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
            let Some((index, event)) = self.queue.pop() else {
                break;
            };
            if self.nodes[index].unavailable {
                self.processed_events += 1;
                continue;
            }
            if matches!(event, Event::LocalTimeout(_)) {
                self.view_changes += 1;
            }
            let now = self.queue.now();
            if let Event::RoundRecovery(request) = &event {
                self.endorse_anything(index, &request.inner, now);
            }
            let commands = self.nodes[index].core.handle(event, now);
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
        let transcript = self.into_transcript()?;
        Ok(DevnetReport {
            transcript,
            reproposals,
            nec_proposals,
            round_recoveries,
            dropped_voted_blocks,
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
                        Event::LocalTimeout(round),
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
                    self.queue
                        .schedule(now, source, Event::PayloadReady { context, payload });
                }
                Command::Commit(committed) => self.nodes[source].on_commit(*committed),
                Command::Persist(_) | Command::Equivocation(_) => {}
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
            let delay = self.network.delay(source, target, &mut self.rng);
            self.queue.schedule(
                now.saturating_add(delay),
                target,
                message_to_event(message.clone()),
            );
        }
    }

    fn send(&mut self, source: usize, target: NodeId, message: ConsensusMessage, now: u64) {
        let Some(&target_index) = self.index_by_id.get(&target) else {
            return;
        };
        if self.nodes[target_index].unavailable {
            return;
        }
        let delay = self.network.delay(source, target_index, &mut self.rng);
        self.queue.schedule(
            now.saturating_add(delay),
            target_index,
            message_to_event(message),
        );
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
        DevnetFault::WithholdCertificates(_) | DevnetFault::PartitionedProposals { .. } => {
            Vec::new()
        }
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
