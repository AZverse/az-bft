//! The `handle(Event) -> Vec<Command>` core: the two-chain BFT flow with
//! tail-fork resistance (MonadBFT's tips, re-proposals and no-endorsements).
//!
//! Every state transition lives here. The dispatcher [`ConsensusCore::handle`]
//! fans an [`Event`] out to one path method; each path returns the
//! [`Command`]s the host must execute (broadcast, send, arm/cancel timer,
//! request a payload, commit a block).
//!
//! ## Safety precondition (load-bearing)
//!
//! The rule set is only sound if **no unverified certificate or tip is ever
//! allowed to move `high_qc`, `high_tip`, the round, or drive a commit**, and
//! **no unauthored proposal is ever acted on**. So:
//!
//! * proposal author signatures are checked before `on_proposal` does
//!   anything (`Domain::Proposal` over the chain-bound proposal bytes), and a
//!   proposed tip is verified in full (author signature, parent QC, and the
//!   certificate justifying its round);
//! * every QC is signature+quorum verified in `process_qc` before it touches
//!   `high_qc` / `high_tip` / commits — *except* the exact genesis QC
//!   (`round == 0`, empty aggregate), trusted by convention;
//! * a TC is verified in full (grouped aggregate, quorum, and a high extension
//!   of exactly the highest reported rank, itself verified) before it
//!   justifies a proposal or moves the round;
//! * incoming vote / timeout signatures may be collected unverified, but only
//!   verified ones count toward a threshold or enter a certificate, so any
//!   QC/TC built from collected material is verified-by-construction.
//!
//! [`Event`]: crate::event::Event
//! [`Command`]: crate::command::Command

use crate::command::{Command, CommittedBlock};
use crate::event::{Event, LogicalTime};
use crate::evidence::{
    verify_equivocation_proof, verify_operator_multisig, verify_reconfig_authorized,
};
use crate::state::{
    CollectedSig, CollectedTimeout, ConsensusCore, VERIFIED_QC_CACHE, VERIFIED_TIP_CACHE,
};
use azbft_crypto::aggregator::{
    aggregate, aggregate_timeout_cert, timeout_info_is_well_formed, verify_agg,
    verify_timeout_groups, verify_tip_with,
};
use azbft_crypto::bls::{bls_verify, verify_batch_same_message, BlsPublicKey, BlsSignature};
use azbft_crypto::domain::Domain;
use azbft_safety::SafetyRules;
use azbft_types::{evidence::EquivocationProof, *};

/// Host-command execution classes, from earliest to latest.
///
/// Keep this match exhaustive on purpose: adding a new [`Command`] must fail to
/// compile here until its crash and latency dependencies have been considered.
/// Commands within one class retain their original relative order because
/// `sort_by_key` is stable.
fn command_execution_class(command: &Command) -> u8 {
    match command {
        // The wrapper inserts Persist only after sorting, but classify it first
        // as a defensive statement of the invariant: safety watermarks must be
        // durable before every network output that can depend on them.
        Command::Persist(_) => 0,
        // The core emits a halt alone; listed for exhaustiveness.
        Command::SafetyHalt(_) => 0,
        // Evidence retention is cheap and stays ahead of network output so the
        // new vote-before-commit crash window does not also widen the window in
        // which locally-detected equivocation evidence can be lost.
        Command::Equivocation(_) | Command::TipEquivocation(_) => 1,
        // Fault attribution is local bookkeeping about the event just handled.
        Command::PeerFault(_) => 1,
        // Arm/cancel the local pacemaker before sending. Neither operation
        // depends on a committed-block append, and an fsync must not defer it.
        Command::SetTimer(_, _) | Command::CancelTimer => 2,
        // Messages are already constructed, checked and signed by the core.
        // Their only durable prerequisite is Persist above, not the append of
        // an already-certified ancestor emitted in the same command batch.
        Command::Send(_, _) | Command::Broadcast(_) => 3,
        // The driver keeps this arm internally ordered as durable chain append
        // first, application delivery second. This classification changes
        // only where the intact arm runs relative to outbound messages.
        Command::Commit(_) => 4,
        // Payload construction can await an external payload provider in the
        // host, so it must not become a new obstacle in front of a ready vote.
        Command::CreatePayload { .. } => 5,
        // Fill requests and re-delivery of connected proposals are host
        // network and scheduling work that depends on nothing above.
        Command::Fill(_) | Command::FillTooFar { .. } | Command::Connected(_) => 5,
    }
}

/// Why a round was left, which decides whether the pacemaker backoff survives.
///
/// A round that produced a QC is consensus progress and resets the backoff. A
/// round that only produced a timeout certificate produced no block: leaving it
/// is the failure the backoff exists to answer, so the backoff must carry over
/// and keep growing. Resetting on both made the spec's "doubles on consecutive
/// timeouts" unreachable, because a stuck chain leaves every round by TC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RoundExit {
    /// The round was certified: a QC for it (or a later round) was processed.
    Certified,
    /// The round expired and a timeout certificate carried us out of it.
    TimedOut,
}

/// How many rounds behind its own a stuck node still answers a stale timeout
/// (blockchain#181: the peers that lost their timeouts are one round behind).
pub const STALE_ANSWER_WINDOW: u64 = 2;

/// Rounds below the current one whose votes, timeouts and no-endorsements are
/// still collected. Collection also reaches down to `high_qc.round`, which late
/// votes for the superset parent QC need. Anything older can no longer raise
/// `high_qc` or end a round this node is in, and is neither collected nor kept.
pub const COLLECTION_PAST_WINDOW: u64 = 2;

/// Votes are collected up to this many rounds above the current one, enough
/// for votes that arrive ahead of the proposals a node is still catching up on.
/// Each round holds at most two entries per voter (its vote and, once reported,
/// one conflicting vote), so the window bounds what any sender can add.
pub const VOTE_FUTURE_WINDOW: u64 = 64;

impl ConsensusCore {
    /// Bootstrap into the current round: if leader, request a payload; always arm the
    /// round timer.
    pub fn start(&mut self) -> Vec<Command> {
        let mut out = Vec::new();
        if self.halted.is_some() {
            return out;
        }
        self.enter_round(self.round, &mut out);
        self.withhold_signed_output(&mut out);
        self.emit_fill(&mut out);
        out
    }

    /// A core that may not sign (see `SigningBlocked`) still follows the
    /// chain, but none of its votes, timeouts or proposals leave it.
    ///
    /// The same holds while restored certificates are missing: a timeout then
    /// could report a lower rank than before the restart, and its snapshot
    /// would persist it.
    fn withhold_signed_output(&self, cmds: &mut Vec<Command>) {
        if self.signing_blocked.is_some() || self.certificates_missing() {
            cmds.retain(|command| {
                !matches!(
                    command,
                    Command::Send(_, _) | Command::Broadcast(_) | Command::CreatePayload { .. }
                )
            });
        }
    }

    /// Dispatch an event, then enforce the persist-before-dependent-message
    /// invariant: if this `handle` call changed the safety snapshot
    /// (watermarks, high QC, high tip), **prepend**
    /// [`Command::Persist`] to the returned batch so every outbound message it
    /// produced is sequenced *after* the snapshot is made durable by the driver.
    ///
    /// This wrapper compares the snapshot before/after `handle_inner`
    /// structurally — it does not special-case individual events — so it covers
    /// *every* path that can move it (votes, timeouts, no-endorsements,
    /// proposals, and every QC through `process_qc`). If the snapshot
    /// is unchanged, the batch is returned verbatim (no `Persist`), preserving
    /// the pre-persistence command stream exactly.
    pub fn handle(&mut self, ev: Event, now: LogicalTime) -> Vec<Command> {
        // A halted core handles nothing: a quorum certified an invalid block.
        if self.halted.is_some() {
            return Vec::new();
        }
        self.clock_ms = Some(now);
        let before = self.safety_snapshot();
        let mut cmds = self.handle_inner(ev, now);
        if let Some(halt) = &self.halted {
            return vec![Command::SafetyHalt(halt.clone())];
        }
        self.emit_fill(&mut cmds);
        // Once this batch commits a reconfiguration, the host is about to
        // replace this epoch's core. Do not let command reordering publish a
        // vote, timeout, proposal, or payload request from the retired epoch
        // before the durable commit arm has triggered that replacement.
        // Local timer commands are harmless and will be replaced by the new
        // core's start batch; network output from the old epoch is not.
        if cmds.iter().any(|command| {
            matches!(
                command,
                Command::Commit(committed)
                    if committed.two_chain && committed.block.reconfig.is_some()
            )
        }) {
            cmds.retain(|command| {
                !matches!(
                    command,
                    Command::Send(_, _) | Command::Broadcast(_) | Command::CreatePayload { .. }
                )
            });
        }
        // Command scheduling: execute latency-sensitive local control + network output
        // before any co-emitted durable block append. This does not weaken the durability invariant:
        // a changed safety snapshot is synchronously persisted at index 0 below,
        // before every Send/Broadcast. Stable sorting preserves causal order
        // within each class (notably ancestors-first Commit order).
        self.withhold_signed_output(&mut cmds);
        cmds.sort_by_key(command_execution_class);
        // A snapshot whose certificates are below the restored rank is never
        // persisted: it would make the next restart lose them.
        if self.safety_snapshot() != before && !self.certificates_missing() {
            cmds.insert(0, Command::Persist(Box::new(self.safety_snapshot())));
        }
        cmds
    }

    /// Dispatch an event to its path. `_now` is the host's logical clock; the
    /// Current paths are time-free (the pacemaker drives timing via emitted
    /// `SetTimer` commands), so it is currently unused but kept in the
    /// signature for forward compatibility.
    fn handle_inner(&mut self, ev: Event, now: LogicalTime) -> Vec<Command> {
        match ev {
            Event::Proposal(sp) => self.on_proposal(sp, now),
            Event::Vote(sv) => self.on_vote(sv),
            Event::RemoteTimeout(st) => self.on_remote_timeout(st),
            Event::RoundRecovery(srr) => self.on_round_recovery(srr),
            Event::NoEndorsement(sne) => self.on_no_endorsement(sne),
            Event::AncestorsFetched { blocks } => {
                let mut out = Vec::new();
                self.on_ancestors_fetched(blocks, &mut out);
                out
            }
            Event::PayloadAvailable(id) => {
                self.available.insert(id);
                let mut out = Vec::new();
                self.maybe_repropose(&mut out);
                out
            }
            Event::LocalTimeout(r) => self.on_local_timeout(r),
            Event::PayloadReady { context, payload } => {
                self.on_payload_ready(context, payload, now)
            }
            Event::RequestReconfig(set, sig) => {
                // A certified reconfiguration locks the transition contents.
                // Later operator requests must wait for the next epoch rather
                // than replace the value honest validators are retrying.
                if self.epoch_ending_round.is_none() && self.operator_requests_allowed() {
                    self.pending_reconfig = Some(Reconfig {
                        next_set: set,
                        evidence: vec![],
                        operator_sig: Some(sig),
                        jail: None,
                    });
                }
                Vec::new()
            }
            Event::RequestRemoval(x, proof) => {
                // Operator-submitted, evidence-justified removal. Validate before
                // staging: the target must be a current validator, the proof must
                // name that target, and the proof must verify against the current set.
                if self.epoch_ending_round.is_none()
                    && self.operator_requests_allowed()
                    && self.vset.contains(&x)
                    && proof.vote_a.inner.voter == x
                    && verify_equivocation_proof(&self.chain, &proof, &self.vset)
                {
                    self.pending_reconfig = Some(Reconfig {
                        next_set: self.vset.without(&x),
                        evidence: vec![proof],
                        operator_sig: None,
                        jail: None,
                    });
                }
                Vec::new()
            }
            Event::RequestJail(jail_vset, sig, jr) => {
                let jail_bytes = azbft_types::reconfig_signing_bytes_jail(
                    &self.chain,
                    &jail_vset,
                    self.epoch,
                    &Some(jr.clone()),
                );
                if self.epoch_ending_round.is_none()
                    && self.operator_requests_allowed()
                    && self.vset.contains(&jr.offender)
                    && jail_vset == self.vset.without(&jr.offender)
                    && jr.until_epoch > self.epoch
                    && verify_operator_multisig(&self.operator_set, &jail_bytes, &sig)
                {
                    self.pending_reconfig = Some(Reconfig {
                        next_set: jail_vset,
                        evidence: vec![],
                        operator_sig: Some(sig),
                        jail: Some(jr),
                    });
                }
                Vec::new()
            }
            Event::RequestExecutionReconfig(set) => {
                if self.epoch_ending_round.is_none() && self.execution_reconfig_from().is_some() {
                    // Stage only a set every voter could adopt: the same set
                    // checks `reconfig_admissible` runs at vote time (non-empty,
                    // every member's key decodes with a valid proof of
                    // possession, no BLS key twice). A set that fails them could
                    // never be certified, and once staged it would ride into
                    // every proposal this node makes. It replaces any earlier
                    // staged set, so nothing the host no longer requests is
                    // proposed.
                    self.pending_reconfig = (!set.is_empty()
                        && azbft_crypto::aggregator::verify_vset_pops(&set))
                    .then(|| Reconfig {
                        next_set: set,
                        evidence: vec![],
                        operator_sig: None,
                        jail: None,
                    });
                }
                Vec::new()
            }
            Event::SyncApply { blocks, commit_qc } => {
                // A host may deliver just a QC. For a page, require one
                // contiguous chain ending in that QC, before admitting any
                // block as available or interpreting it as certified history.
                if blocks.iter().any(|b| b.epoch != self.epoch)
                    || blocks.last().is_some_and(|tip| {
                        commit_qc.block_id != tip.id() || commit_qc.round < tip.round
                    })
                    || !self.qc_or_genesis_verified(&commit_qc)
                {
                    return Vec::new();
                }
                let mut previous: Option<&Block> = None;
                for block in &blocks {
                    let qc = &block.parent_qc;
                    if block.round <= qc.round || !self.qc_or_genesis_verified(qc) {
                        return Vec::new();
                    }
                    let parent_anchor = if qc.round.0 == 0 {
                        (previous.is_none() && self.tree.root().is_none())
                            .then_some(self.chain_anchor)
                    } else {
                        previous
                            .or_else(|| self.tree.get(&qc.block_id))
                            .filter(|p| p.id() == qc.block_id && qc.round >= p.round)
                            .map(ChainAnchorV2::from_block)
                    };
                    let Some(parent_anchor) = parent_anchor else {
                        return Vec::new();
                    };
                    if validate_block_header_v2(block, parent_anchor, None).is_err() {
                        return Vec::new();
                    }
                    previous = Some(block);
                }
                // The segment is certified history: each block connects through
                // the same checks as a fetched block. A chain-determined
                // failure stops the core.
                let mut out = Vec::new();
                let mut inserted = Vec::new();
                for b in blocks {
                    let id = b.id();
                    self.available.insert(id);
                    if self.tree.get(&id).is_some() || !self.tree.may_extend_root(&b) {
                        continue;
                    }
                    match self.connect_check(&b, false) {
                        Ok(()) => {}
                        // Certified history: a check of local state or
                        // configuration does not overrule it.
                        Err(reason) if !reason.chain_determined() => {
                            self.local_check_overrides += 1;
                        }
                        Err(reason) => {
                            self.halt(b, reason);
                            return out;
                        }
                    }
                    self.tree.insert_connected(b, true);
                    inserted.push(id);
                }
                for id in inserted {
                    self.connect_from(id, &mut out);
                    if self.halted.is_some() {
                        return out;
                    }
                }
                let _ = self.process_qc(&commit_qc, &mut out);
                self.maybe_repropose(&mut out);
                out
            }
        }
    }

    /// Verify + absorb a QC: adopt it as `high_qc` if it is at least as high
    /// (dropping a high tip it reaches), run the two-chain commit rule if the
    /// certified block is known, then advance to `qc.round + 1`. Commit commands
    /// are pushed onto `out`.
    ///
    /// Genesis (`qc.round == 0`) is trusted: it skips crypto verification and,
    /// because the genesis block is not in the tree, commits nothing — it only
    /// (potentially) triggers a round advance.
    pub(crate) fn process_qc(&mut self, qc: &QuorumCert, out: &mut Vec<Command>) -> bool {
        // (1) verify — only the exact genesis QC is exempt. An unverified QC
        //     must not influence high_qc / high_tip / commits, so we bail
        //     entirely on failure. Verification is over the chain-bound
        //     vote_digest (chain, epoch, block_id, round), which binds the QC's
        //     round, so a valid QC cannot be relabelled to a different round.
        //     Returns false on failure so callers (on_proposal) can refuse to
        //     vote on an unverifiable parent.
        if qc.round.0 == 0 {
            if *qc != QuorumCert::genesis() {
                return false;
            }
        } else if !self.qc_verified(qc) {
            return false;
        }
        self.tree.mark_certified(&qc.block_id);

        // Inspect a known certified block before allowing the certificate to
        // move any local safety state. Once an epoch transition is locked, a
        // different reconfiguration must not replace it even if presented with
        // an otherwise valid QC.
        if let Some(reconfig) = self
            .tree
            .get(&qc.block_id)
            .and_then(|block| block.reconfig.as_ref())
        {
            if self.epoch_ending_round.is_some() && self.pending_reconfig.as_ref() != Some(reconfig)
            {
                return false;
            }
        }

        // (2) adopt as high_qc if strictly higher, or at the same round when
        //     it names a different block or strictly more signers (superset QC,
        //     az-bft#25). Never downgrade a superset high_qc back to a smaller
        //     quorum subset, and avoid churning SafetySnapshot on equal-size
        //     re-deliveries. The high QC is persisted with the block it
        //     certifies, when held.
        let replace_high_qc = qc.round > self.high_qc.round
            || (qc.round == self.high_qc.round
                && (qc.block_id != self.high_qc.block_id
                    || qc.agg.signers.count() > self.high_qc.agg.signers.count()));
        if replace_high_qc {
            self.high_qc_block = self.tree.get(&qc.block_id).cloned();
            self.high_qc = qc.clone();
        } else if qc.round == self.high_qc.round
            && qc.block_id == self.high_qc.block_id
            && self.high_qc_block.is_none()
        {
            self.high_qc_block = self.tree.get(&qc.block_id).cloned();
        }
        // A tip is reported only while above the high QC.
        if self
            .high_tip
            .as_ref()
            .is_some_and(|tip| self.high_qc.round >= tip.block.round)
        {
            self.high_tip = None;
        }

        // (3) commit — needs the certified block in the tree. Clone the block
        //     out first so we are not holding an immutable borrow of
        //     `self.tree` while re-borrowing the tree mutably in `commit`.
        if let Some(b) = self.tree.get(&qc.block_id).cloned() {
            // Monitor only: the two-chain lock this QC implies.
            self.safety.observe_certified(&b);
            // A proposal alone is not an epoch boundary: it can lose its round
            // before gathering a quorum. Close the epoch only after a verified
            // QC certifies the known reconfiguration block. Until then, retain
            // pending_reconfig so a later leader can retry the same authorized
            // request. The boundary is keyed on the certifying round: the
            // adjacent child that ends the epoch is a fresh block of the next
            // round.
            if let Some(reconfig) = &b.reconfig {
                if self.epoch_ending_round.is_none_or(|r0| qc.round > r0) {
                    self.epoch_ending_round = Some(qc.round);
                }
                // Keep the certified value staged. If the immediately-adjacent
                // child times out, an honest later leader re-emits this exact
                // transition until an adjacent two-chain commits one attempt.
                self.pending_reconfig = Some(reconfig.clone());
            }
            // Two-chain commit on QC rounds: QC(b) at round `b.parent_qc.round
            // + 1` commits b's parent.
            if let Some(commit_id) = SafetyRules::commit_target(qc.round, &b) {
                // `commit` returns ancestors first, with the commit target at
                // the tail. Each emitted block carries its linked certificate;
                // indexed iteration provides the following blocks used by that
                // linkage.
                let chain = self.tree.commit(commit_id);
                let n = chain.len();
                for i in 0..n {
                    let block = chain[i].clone();
                    // A reconfiguration proposal becomes an epoch boundary only
                    // when this exact block is the consecutive two-chain commit
                    // target. A timed-out attempt may later enter the durable
                    // prefix as an ancestor of a different consecutive pair;
                    // that linkage-level record is an inert attempt, not a second
                    // validator-set activation.
                    //
                    // Why skipping the ancestor never loses an effect. On the
                    // active path a deep ancestor carrying a DIFFERENT transition
                    // cannot arise at all: the voting gate below refuses any block
                    // past r0+1 unless it re-emits the exact locked transition, so
                    // no ordinary tail grows past the boundary; and `on_proposal`
                    // runs `process_qc` per parent QC, committing ancestors one at
                    // a time, so a multi-block batch with an uncommitted reconfig
                    // ancestor never accumulates. The only reachable deep-ancestor
                    // shape is a timed-out retry, whose tail carries the SAME
                    // transition — and all three skipped effects (jail insert,
                    // jail removal, consumed-evidence insert) are idempotent set
                    // writes the tail applies anyway.
                    //
                    // `SyncApply` does NOT replay those gates: it validates block
                    // headers and the final commit QC, nothing else. The invariant
                    // therefore rests on the host delivering an already-validated
                    // segment. Anyone loosening the voting gate is also loosening
                    // this. `synced_deep_ancestor_reconfig_applies_no_effects`
                    // pins the behaviour that follows.
                    if i + 1 == n {
                        if let Some(rc) = &block.reconfig {
                            crate::apply_reconfiguration_jail(&mut self.jailed, &self.vset, rc);
                            crate::record_reconfiguration_evidence(&mut self.consumed_evidence, rc);
                        }
                    }
                    // Commit-certificate linkage:`commit_qc` certifies
                    // `child`; `child.parent_qc` certifies `block`.
                    //   • batch tail (i==n-1): a real 2-chain — child = b (the
                    //     block certified by the triggering `qc`), commit_qc = qc.
                    //   • i==n-2: child = commit_id block (chain[n-1]); its cert is
                    //     `b.parent_qc`, which certifies commit_id.
                    //   • earlier: child = chain[i+1], certified by chain[i+2].parent_qc.
                    let (child, commit_qc) = if i + 2 < n {
                        (chain[i + 1].clone(), chain[i + 2].parent_qc.clone())
                    } else if i + 1 < n {
                        (chain[i + 1].clone(), b.parent_qc.clone())
                    } else {
                        (b.clone(), qc.clone())
                    };
                    let cert = CommitCert {
                        block: block.clone(),
                        child,
                        commit_qc,
                    };
                    out.push(Command::Commit(Box::new(CommittedBlock {
                        block,
                        cert,
                        two_chain: i + 1 == n,
                    })));
                }
            }
        }

        // (4) advance.
        self.advance_round(Round(qc.round.0 + 1), RoundExit::Certified, out);
        true
    }

    /// Absorb a verified timeout certificate: process its high-extension QC,
    /// adopt it as `high_tc` when it is the freshest, and move to
    /// `tc.round + 1`.
    pub(crate) fn process_tc(&mut self, tc: &TimeoutCert, out: &mut Vec<Command>) {
        let _ = self.process_qc(tc.high_qc(), out);
        // Monotonic, like high_qc: a late TC for an older round must not
        // clobber a newer one.
        if self.high_tc.as_ref().is_none_or(|h| tc.round > h.round) {
            self.high_tc = Some(tc.clone());
        }
        self.advance_round(Round(tc.round.0 + 1), RoundExit::TimedOut, out);
    }

    /// Move to `target` if it is strictly ahead of the current round, entering
    /// the new round. Only a [`RoundExit::Certified`] advance clears the
    /// pacemaker backoff.
    pub(crate) fn advance_round(&mut self, target: Round, exit: RoundExit, out: &mut Vec<Command>) {
        if target > self.round {
            self.round = target;
            // Uncertified pending proposals are kept while their round is.
            self.tree.prune_uncertified_below(target);
            self.prune_collections();
            self.stale_answered.clear();
            self.stuck_in_round = false;
            if exit == RoundExit::Certified {
                self.pacemaker.on_progress(target);
            }
            self.enter_round(target, out);
        }
    }

    /// The lowest round whose votes, timeouts and no-endorsements are still
    /// collected and kept: [`COLLECTION_PAST_WINDOW`] below the current round,
    /// or `high_qc.round` if that is lower.
    pub(crate) fn collection_floor(&self) -> Round {
        Round(
            self.round
                .0
                .saturating_sub(COLLECTION_PAST_WINDOW)
                .min(self.high_qc.round.0),
        )
    }

    /// Drop collected votes, timeouts and no-endorsements below
    /// [`collection_floor`](Self::collection_floor). Only the current
    /// epoch's rounds are held (the core is rebuilt on every epoch roll), so
    /// without this they would grow for the whole epoch.
    fn prune_collections(&mut self) {
        let floor = self.collection_floor();
        self.votes.retain(|(r, _), _| *r >= floor);
        self.voted.retain(|(r, _), _| *r >= floor);
        self.equivocated.retain(|(r, _)| *r >= floor);
        self.qc_formed.retain(|(r, _), _| *r >= floor);
        self.timeouts.retain(|r, _| *r >= floor);
        self.tc_formed.retain(|r, _| *r >= floor);
        self.no_endorsements.retain(|(r, _), _| *r >= floor);
    }

    /// The far-future round (more than one above the current round) at which
    /// `sender`'s timeout is held, if any. Each sender has at most one there.
    fn far_timeout_round(&self, sender: &NodeId) -> Option<Round> {
        let from = Round(self.round.0.saturating_add(2));
        self.timeouts
            .range(from..)
            .find(|(_, entries)| entries.iter().any(|e| e.sig.signer == *sender))
            .map(|(r, _)| *r)
    }

    /// On entering a round: if this node is its leader, propose (request a
    /// payload, re-propose a tip, or ask for no-endorsements; see
    /// [`propose_in_round`](Self::propose_in_round)); always (re)arm the round
    /// timer.
    pub(crate) fn enter_round(&mut self, r: Round, out: &mut Vec<Command>) {
        self.nec = None;
        let leader = self.leader_after_parent(r, &self.round_parent(r));
        if leader == Some(self.me) {
            self.propose_in_round(r, out);
        }
        out.push(Command::SetTimer(
            r,
            self.pacemaker.timer_duration_led_by(r, leader),
        ));
    }

    /// Proposal path (MonadBFT's proposal validity and vote rule).
    ///
    /// Validity, all stateless except the leader and author schedules:
    ///
    /// * P1: the outer signature is by the leader of `round` after the
    ///   proposed block's parent QC (equal, by P3/P4, to the justifying TC's
    ///   high-extension QC);
    /// * P2: the tip verifies (author signature, parent QC, the certificate
    ///   justifying its round) and `round >= tip.block.round`;
    /// * P3: a fresh block in the round after its parent QC carries no TC;
    /// * P4: otherwise a valid TC for `round - 1` is required. If its highest
    ///   extension is a QC, the proposal is a fresh block on exactly that QC.
    ///   If it is a tip, the proposal re-proposes that tip unchanged, or is a
    ///   fresh block carrying an NEC on the tip's parent QC.
    ///
    /// Vote (after processing the parent QC and the TC): V1 the proposal is for
    /// the current round and above every round voted or timed out; V2 after a
    /// no-endorsement in this round, only a proposal following a TC that names
    /// that tip; V3 the parent is known and the header is valid against it (a
    /// re-proposal is held to the re-proposal timestamp rule); V4 the author
    /// schedule and reconfiguration authorization; V5 the epoch-ending gate,
    /// evaluated on the proposal round.
    ///
    /// The vote goes to the proposer of the round and to the leader of the next
    /// round, and the voted tip becomes this node's high tip.
    pub(crate) fn on_proposal(&mut self, sp: Signed<Proposal>, now: LogicalTime) -> Vec<Command> {
        let mut out = Vec::new();
        let prop = sp.inner;
        let tip = &prop.tip;
        let b = &tip.block;
        // Cross-epoch guard: ignore a proposal of a different epoch.
        if prop.epoch != self.epoch || b.epoch != self.epoch {
            return out;
        }
        let reproposal = prop.is_reproposal();
        if prop.round < b.round {
            return out;
        }
        // A proposal whose parent is not connected is admitted as a pending
        // block (see `pending`): never voted, fetched by the fill path, and
        // delivered again by the host once it connects.
        if !self.tree.extends_connected(b) {
            self.on_pending_proposal(prop, &sp.sig, &mut out);
            return out;
        }

        // P1. The leader of a round depends, under a skip-absent schedule, on
        // the block the round's parent QC certifies, which is connected here.
        let Some(leader) = self.proposal_signer(&prop) else {
            return out;
        };
        let Some(pk) = self.vset.pubkey_of(&leader).map(|p| p.to_vec()) else {
            return out;
        };
        // Domain::Proposal over the borsh bytes of the *whole* proposal (tip +
        // last_round_tc), so the TC the leader attaches is covered too.
        let prop_bytes = proposal_signing_bytes(&self.chain, &prop);
        if !azbft_crypto::keypair::verify(Domain::Proposal, &prop_bytes, &sp.sig, &pk) {
            return out;
        }
        // V4 (author schedule). A fresh block is authored by this round's
        // leader; a re-proposed block by the leader of its own round.
        let author = if reproposal {
            self.leader_after_parent(b.round, &b.parent_qc)
        } else {
            Some(leader)
        };
        if author != Some(b.author) {
            return out;
        }

        // P2. The tip, statelessly. The parent QC is verified here (cached), so
        // nothing below relies on an unverified round.
        if !self.tip_verified(tip) {
            return out;
        }

        // P3 / P4. Round justification.
        let Some(tc) = self.round_justification(&prop) else {
            return out;
        };

        // An authentic proposal from the round's leader: it is not absent.
        self.pacemaker.on_leader_proposed(&leader);
        if self.proposal_seen < prop.round {
            self.proposal_seen = prop.round;
        }

        // V4 (reconfiguration). Re-run for re-proposals: deterministic.
        if !self.reconfig_admissible(b) {
            return out;
        }

        // V3. The parent is known and the header is valid against it. A fresh
        // block must be on time for the voter's clock; a re-proposal keeps its
        // author's timestamp and is held only to the future bound.
        let Some(parent_anchor) = self.parent_anchor(b) else {
            return out;
        };
        let header = if reproposal {
            validate_reproposed_block_header_v2(b, parent_anchor, now)
        } else {
            validate_block_header_v2(b, parent_anchor, Some(now))
        };
        if header.is_err() {
            return out;
        }

        // Store, then absorb the parent QC and the TC: they may commit and move
        // the round to this proposal's round.
        let b = b.clone();
        let tip = tip.clone();
        let inserted = self.tree.insert_connected(b.clone(), false);
        // The host delivers a proposal only with its payload.
        self.available.insert(b.id());
        if !self.process_qc(&b.parent_qc, &mut out) {
            return out;
        }
        if let Some(tc) = &tc {
            self.process_tc(tc, &mut out);
        }
        // Pending blocks waiting for this one connect now.
        if inserted {
            self.connect_from(b.id(), &mut out);
            if self.halted.is_some() {
                return out;
            }
        }

        // V5. Epoch-boundary gate: the adjacent child of a certified
        // reconfiguration remains the preferred commit vehicle. If it times
        // out, later rounds may progress only by carrying the exact certified
        // transition. Evaluated on the proposal round, so a re-proposal of an
        // ordinary block past the boundary is refused like a fresh one.
        if !self.epoch_gate_allows(prop.round, &b) {
            self.maybe_repropose(&mut out);
            return out;
        }

        // V1 + V2.
        let tc_tip = tc.as_ref().and_then(|tc| tc.high_tip()).map(Tip::id);
        if prop.round != self.round {
            self.maybe_repropose(&mut out);
            return out;
        }
        if let Some(vote) = self.safety.make_vote(prop.round, &b, tc_tip, self.me) {
            if self.safety.is_below_lock(&b) {
                self.votes_below_lock += 1;
            }
            self.voted_in_round = Some((prop.round, b.id()));
            // The voted block is this node's tip while above its high QC.
            self.high_tip = (b.round > self.high_qc.round).then_some(tip);
            // Re-arm our own timer for this round.
            out.push(Command::SetTimer(
                prop.round,
                self.pacemaker
                    .timer_duration_led_by(prop.round, Some(leader)),
            ));
            // The vote is a BLS vote-key signature over the chain-bound
            // vote_digest(chain, epoch, block_id, round) under Domain::Vote,
            // where `round` is the proposal round.
            let vd = self.vote_message(&vote.block_id, vote.round);
            let sig = self.signer.sign_bls(Domain::Vote, &vd.0);
            // The next leader extends `b`, so its liveness QC is `b.parent_qc`
            // and `b`'s author counts as present.
            let next = self.vset.leader_after(
                Round(prop.round.0 + 1),
                self.leader_mode,
                Some(&b.parent_qc),
                Some(b.author),
            );
            let vote = ConsensusMessage::Vote(Signed { inner: vote, sig });
            // Also give the vote to this round's proposer (monad-bft routes
            // votes to the current and the next leader). Any collector that
            // reaches quorum forms the QC, so if the next leader is down the
            // proposer still certifies the block and reports the QC in its
            // timeout.
            if leader != next {
                out.push(Command::Send(leader, vote.clone()));
            }
            out.push(Command::Send(next, vote));
        }
        self.maybe_repropose(&mut out);
        out
    }

    /// Whether the operator, evidence and jail requests may be staged: only
    /// under the operator authority.
    pub(crate) fn operator_requests_allowed(&self) -> bool {
        self.reconfig_authority.is_operator()
    }

    /// Whether `b`'s reconfiguration, if any, is authorized and admissible
    /// (operator or evidence authorization, or the execution handover shape;
    /// unconsumed evidence; proofs of possession; the locked transition).
    pub(crate) fn reconfig_admissible(&self, b: &Block) -> bool {
        if let Some(rc) = &b.reconfig {
            // From the execution handover height the set is execution's: no
            // operator path, and the host has already checked it names the set
            // its own execution derived. New members are what it is for.
            // A retry of an operator transition certified before the handover
            // keeps the rules it was certified under; refusing it would leave
            // the locked epoch with no way to end.
            // Under `ExecutionDerived` no operator transition can have been
            // certified, so there is no such retry.
            let locked_operator_retry = self.reconfig_authority.is_operator()
                && self.epoch_ending_round.is_some()
                && self.pending_reconfig.as_ref() == Some(rc)
                && !crate::reconfig::is_execution_reconfig(rc);
            let execution_owned = !locked_operator_retry && self.execution_owns(b.height);
            if execution_owned {
                if !crate::reconfig::is_execution_reconfig(rc) {
                    return false;
                }
                // The core cannot tell which set execution derived; its host
                // can. Vote only for the set this node's own host staged
                // (`RequestExecutionReconfig`) or the transition this epoch
                // already certified, never for a well-shaped set a leader
                // chose. Nothing staged: no vote.
                if self.pending_reconfig.as_ref() != Some(rc) {
                    return false;
                }
            } else if !verify_reconfig_authorized(
                &self.chain,
                &self.vset,
                rc,
                self.epoch,
                &self.operator_set,
            ) {
                return false;
            }
            // Consumed-evidence replay protection: reject a reconfig that reuses an already-consumed
            // equivocation act — the same proof replayed to slash/remove the same
            // offender twice (consumed-evidence replay protection). The act key (voter, epoch, round) is
            // read from vote_a; only a genuinely-consumed act matches, so a fresh or
            // unrelated proof is unaffected. Conservative: any consumed proof in the
            // bundle rejects the whole reconfig (the proposer resubmits with only
            // fresh evidence) — safe, since rejecting a proposal is at worst liveness.
            // Deterministic across nodes (consumed_evidence derives from committed
            // blocks); empty evidence (trusted / plain operator reconfig) is a no-op.
            if rc.evidence.iter().any(|p| {
                let v = &p.vote_a.inner;
                self.consumed_evidence
                    .contains(&(v.voter, v.epoch, v.round.0))
            }) {
                return false;
            }
            // Proof of possession on adoption: every member of the next set
            // must carry a BLS key with a valid proof of possession, so a
            // crafted key can never enter same-message aggregation through a
            // reconfiguration. The check is local and independent of the
            // transitive-QC argument.
            if !azbft_crypto::aggregator::verify_vset_pops(&rc.next_set) {
                return false;
            }
            if self.epoch_ending_round.is_some() && self.pending_reconfig.as_ref() != Some(rc) {
                return false;
            }
            for m in rc.next_set.members() {
                let id = &m.node_id;
                if !execution_owned && !self.vset.contains(id) {
                    match self.jailed.get(id) {
                        Some(&until_epoch) if self.epoch >= until_epoch => {}
                        Some(_) => {
                            return false;
                        }
                        None => {
                            return false;
                        }
                    }
                }
            }
        }

        true
    }

    /// Epoch-boundary gate: once a reconfiguration is certified at round `r0`,
    /// a block may be voted in a round above `r0 + 1` only when it carries the
    /// exact certified transition.
    pub(crate) fn epoch_gate_allows(&self, round: Round, b: &Block) -> bool {
        match self.epoch_ending_round {
            Some(r0) if round.0 > r0.0 + 1 => {
                self.pending_reconfig.is_some()
                    && b.reconfig.as_ref() == self.pending_reconfig.as_ref()
            }
            _ => true,
        }
    }

    /// The BLS vote key of a member, decoded.
    pub(crate) fn bls_key_of(&self, id: &NodeId) -> Option<BlsPublicKey> {
        self.vset
            .bls_pubkey_of(id)
            .and_then(BlsPublicKey::from_bytes)
    }

    /// The digest a vote for `(block_id, round)` in this epoch signs.
    pub(crate) fn vote_message(&self, block_id: &Hash, round: Round) -> Hash {
        vote_digest(&self.chain, self.epoch, block_id, round)
    }

    /// Verify one vote signature individually.
    fn vote_sig_valid(&self, vote: &Vote, sig: &[u8]) -> bool {
        match (self.bls_key_of(&vote.voter), BlsSignature::from_bytes(sig)) {
            (Some(pk), Some(sig)) => bls_verify(
                Domain::Vote,
                &self.vote_message(&vote.block_id, vote.round).0,
                &sig,
                &pk,
            ),
            _ => false,
        }
    }

    /// Batch-verify the unverified entries of `entries`, all over `msg`, drop
    /// the invalid ones and mark the rest verified. One aggregate check when all
    /// are valid; bisection otherwise.
    pub(crate) fn settle_same_message(
        &self,
        domain: Domain,
        msg: &Hash,
        entries: &mut Vec<CollectedSig>,
    ) {
        let pending: Vec<usize> = (0..entries.len())
            .filter(|i| !entries[*i].verified)
            .collect();
        if pending.is_empty() {
            return;
        }
        let mut items = Vec::with_capacity(pending.len());
        let mut decodable = Vec::with_capacity(pending.len());
        for i in &pending {
            if let (Some(pk), Some(sig)) = (
                self.bls_key_of(&entries[*i].signer),
                BlsSignature::from_bytes(&entries[*i].sig),
            ) {
                items.push((pk, sig));
                decodable.push(*i);
            }
        }
        let flags = verify_batch_same_message(domain, &msg.0, &items);
        let mut valid = vec![false; entries.len()];
        for (i, ok) in decodable.iter().zip(flags) {
            valid[*i] = ok;
        }
        let mut index = 0;
        entries.retain_mut(|entry| {
            let keep = entry.verified || valid[index];
            entry.verified = keep;
            index += 1;
            keep
        });
    }

    pub(crate) fn stake_of_entries<'a>(&self, signers: impl Iterator<Item = &'a NodeId>) -> u64 {
        signers.map(|n| self.vset.stake_of(n).unwrap_or(0)).sum()
    }

    /// Vote path (run by the round's vote collectors: the block author and the
    /// leader of `round+1`): detect equivocation, collect the vote, and once
    /// collected stake crosses quorum build the QC and feed it through
    /// [`process_qc`].
    ///
    /// Signatures are verified optimistically: a vote from a member with a
    /// decodable signature is collected unverified, and the collection is
    /// batch-verified (one aggregate check, bisection on failure) only when its
    /// stake reaches quorum. Invalid entries are dropped; only verified votes
    /// count toward quorum or enter the QC. A second, different signature from
    /// a voter already collected is verified individually and replaces an
    /// unverified entry only when valid, so a forged entry cannot crowd out the
    /// real vote. Equivocation evidence is only ever built from two
    /// individually verified votes.
    pub(crate) fn on_vote(&mut self, sv: Signed<Vote>) -> Vec<Command> {
        let mut out = Vec::new();
        let vote = sv.inner.clone();
        if vote.epoch != self.epoch {
            return out;
        }
        // Collect only rounds that can still certify something here, so no
        // sender can make this node hold votes for arbitrary rounds.
        if vote.round < self.collection_floor()
            || vote.round.0 > self.round.0.saturating_add(VOTE_FUTURE_WINDOW)
        {
            return out;
        }
        if self.bls_key_of(&vote.voter).is_none() || BlsSignature::from_bytes(&sv.sig).is_none() {
            return out;
        }
        // —— equivocation detection side-branch ——
        // Emitted before the QC/quorum section below, so when the same vote both
        // detects an equivocation and completes a quorum, `Command::Equivocation`
        // precedes the `process_qc` commands in `out`.
        match self.voted.get(&(vote.round, vote.voter)).cloned() {
            Some((prev, prev_verified)) if prev.inner.block_id != vote.block_id => {
                // One conflicting vote per voter and round is collected (and
                // reported); a voter that already equivocated in this round adds
                // nothing more, so it cannot add an entry for every block it names.
                if self.equivocated.contains(&(vote.round, vote.voter))
                    || !self.vote_sig_valid(&vote, &sv.sig)
                {
                    return out;
                }
                if prev_verified || self.vote_sig_valid(&prev.inner, &prev.sig) {
                    out.push(Command::Equivocation(EquivocationProof::new(
                        prev,
                        sv.clone(),
                    )));
                    self.equivocated.insert((vote.round, vote.voter));
                } else {
                    self.voted
                        .insert((vote.round, vote.voter), (sv.clone(), true));
                }
            }
            Some(_) => {}
            None => {
                self.voted
                    .insert((vote.round, vote.voter), (sv.clone(), false));
            }
        }
        let key = (vote.round, vote.block_id);
        let for_high_qc = vote.round.0 != 0
            && vote.round == self.high_qc.round
            && vote.block_id == self.high_qc.block_id;
        if self.qc_formed.contains_key(&key) || for_high_qc {
            if for_high_qc {
                self.collect_late_vote(key, &vote, sv.sig);
            }
            return out;
        }
        let msg = self.vote_message(&vote.block_id, vote.round);
        let mut entry = self.votes.remove(&key).unwrap_or_default();
        match entry.iter().position(|e| e.signer == vote.voter) {
            Some(i) if entry[i].verified || entry[i].sig == sv.sig => {}
            Some(i) => {
                if self.vote_sig_valid(&vote, &sv.sig) {
                    entry[i] = CollectedSig {
                        signer: vote.voter,
                        sig: sv.sig,
                        verified: true,
                    };
                }
            }
            None => entry.push(CollectedSig {
                signer: vote.voter,
                sig: sv.sig,
                verified: false,
            }),
        }
        let quorum = self.vset.quorum();
        if self.stake_of_entries(entry.iter().map(|e| &e.signer)) >= quorum {
            self.settle_same_message(Domain::Vote, &msg, &mut entry);
        }
        let verified_power =
            self.stake_of_entries(entry.iter().filter(|e| e.verified).map(|e| &e.signer));
        if verified_power >= quorum {
            let sigs: Vec<(NodeId, Vec<u8>)> = entry
                .iter()
                .filter(|e| e.verified)
                .map(|e| (e.signer, e.sig.clone()))
                .collect();
            if let Some(agg) = aggregate(&self.vset, &sigs) {
                let qc = QuorumCert {
                    block_id: vote.block_id,
                    round: vote.round,
                    agg,
                };
                self.qc_formed.insert(key, ());
                self.votes.insert(key, entry);
                // Built only from verified signatures: valid by construction.
                self.remember_verified_qc(&qc);
                let _ = self.process_qc(&qc, &mut out);
                return out;
            }
        }
        self.votes.insert(key, entry);
        out
    }

    /// Record a valid late vote for the current `high_qc` so the next proposal
    /// extending it can carry a superset QC (az-bft#25).
    ///
    /// Bounded to the single active `(high_qc.round, high_qc.block_id)` and to
    /// members not yet present in `high_qc` or already verified in `votes`, so
    /// duplicate and stale votes do zero cryptographic work and late votes
    /// never mutate `high_qc` or trigger `Command::Persist`.
    fn collect_late_vote(&mut self, key: (Round, Hash), vote: &Vote, sig: Vec<u8>) {
        let Some(index) = self.vset.index_of(&vote.voter) else {
            return;
        };
        if self.high_qc.agg.signers.is_canonical_for(self.vset.len())
            && self.high_qc.agg.signers.contains(index)
        {
            return;
        }
        if self
            .votes
            .get(&key)
            .is_some_and(|entry| entry.iter().any(|e| e.signer == vote.voter && e.verified))
        {
            return;
        }
        if !self.vote_sig_valid(vote, &sig) {
            return;
        }
        let entry = self.votes.entry(key).or_default();
        match entry.iter().position(|e| e.signer == vote.voter) {
            Some(i) => {
                entry[i] = CollectedSig {
                    signer: vote.voter,
                    sig,
                    verified: true,
                };
            }
            None => entry.push(CollectedSig {
                signer: vote.voter,
                sig,
                verified: true,
            }),
        }
    }

    /// This node's signed timeout for `round`, reporting its current high
    /// extension (its high tip, else its high QC), with `tip_vote` attached.
    pub(crate) fn own_timeout(
        &self,
        round: Round,
        tip_vote: Option<[u8; BLS_SIGNATURE_BYTES]>,
    ) -> Signed<Timeout> {
        let high_extend = self.high_extend();
        let rank = high_extend.rank();
        let info = TimeoutInfo {
            epoch: self.epoch,
            round,
            high_qc_round: rank.qc_round(),
            high_tip_round: rank.tip_round(),
        };
        // Signed with the BLS vote key over the chain-bound statement, which
        // includes the reported ranks.
        let sig = self
            .signer
            .sign_bls(Domain::Timeout, &timeout_digest(&self.chain, &info).0);
        Signed {
            inner: Timeout {
                info,
                high_extend,
                tip_vote,
                sender: self.me,
            },
            sig,
        }
    }

    /// The vote for this node's high tip at `round` to attach to its timeout
    /// for `round`, if allowed: it must be this node's one vote of the round
    /// (see [`SafetyRules::may_tip_vote`]) and the tip must pass the
    /// epoch-ending gate at `round`. Call before marking `round` timed out.
    pub(crate) fn tip_vote_for(&self, round: Round) -> Option<[u8; BLS_SIGNATURE_BYTES]> {
        let tip = self.high_tip.as_ref()?;
        let voted_this_round = self.voted_in_round == Some((round, tip.id()));
        if !self
            .safety
            .may_tip_vote(round, &tip.block, voted_this_round)
            || !self.epoch_gate_allows(round, &tip.block)
        {
            return None;
        }
        let vd = self.vote_message(&tip.id(), round);
        self.signer.sign_bls(Domain::Vote, &vd.0).try_into().ok()
    }

    /// Verify one timeout signature individually.
    fn timeout_sig_valid(&self, t: &Timeout, sig: &[u8]) -> bool {
        match (self.bls_key_of(&t.sender), BlsSignature::from_bytes(sig)) {
            (Some(pk), Some(sig)) => bls_verify(
                Domain::Timeout,
                &timeout_digest(&self.chain, &t.info).0,
                &sig,
                &pk,
            ),
            _ => false,
        }
    }

    /// Local-timeout path: if the fired timer is for the current round, bump
    /// the pacemaker backoff and broadcast a `Timeout` reporting our high
    /// extension, with a vote for our tip at this round when allowed.
    pub(crate) fn on_local_timeout(&mut self, r: Round) -> Vec<Command> {
        let mut out = Vec::new();
        // Ignore a stale timer for a round we've already left.
        if r != self.round {
            return out;
        }
        let tip_vote = self.tip_vote_for(r);
        self.safety.mark_timeout(r);
        self.pacemaker.on_local_timeout(r);
        // Its leader's proposal never came: count the leader silent, once a round.
        // Never this node: its own round expiring means its proposal was late
        // (a slow payload, a slow round), not that it is absent, and counting
        // it would quarter the timer of its own rounds exactly when they need
        // more time.
        let leader = self.current_leader();
        if self.proposal_seen < r && self.silent_counted < r {
            self.silent_counted = r;
            if let Some(leader) = leader.filter(|leader| *leader != self.me) {
                self.pacemaker.on_leader_silent(leader);
            }
        }
        // Stuck: answer the stale timeouts of this pass (again).
        self.stale_answered.clear();
        self.stuck_in_round = true;
        out.push(Command::Broadcast(ConsensusMessage::Timeout(
            self.own_timeout(r, tip_vote),
        )));
        // Self re-arm with backed-off duration (pacemaker already counted this
        // timeout). Hosts only deliver timers; they never re-arm.
        out.push(Command::SetTimer(
            r,
            self.pacemaker.timer_duration_led_by(r, leader),
        ));
        out
    }

    /// Verify and absorb the high extension a timeout carries: its QC, or its
    /// tip (whose parent QC is absorbed, and whose block enters the tree when
    /// its parent is known). A tip justified by a no-tip certificate also
    /// carries a timeout certificate for the round before it, which is absorbed
    /// too, so a validator stuck in that round moves on.
    fn absorb_high_extend(&mut self, high_extend: &HighExtend, out: &mut Vec<Command>) -> bool {
        match high_extend {
            HighExtend::Qc(qc) => self.process_qc(qc, out),
            HighExtend::Tip(tip) => {
                if tip.block.epoch != self.epoch || !self.tip_verified(tip) {
                    return false;
                }
                self.admit_tip(tip, out);
                if !self.process_qc(&tip.block.parent_qc, out) {
                    return false;
                }
                if let Some(FreshCert::NoTip(cert)) = tip.fresh.as_deref() {
                    if cert.round >= self.round {
                        let tc = cert.to_timeout_cert();
                        self.process_tc(&tc, out);
                    }
                }
                true
            }
        }
    }

    /// Insert a verified tip's block into the tree when its parent is known and
    /// its header is valid against it (no clock: it may be re-proposed later),
    /// so a QC formed for it can commit its parent.
    pub(crate) fn admit_tip(&mut self, tip: &Tip, out: &mut Vec<Command>) {
        if tip.block.epoch != self.epoch
            || self.tree.get(&tip.id()).is_some()
            || !self.tree.extends_connected(&tip.block)
        {
            return;
        }
        if self.connect_check(&tip.block, true).is_ok() {
            self.tree.insert_connected(tip.block.clone(), false);
            self.connect_from(tip.id(), out);
        }
    }

    /// Remote-timeout path (run by anyone collecting timeouts): absorb the
    /// extension the timeout carries (verified), count a carried tip vote as a
    /// vote, collect the timeout, and once verified stake crosses quorum build
    /// the TC, adopt it as `high_tc`, and advance to `round + 1`.
    ///
    /// A timeout is collected only when its signed statement is well formed
    /// and its rank equals the rank of its carried extension. Signatures are
    /// verified optimistically, as for votes: collected timeouts are
    /// batch-verified (grouped by statement) only when a threshold decision
    /// depends on them.
    pub(crate) fn on_remote_timeout(&mut self, st: Signed<Timeout>) -> Vec<Command> {
        let mut out = Vec::new();
        let t = st.inner;
        // Cross-epoch guard: ignore a timeout from a different epoch.
        if t.info.epoch != self.epoch {
            return out;
        }
        if self.bls_key_of(&t.sender).is_none() || BlsSignature::from_bytes(&st.sig).is_none() {
            return out;
        }
        let round = t.info.round;

        // A validator still timing out a round this node has left: after a cold
        // restart it lost the timeouts it had collected, and this node, already
        // past that round, will not time it out again, so neither side can finish
        // a certificate. Answer with this node's timeout for that round and its
        // high extension: with the others' timeouts the peer forms the TC, and
        // the carried certificates move it on if the round ended with one. The
        // answer reports this node's current rank, never a lower one, and
        // carries no tip vote (this node may have voted in that round). This
        // node cannot vote in a round it has left, so the timeout promises
        // nothing new. Each (sender, round) is answered once per round or local
        // timeout of this node, so an answer reaching a validator that has also
        // moved on is not answered back in a loop. Only a node that has itself
        // timed out its current round answers, only for rounds just behind this
        // one, and only for an individually verified timeout.
        if round < self.round
            && self.round.0 - round.0 <= STALE_ANSWER_WINDOW
            && t.sender != self.me
            && self.stuck_in_round
        {
            if !self.timeout_sig_valid(&t, &st.sig)
                || !self.stale_answered.insert((t.sender, round))
            {
                return out;
            }
            out.push(Command::Send(
                t.sender,
                ConsensusMessage::Timeout(self.own_timeout(round, None)),
            ));
            return out;
        }

        // The signed rank must be the rank of the carried extension.
        if t.high_extend.rank() != t.info.rank() {
            return out;
        }
        // Absorb the carried extension — verified first, so an unverified QC
        // or tip riding in on a timeout cannot move our state — which may
        // commit / advance.
        if !self.absorb_high_extend(&t.high_extend, &mut out)
            || !timeout_info_is_well_formed(&t.info)
            || self.tc_formed.contains_key(&round)
            || round < self.collection_floor()
        {
            return out;
        }
        // A timeout more than one round ahead is how a lagging node catches up
        // (the f+1 echo below), so it is kept at any distance, but only one per
        // sender: its highest, individually verified so that a forged copy
        // cannot take an honest sender's place. A sender cannot spread entries
        // over arbitrary future rounds.
        let far = round.0 > self.round.0.saturating_add(1);
        if far {
            if self
                .far_timeout_round(&t.sender)
                .is_some_and(|held| held >= round)
                || !self.timeout_sig_valid(&t, &st.sig)
            {
                return out;
            }
            if let Some(held) = self.far_timeout_round(&t.sender) {
                if let Some(entries) = self.timeouts.get_mut(&held) {
                    entries.retain(|e| e.sig.signer != t.sender);
                    if entries.is_empty() {
                        self.timeouts.remove(&held);
                    }
                }
            }
        }

        // A carried tip vote is the sender's vote for its tip in this round
        // (MonadBFT's backup QC): collect it like any vote.
        if let (Some(tip_sig), HighExtend::Tip(tip)) = (t.tip_vote, &t.high_extend) {
            let vote = Signed {
                inner: Vote {
                    epoch: self.epoch,
                    block_id: tip.id(),
                    round,
                    voter: t.sender,
                },
                sig: tip_sig.to_vec(),
            };
            out.extend(self.on_vote(vote));
            if self.tc_formed.contains_key(&round) {
                return out;
            }
        }

        let mut entries = self.timeouts.remove(&round).unwrap_or_default();
        let incoming = CollectedTimeout {
            sig: CollectedSig {
                signer: t.sender,
                sig: st.sig.clone(),
                verified: far,
            },
            info: t.info,
            high_extend: t.high_extend.clone(),
        };
        match entries.iter().position(|e| e.sig.signer == t.sender) {
            Some(i) if entries[i].sig.verified || entries[i].sig.sig == st.sig => {}
            Some(i) => {
                if self.timeout_sig_valid(&t, &st.sig) {
                    entries[i] = incoming;
                    entries[i].sig.verified = true;
                }
            }
            None => entries.push(incoming),
        }

        // A future-view timeout cannot move the core by itself: one Byzantine
        // validator could otherwise force arbitrary view jumps. Once verified,
        // de-duplicated timeout stake exceeds the maximum Byzantine stake (f+1),
        // echo that round locally. Persist-before-broadcast is supplied by
        // `handle` because `mark_timeout` advances the vote watermark.
        //
        // The round may be the one this node's watermark already holds: it
        // voted or timed out in it, then restarted. The round is not persisted,
        // so the restart put this node back one round past its high QC, below
        // the round the others are stuck in, and its own timeouts for that lower
        // round reach no one who can use them. Its timeout for the round they
        // are in is the one a certificate still needs (with f = 0, no round
        // ends without it), and it promises nothing new: the watermark already
        // excludes a vote in that round, so no tip vote rides along, and the
        // reported rank is at least the persisted one. Refusing it left the
        // validator set stuck in that round for good.
        let relay_threshold = self
            .vset
            .total_stake()
            .saturating_sub(self.vset.quorum())
            .saturating_add(1);
        let quorum = self.vset.quorum();
        let relay_possible = round > self.round
            && round >= self.safety.last_voted_round
            && round > self.timeout_relayed;
        let collected = self.stake_of_entries(entries.iter().map(|e| &e.sig.signer));
        if collected >= quorum || (relay_possible && collected >= relay_threshold) {
            self.settle_timeouts(&mut entries);
        }
        let power = self.stake_of_entries(
            entries
                .iter()
                .filter(|e| e.sig.verified)
                .map(|e| &e.sig.signer),
        );
        if relay_possible && power >= relay_threshold {
            let tip_vote = self.tip_vote_for(round);
            self.safety.mark_timeout(round);
            self.timeout_relayed = round;
            out.push(Command::Broadcast(ConsensusMessage::Timeout(
                self.own_timeout(round, tip_vote),
            )));
        }

        if power >= quorum {
            let verified: Vec<&CollectedTimeout> =
                entries.iter().filter(|e| e.sig.verified).collect();
            // The TC carries the extension of the highest rank among the
            // timeouts it aggregates (every one passed `absorb_high_extend`).
            // Distinct tips of equal rank arise only from an equivocating
            // leader or a tip signed by a member that was not the round's
            // leader (its schedule is checked only once its parent is known).
            // Any of them is valid; this node prefers one it could re-propose
            // itself, then the smallest block id.
            let Some(max) = verified.iter().map(|e| e.info.rank()).max() else {
                self.timeouts.insert(round, entries);
                return out;
            };
            let Some(high_extend) = verified
                .iter()
                .filter(|e| e.info.rank() == max)
                .map(|e| &e.high_extend)
                .min_by_key(|he| match he {
                    HighExtend::Qc(_) => (false, Hash::default()),
                    HighExtend::Tip(tip) => (!self.tip_schedule_valid(tip), tip.id()),
                })
                .cloned()
            else {
                self.timeouts.insert(round, entries);
                return out;
            };
            let signed: Vec<(NodeId, TimeoutInfo, Vec<u8>)> = verified
                .iter()
                .map(|e| (e.sig.signer, e.info, e.sig.sig.clone()))
                .collect();
            let Some(tc) =
                aggregate_timeout_cert(&self.vset, self.epoch, round, &signed, high_extend)
            else {
                self.timeouts.insert(round, entries);
                return out;
            };
            // Built only from verified timeouts, so this holds by construction;
            // checked anyway so this node never adopts or relays a certificate
            // its peers would reject.
            if !self.tc_verified(&tc) {
                self.timeouts.insert(round, entries);
                return out;
            }
            self.tc_formed.insert(round, ());
            self.timeouts.insert(round, entries);
            self.process_tc(&tc, &mut out);
            return out;
        }
        self.timeouts.insert(round, entries);
        out
    }

    /// Batch-verify the unverified timeouts of one round, grouped by signed
    /// statement, dropping invalid ones.
    fn settle_timeouts(&self, entries: &mut Vec<CollectedTimeout>) {
        let mut statements: Vec<TimeoutInfo> = entries
            .iter()
            .filter(|e| !e.sig.verified)
            .map(|e| e.info)
            .collect();
        statements.sort();
        statements.dedup();
        for info in statements {
            let mut group: Vec<CollectedSig> = entries
                .iter()
                .filter(|e| e.info == info && !e.sig.verified)
                .map(|e| e.sig.clone())
                .collect();
            self.settle_same_message(
                Domain::Timeout,
                &timeout_digest(&self.chain, &info),
                &mut group,
            );
            entries.retain_mut(|e| {
                if e.info != info || e.sig.verified {
                    return true;
                }
                match group.iter().find(|g| g.signer == e.sig.signer) {
                    Some(_) => {
                        e.sig.verified = true;
                        true
                    }
                    None => false,
                }
            });
        }
    }

    /// Record a QC encoding as verified (bounded FIFO).
    pub(crate) fn remember_verified_qc(&mut self, qc: &QuorumCert) {
        let id = blake3_id(qc);
        if self.verified_qcs.contains(&id) {
            return;
        }
        if self.verified_qcs.len() >= VERIFIED_QC_CACHE {
            self.verified_qcs.pop_front();
        }
        self.verified_qcs.push_back(id);
    }

    /// Verify a tip of this epoch statelessly (see
    /// [`verify_tip`](azbft_crypto::aggregator::verify_tip)), using the QC and
    /// tip verification caches.
    pub(crate) fn tip_verified(&mut self, tip: &Tip) -> bool {
        if tip.block.epoch != self.epoch {
            return false;
        }
        let id = blake3_id(tip);
        if self.verified_tips.contains(&id) {
            return true;
        }
        // The QCs a tip carries (its parent QC, and a no-tip certificate's high
        // QC) are checked through the cache first; the stateless check then
        // only looks them up.
        let mut qcs = vec![tip.block.parent_qc.clone()];
        if let Some(FreshCert::NoTip(cert)) = tip.fresh.as_deref() {
            qcs.push(cert.high_qc.clone());
        }
        let checked: Vec<(QuorumCert, bool)> = qcs
            .into_iter()
            .map(|qc| {
                let ok = self.qc_or_genesis_verified(&qc);
                (qc, ok)
            })
            .collect();
        let ok = verify_tip_with(&self.chain, tip, &self.vset, &mut |qc| {
            checked.iter().any(|(known, ok)| *ok && known == qc)
        })
        .is_ok();
        if ok {
            self.remember_verified_tip(tip);
        }
        ok
    }

    /// Record a tip encoding as verified (bounded FIFO).
    pub(crate) fn remember_verified_tip(&mut self, tip: &Tip) {
        let id = blake3_id(tip);
        if self.verified_tips.contains(&id) {
            return;
        }
        if self.verified_tips.len() >= VERIFIED_TIP_CACHE {
            self.verified_tips.pop_front();
        }
        self.verified_tips.push_back(id);
    }

    /// Verify a timeout certificate of this epoch completely (as
    /// [`verify_timeout_cert`](azbft_crypto::aggregator::verify_timeout_cert)
    /// does), using the QC and tip verification caches.
    pub(crate) fn tc_verified(&mut self, tc: &TimeoutCert) -> bool {
        if tc.epoch != self.epoch {
            return false;
        }
        let Ok(max) = verify_timeout_groups(
            &self.chain,
            tc.epoch,
            tc.round,
            &tc.groups,
            &tc.agg_sig,
            &self.vset,
        ) else {
            return false;
        };
        if tc.high_extend.rank() != max {
            return false;
        }
        match &tc.high_extend {
            HighExtend::Qc(qc) => self.qc_or_genesis_verified(qc),
            HighExtend::Tip(tip) => self.tip_verified(tip),
        }
    }

    /// [`qc_verified`](Self::qc_verified), accepting the exact genesis QC.
    pub(crate) fn qc_or_genesis_verified(&mut self, qc: &QuorumCert) -> bool {
        if qc.round.0 == 0 {
            return *qc == QuorumCert::genesis();
        }
        self.qc_verified(qc)
    }

    /// Verify a non-genesis QC of this epoch, using the verification cache.
    pub(crate) fn qc_verified(&mut self, qc: &QuorumCert) -> bool {
        if self.verified_qcs.contains(&blake3_id(qc)) {
            return true;
        }
        let ok = verify_agg(
            &qc.agg,
            &self.vote_message(&qc.block_id, qc.round),
            Domain::Vote,
            &self.vset,
        )
        .is_ok();
        if ok {
            self.remember_verified_qc(qc);
        }
        ok
    }
}

#[cfg(test)]
mod tests;
