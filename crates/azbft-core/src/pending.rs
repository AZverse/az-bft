//! Pending blocks and the single fill path.
//!
//! A proposal whose parent is not connected is admitted as a *pending* block
//! once everything that does not need the parent verifies (its tip, its
//! parent certificate, the certificate justifying its round). Its certificates
//! are absorbed at once: they may raise the high QC and advance the round, but
//! they cannot commit, because only connected blocks commit.
//!
//! The core then names the first missing block on the path from its highest
//! known certificate back to the committed root ([`ConsensusCore::fill_request`]).
//! The host fetches that block and its ancestors and delivers them with
//! `Event::AncestorsFetched`. Fetched blocks enter the same tree as certified
//! pending blocks, and the *connect cascade* validates every block whose parent
//! just connected against that parent, then absorbs its parent certificate,
//! which commits through the normal two-chain rule.
//!
//! A certified block that fails a chain-determined check means a quorum
//! certified an invalid block: the core stops with [`Command::SafetyHalt`].
//! One that fails only a check of local state or host configuration (leader
//! mode, execution handover, jailed set, consumed evidence) connects, since
//! the quorum decides; see [`ConnectFault::chain_determined`]. An uncertified
//! block that fails any check is dropped.

use crate::blocktree::{AdmitError, PendingClass, Walk, MAX_FILL_PAGE};
use crate::command::{Command, ConnectFault, FillFault, FillRequest, SafetyHalt};
use crate::state::ConsensusCore;
use azbft_crypto::domain::Domain;
use azbft_types::*;

/// What the fill path needs next (see [`ConsensusCore::fill_request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillOutcome {
    /// Fetch these ancestors.
    Fetch(FillRequest),
    /// Too far for the live fill path: synchronize committed history.
    TooFar {
        target: Hash,
        height: u64,
        certified: bool,
    },
}

impl ConsensusCore {
    /// Admission of a live proposal whose parent is not connected (the
    /// stateless part of the proposal rules; the leader schedule may need the
    /// parent). Never votes.
    pub(crate) fn on_pending_proposal(
        &mut self,
        prop: Proposal,
        sig: &[u8],
        out: &mut Vec<Command>,
    ) {
        let block = prop.tip.block.clone();
        let reproposal = prop.is_reproposal();
        if !self.tree.may_extend_root(&block) {
            return;
        }
        // P1 when the leader is known without the parent; otherwise a fresh
        // proposal must be signed by its author. A re-proposal's signer is
        // the leader after the unknown parent: its tip is self-authenticating
        // and is checked below, and the outer signature is checked when the
        // proposal is delivered again once the parent is connected.
        let leader = self.proposal_signer(&prop);
        let signer = match leader {
            Some(leader) => Some(leader),
            None if !reproposal => Some(block.author),
            None => None,
        };
        if let Some(signer) = signer {
            let Some(pk) = self.vset.pubkey_of(&signer) else {
                return;
            };
            if !azbft_crypto::keypair::verify(
                Domain::Proposal,
                &proposal_signing_bytes(&self.chain, &prop),
                sig,
                pk,
            ) {
                return;
            }
            if !reproposal && signer != block.author {
                return;
            }
        }
        // P2: the tip, statelessly (author signature, parent QC, the
        // certificate justifying its round).
        if !self.tip_verified(&prop.tip) {
            return;
        }
        // P3 / P4.
        let Some(tc) = self.round_justification(&prop) else {
            return;
        };
        if let Some(leader) = leader {
            self.pacemaker.on_leader_proposed(&leader);
            if self.proposal_seen < prop.round {
                self.proposal_seen = prop.round;
            }
        }
        // The certificates are verified: absorb them. The parent QC marks a
        // pending parent certified.
        let _ = self.process_qc(&block.parent_qc, out);
        if let Some(tc) = &tc {
            self.process_tc(tc, out);
        }
        if self.halted.is_some() || self.tree.get_any(&block.id()).is_some() {
            return;
        }
        // Window: the current round or the next.
        if prop.round < self.round || prop.round.0 > self.round.0.saturating_add(1) {
            return;
        }
        if self.tree.extends_connected(&block) {
            // The parent connected while the certificates were absorbed.
            return;
        }
        let tip = prop.tip.clone();
        match self
            .tree
            .insert_pending(block, PendingClass::Uncertified, prop.round, Some(tip))
        {
            Ok(()) => {}
            Err(AdmitError::SlotTaken(other)) => {
                if let Some(first) = self.tree.pending_tip(&other).cloned() {
                    out.push(Command::TipEquivocation(Box::new(TipEquivocation::new(
                        first,
                        prop.tip.clone(),
                    ))));
                }
            }
            Err(_) => {}
        }
    }

    /// P3 / P4: the certificate justifying a proposal's round. `None` when the
    /// round is not justified; `Some(None)` for a fresh block in the round
    /// after its parent QC.
    pub(crate) fn round_justification(&mut self, prop: &Proposal) -> Option<Option<TimeoutCert>> {
        let tip = &prop.tip;
        let b = &tip.block;
        let reproposal = prop.is_reproposal();
        let consecutive = b.parent_qc.round.0 + 1 == prop.round.0;
        if !reproposal && consecutive {
            return prop.last_round_tc.is_none().then_some(None);
        }
        let tc = prop.last_round_tc.as_ref()?;
        if tc.epoch != self.epoch || tc.round.0 + 1 != prop.round.0 {
            return None;
        }
        let extends = match &tc.high_extend {
            // A fresh block on exactly the reported highest QC.
            HighExtend::Qc(qc) => {
                !reproposal && b.parent_qc.round == qc.round && b.parent_qc.block_id == qc.block_id
            }
            // The reported highest tip, unchanged; or, with an NEC, a fresh
            // block on that tip's parent QC.
            HighExtend::Tip(high_tip) => {
                if reproposal {
                    b.id() == high_tip.id()
                } else {
                    matches!(tip.fresh.as_deref(), Some(FreshCert::Nec(_)))
                        && b.parent_qc.round == high_tip.block.parent_qc.round
                        && b.parent_qc.block_id == high_tip.block.parent_qc.block_id
                }
            }
        };
        if !extends || !self.tc_verified(tc) {
            return None;
        }
        Some(Some((**tc).clone()))
    }

    /// The fill path's next step: the first missing block on the path from the
    /// highest-ranked known reference (the high QC, the highest timeout
    /// certificate's tip, the highest uncertified pending proposal) back to
    /// the committed root, or `None` when every reference is connected.
    pub fn fill_request(&self) -> Option<FillOutcome> {
        let root_round = self.tree.root_round();
        let root_id = self.tree.root_id();
        // (rank, start, known child of start and its height)
        // (rank, round of the certificate naming `start`, start, known child
        // of start and its height)
        type Reference = (Round, Round, Hash, Option<(Hash, u64)>);
        let mut refs: Vec<Reference> = Vec::new();
        if self.high_qc.round.0 != 0 {
            refs.push((
                self.high_qc.round,
                self.high_qc.round,
                self.high_qc.block_id,
                None,
            ));
        }
        if let Some(tip) = self.high_tc.as_ref().and_then(TimeoutCert::high_tip) {
            let parent = &tip.block.parent_qc;
            if tip.block.epoch == self.epoch && parent.round.0 != 0 {
                refs.push((
                    tip.block.round,
                    parent.round,
                    parent.block_id,
                    Some((tip.id(), tip.block.height)),
                ));
            }
        }
        for block in self.tree.uncertified_by_round().into_iter().take(1) {
            refs.push((block.round, block.round, block.id(), None));
        }
        refs.retain(|(_, _, start, _)| *start != root_id);
        refs.sort_by(|a, b| b.0.cmp(&a.0));
        let mut missing: Option<(Hash, Option<(Hash, u64)>)> = None;
        for (_, start_round, start, child) in refs {
            // A block certified no later than the root's round, other than the
            // root, cannot descend from it: an abandoned branch (a stale
            // timeout certificate's tip on a committed-over parent, say).
            if start_round <= root_round && self.tree.root().is_some() {
                continue;
            }
            if let Walk::Missing { target, child } = self.tree.walk(start, child) {
                match &mut missing {
                    None => missing = Some((target, child)),
                    Some((t, c)) if *t == target && c.is_none() => *c = child,
                    Some(_) => {}
                }
            }
        }
        let (target, child) = missing?;
        let root_height = self.root_height();
        let full = self.tree.pending_certified() >= self.tree.limits().max_fill_blocks;
        // Only a certified child's height is evidence: an uncertified live
        // proposal's height is its leader's claim, which its parent QC does not
        // sign. Such a height may only shorten the page; it never names a
        // height to peers and never hands over to committed synchronization.
        let (certified_height, claimed_height) = match child {
            Some((child, height)) if self.tree.is_certified(&child) => (Some(height), Some(height)),
            Some((_, height)) => (None, Some(height)),
            None => (None, None),
        };
        let gap = |height: u64| height.checked_sub(root_height.saturating_add(1));
        if let Some(child_height) = certified_height {
            if gap(child_height) == Some(0) || gap(child_height).is_none() {
                // The child sits right above the root yet names another parent:
                // it does not extend the root.
                return None;
            }
            // The gap is measured to the highest certified block held, which
            // the fill does not shrink as it walks down.
            let top = self
                .tree
                .highest_pending_certified()
                .map_or(child_height, |top| top.max(child_height));
            if top - root_height > self.live_fill_limit || full {
                return Some(FillOutcome::TooFar {
                    target,
                    height: top,
                    certified: true,
                });
            }
        } else if full {
            return Some(FillOutcome::TooFar {
                target,
                height: 0,
                certified: false,
            });
        }
        let count = claimed_height
            .and_then(gap)
            .filter(|gap| *gap > 0)
            .map_or(MAX_FILL_PAGE, |gap| {
                gap.min(u64::from(MAX_FILL_PAGE)) as u16
            });
        Some(FillOutcome::Fetch(FillRequest {
            target,
            height_hint: certified_height.map(|height| height - 1),
            count,
        }))
    }

    /// Emit the fill path's next step when it changed since the last emission.
    pub(crate) fn emit_fill(&mut self, out: &mut Vec<Command>) {
        let next = self.fill_request();
        if next == self.last_fill {
            return;
        }
        self.last_fill = next;
        match next {
            Some(FillOutcome::Fetch(request)) => out.push(Command::Fill(request)),
            Some(FillOutcome::TooFar {
                target,
                height,
                certified,
            }) => out.push(Command::FillTooFar {
                target,
                height,
                certified,
            }),
            None => {}
        }
    }

    /// Whether a fetched block with id `id` is one the fill path asked for:
    /// not held, and named by a verified certificate the core holds.
    fn fill_wanted(&self, id: &Hash) -> bool {
        if self.tree.get_any(id).is_some() {
            return false;
        }
        self.tree.is_wanted(id)
            || (self.high_qc.round.0 != 0 && self.high_qc.block_id == *id)
            || self
                .high_tc
                .as_ref()
                .and_then(TimeoutCert::high_tip)
                .is_some_and(|tip| tip.block.parent_qc.block_id == *id)
    }

    /// `Event::AncestorsFetched`: admit a child-first, hash-linked page as
    /// certified pending blocks, then connect what can be connected.
    pub(crate) fn on_ancestors_fetched(&mut self, blocks: Vec<Block>, out: &mut Vec<Command>) {
        let Some(first) = blocks.first() else {
            return;
        };
        if blocks.len() > usize::from(MAX_FILL_PAGE) {
            out.push(Command::PeerFault(FillFault::Oversized));
            return;
        }
        let first = first.id();
        if !self.fill_wanted(&first) {
            // A block that could extend the root but was not asked for is a
            // fault; a stale answer (held, or committed and pruned since) is not.
            if self.tree.get_any(&first).is_none() && self.tree.may_extend_root(&blocks[0]) {
                out.push(Command::PeerFault(FillFault::NotRequested));
            }
            return;
        }
        let mut expected = first;
        let mut last_parent = None;
        for block in blocks {
            let id = block.id();
            if id != expected {
                out.push(Command::PeerFault(FillFault::Unlinked));
                break;
            }
            if self.tree.get_any(&id).is_some() {
                break;
            }
            // Authentic (hash-linked from a certificate) but not above the
            // root: this branch does not extend the committed chain.
            if block.epoch != self.epoch || !self.tree.may_extend_root(&block) {
                self.tree.mark_dead(id);
                break;
            }
            let parent = block.parent_qc.block_id;
            match self
                .tree
                .insert_pending(block, PendingClass::Certified, Round(0), None)
            {
                Ok(()) => last_parent = Some(parent),
                Err(AdmitError::BelowRoot) => {
                    self.tree.mark_dead(id);
                    break;
                }
                Err(_) => break,
            }
            expected = parent;
        }
        if let Some(parent) = last_parent {
            if self.tree.is_connected(&parent) || parent == self.tree.root_id() {
                self.connect_from(parent, out);
            }
        }
    }

    /// The connect cascade: validate and connect every pending descendant of
    /// the connected block `parent` whose parent is connected, then absorb
    /// their parent certificates in ascending order (which commits through the
    /// normal rule), then the high QC.
    pub(crate) fn connect_from(&mut self, parent: Hash, out: &mut Vec<Command>) {
        let mut queue = std::collections::VecDeque::from([parent]);
        let mut connected: Vec<Block> = Vec::new();
        while let Some(parent) = queue.pop_front() {
            for child in self.tree.pending_children(&parent) {
                let Some(block) = self.tree.get_any(&child).cloned() else {
                    continue;
                };
                let certified = self.tree.is_certified(&child);
                match self.connect_check(&block, true) {
                    Ok(()) => {}
                    // A certified block failing a check of local state or
                    // configuration: the quorum that certified it decides.
                    Err(reason) if certified && !reason.chain_determined() => {
                        self.local_check_overrides += 1;
                    }
                    Err(reason) if certified => {
                        self.halt(block, reason);
                        return;
                    }
                    Err(_) => {
                        self.tree.remove_pending_subtree(&child);
                        continue;
                    }
                }
                self.tree.connect(&child);
                queue.push_back(child);
                connected.push(block);
            }
        }
        if connected.is_empty() {
            return;
        }
        connected.sort_by_key(|b| (b.parent_qc.round, b.round));
        let ids: Vec<Hash> = connected.iter().map(Block::id).collect();
        for block in &connected {
            let _ = self.process_qc(&block.parent_qc, out);
            if self.epoch_closed(out) {
                out.push(Command::Connected(ids));
                return;
            }
        }
        let high_qc = self.high_qc.clone();
        let _ = self.process_qc(&high_qc, out);
        out.push(Command::Connected(ids));
        if !self.epoch_closed(out) {
            let round = self.round;
            self.propose_in_round(round, out);
        }
    }

    /// Whether `out` commits this epoch's reconfiguration.
    fn epoch_closed(&self, out: &[Command]) -> bool {
        out.iter().any(
            |c| matches!(c, Command::Commit(cb) if cb.two_chain && cb.block.reconfig.is_some()),
        )
    }

    /// The checks a block passes against its connected parent before it
    /// connects: epoch, round, header, author schedule, reconfiguration
    /// authorization, and (when asked) the parent certificate. Most are a
    /// function of the chain and the genesis constants alone; the author
    /// schedule (leader mode) and part of the reconfiguration authorization
    /// (execution handover, jailed set, consumed evidence) depend on local
    /// state or host configuration, and their failures say so
    /// ([`ConnectFault::chain_determined`]).
    pub(crate) fn connect_check(
        &mut self,
        block: &Block,
        verify_parent_qc: bool,
    ) -> Result<(), ConnectFault> {
        if block.epoch != self.epoch {
            return Err(ConnectFault::Epoch);
        }
        if block.round <= block.parent_qc.round {
            return Err(ConnectFault::Round);
        }
        if verify_parent_qc && !self.qc_or_genesis_verified(&block.parent_qc) {
            return Err(ConnectFault::ParentCertificate);
        }
        let Some(parent) = self.parent_anchor(block) else {
            return Err(ConnectFault::ParentCertificate);
        };
        validate_block_header_v2(block, parent, None).map_err(ConnectFault::Header)?;
        if self.leader_after_parent(block.round, &block.parent_qc) != Some(block.author) {
            return Err(ConnectFault::Author);
        }
        self.reconfig_check(block)
    }

    /// Reconfiguration admissibility. Chain-determined: members' proofs of
    /// possession, operator or evidence authorization against the genesis
    /// operator set and this epoch's set, and an execution-shaped
    /// reconfiguration below a known handover height. Local state or
    /// configuration: an execution-shaped reconfiguration while the handover
    /// is unknown, an operator one past a known handover that is not the
    /// locked retry, returning members jailed until at most this epoch, and
    /// unconsumed evidence. The locked-transition and epoch-ending rules, and
    /// the rule that a validator votes only the execution set its own host
    /// staged, are vote rules and are not re-checked here.
    ///
    /// Under [`ReconfigAuthority::ExecutionDerived`](crate::ReconfigAuthority::ExecutionDerived),
    /// a chain constant, execution owns every height from genesis: an
    /// execution-shaped reconfiguration passes, and an operator, evidence or
    /// jail one is invalid on the chain's own terms (chain-determined).
    fn reconfig_check(&self, block: &Block) -> Result<(), ConnectFault> {
        let Some(rc) = &block.reconfig else {
            return Ok(());
        };
        if !azbft_crypto::aggregator::verify_vset_pops(&rc.next_set) {
            return Err(ConnectFault::Reconfig);
        }
        if !self.reconfig_authority.is_operator() {
            // Execution-derived: the handover is genesis, known to every node.
            return if crate::reconfig::is_execution_reconfig(rc) {
                Ok(())
            } else {
                Err(ConnectFault::Reconfig)
            };
        }
        if crate::reconfig::is_execution_reconfig(rc) {
            // Its admissibility is the handover height, which the host learns
            // from execution. Unknown, this core cannot tell; known, an
            // unsigned, evidence-free set below it is invalid on the chain's
            // own terms.
            return match self.execution_reconfig_from {
                Some(from) if block.height >= from => Ok(()),
                Some(_) => Err(ConnectFault::Reconfig),
                None => Err(ConnectFault::ReconfigLocalState),
            };
        }
        if !crate::evidence::verify_reconfig_authorized(
            &self.chain,
            &self.vset,
            rc,
            self.epoch,
            &self.operator_set,
        ) {
            return Err(ConnectFault::Reconfig);
        }
        // From a known handover the set is execution's; only the locked retry
        // of an operator transition certified before it keeps the operator
        // path (the vote rule in `reconfig_admissible`). Whether a transition
        // is locked is local state, so this is a local check.
        let locked_operator_retry =
            self.epoch_ending_round.is_some() && self.pending_reconfig.as_ref() == Some(rc);
        if !locked_operator_retry
            && self
                .execution_reconfig_from
                .is_some_and(|from| block.height >= from)
        {
            return Err(ConnectFault::ReconfigLocalState);
        }
        let consumed = rc.evidence.iter().any(|p| {
            let v = &p.vote_a.inner;
            self.consumed_evidence
                .contains(&(v.voter, v.epoch, v.round.0))
        });
        let returns_known = rc.next_set.members().iter().all(|m| {
            self.vset.contains(&m.node_id)
                || self
                    .jailed
                    .get(&m.node_id)
                    .is_some_and(|until| self.epoch >= *until)
        });
        if consumed || !returns_known {
            return Err(ConnectFault::ReconfigLocalState);
        }
        Ok(())
    }

    /// Certified blocks connected although a check of local state or
    /// configuration failed (see [`ConnectFault::chain_determined`]); a host
    /// may export it to spot a node whose local state lags the chain.
    pub fn local_check_overrides(&self) -> u64 {
        self.local_check_overrides
    }

    /// Stop: a certified block failed validation.
    pub(crate) fn halt(&mut self, block: Block, reason: ConnectFault) {
        let id = block.id();
        let certificate = if self.high_qc.block_id == id {
            Some(self.high_qc.clone())
        } else {
            self.tree.certificate_for(&id)
        };
        self.halted = Some(Box::new(SafetyHalt {
            block,
            certificate,
            reason,
        }));
    }

    /// The height of the committed root: the root block, or this epoch's
    /// chain anchor while nothing is committed.
    pub fn root_height(&self) -> u64 {
        self.tree
            .root()
            .map_or(self.chain_anchor.height, |b| b.height)
    }

    /// Up to `limit` (at most one fill page) held blocks from `target` down
    /// its parent chain, child first: what this core serves to a peer's fill.
    pub fn ancestor_page(&self, target: Hash, limit: usize) -> Vec<Block> {
        self.tree
            .ancestors(target, limit.min(usize::from(MAX_FILL_PAGE)))
    }

    /// Whether `id` is held, and whether it is connected.
    pub fn block_state(&self, id: &Hash) -> Option<crate::blocktree::BlockState> {
        self.tree.state(id)
    }

    /// Any held block, pending or connected.
    pub fn held_block(&self, id: &Hash) -> Option<&Block> {
        self.tree.get_any(id)
    }

    /// The block tree (read only).
    pub fn block_tree(&self) -> &crate::blocktree::BlockTree {
        &self.tree
    }

    /// The safety halt this core stopped on, if any.
    pub fn safety_halt(&self) -> Option<&SafetyHalt> {
        self.halted.as_deref()
    }

    /// Set the number of blocks above the committed root the fill path fetches
    /// before it hands over to committed synchronization (also the certified
    /// pending capacity).
    pub fn set_live_fill_limit(&mut self, limit: u64) {
        self.live_fill_limit = limit.max(1);
        let mut limits = self.tree.limits();
        limits.max_fill_blocks = usize::try_from(self.live_fill_limit).unwrap_or(usize::MAX);
        self.tree.set_limits(limits);
    }

    /// The live fill limit (see [`set_live_fill_limit`](Self::set_live_fill_limit)).
    pub fn live_fill_limit(&self) -> u64 {
        self.live_fill_limit
    }
}
