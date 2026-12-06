//! The leader's side of a round and the no-endorsement exchange.
//!
//! After a timeout certificate for `r - 1`, the leader of `r` (the leader
//! after the certificate's high-extension QC, in every branch) decides once per
//! round, re-evaluating as certificates and blocks arrive:
//!
//! 1. the certificate's highest extension is a QC: propose a fresh block on
//!    it, justified by the certificate as a [`NoTipCert`];
//! 2. it is a tip and this leader holds an NEC for `r`: propose a fresh block
//!    on the tip's parent QC, justified by the NEC;
//! 3. it is a tip this leader can re-propose (parent known, header valid,
//!    within the future bound of its clock, author schedule, reconfiguration
//!    and epoch gate): re-propose it unchanged;
//! 4. otherwise: ask for no-endorsements with a [`RoundRecovery`], once, and
//!    wait for an NEC or the tip's parent.
//!
//! A validator answers a [`RoundRecovery`] with a no-endorsement unless it
//! voted for the tip (its persisted high tip), and then may vote in that round
//! only for a proposal following a certificate that names the same tip.

use crate::command::{Command, ProposalBuildContext};
use crate::event::LogicalTime;
use crate::state::{CollectedSig, ConsensusCore};
use azbft_crypto::aggregator::aggregate;
use azbft_crypto::bls::BlsSignature;
use azbft_crypto::domain::Domain;
use azbft_types::*;

impl ConsensusCore {
    /// Freeze the signed header fields and exact parent token before an
    /// execution adapter is asked to prepare transaction bytes.
    pub fn proposal_build_context(
        &self,
        round: Round,
        parent: &QuorumCert,
        now: LogicalTime,
    ) -> Option<ProposalBuildContext> {
        if round != self.round
            || self.leader_after_parent(round, parent) != Some(self.me)
            || parent != &self.round_parent(round)
        {
            return None;
        }
        let parent_anchor = if parent.round.0 == 0 {
            self.chain_anchor
        } else {
            ChainAnchorV2::from_block(self.tree.get(&parent.block_id)?)
        };
        let next_anchor = parent_anchor.next_for_proposal(now).ok()?;
        Some(ProposalBuildContext {
            epoch: self.epoch,
            round,
            parent: parent.clone(),
            height: next_anchor.height,
            timestamp_ms: next_anchor.timestamp_ms,
            proposer: self.me,
        })
    }

    /// The certificate justifying a fresh block of `round` on `parent`, and the
    /// TC to attach: none for the round after `parent`; a no-tip certificate
    /// when the round's TC reports `parent` as its highest QC; this leader's
    /// NEC when the TC reports a tip on `parent`. `None` when this leader may
    /// not propose a fresh block on `parent` in `round`.
    #[allow(clippy::type_complexity)]
    fn fresh_justification(
        &self,
        round: Round,
        parent: &QuorumCert,
    ) -> Option<(Option<FreshCert>, Option<TimeoutCert>)> {
        if parent.round.0.checked_add(1) == Some(round.0) {
            return Some((None, None));
        }
        let tc = self.round_tc(round)?;
        if tc.high_qc().round != parent.round || tc.high_qc().block_id != parent.block_id {
            return None;
        }
        let fresh = match &tc.high_extend {
            HighExtend::Qc(_) => FreshCert::NoTip(tc.to_no_tip()?),
            HighExtend::Tip(_) => {
                let nec = self.nec.as_ref()?;
                if nec.msg.round != round || nec.msg.tip_qc_round != parent.round {
                    return None;
                }
                FreshCert::Nec(nec.clone())
            }
        };
        Some((Some(fresh), Some(tc.clone())))
    }

    /// Payload-ready path (run by the round leader after it asked for a
    /// payload): re-check the frozen parent token, build the exact prepared
    /// header, sign it as a tip, attach the justification, sign, and broadcast
    /// the proposal.
    pub(crate) fn on_payload_ready(
        &mut self,
        context: ProposalBuildContext,
        payload: Vec<u8>,
        now: LogicalTime,
    ) -> Vec<Command> {
        let mut out = Vec::new();
        // An async Prepare result is stale as soon as epoch, round, leader or
        // the round's parent changes. It must never attach to newer state.
        if context.epoch != self.epoch
            || context.round != self.round
            || self.leader_after_parent(context.round, &context.parent) != Some(self.me)
            || context.proposer != self.me
            || context.parent != self.round_parent(context.round)
            || !self.safety.may_propose(context.round)
        {
            return out;
        }
        let Some((fresh, last_round_tc)) = self.fresh_justification(context.round, &context.parent)
        else {
            return out;
        };
        let parent_anchor = if context.parent.round.0 == 0 {
            self.chain_anchor
        } else {
            let Some(parent) = self.tree.get(&context.parent.block_id) else {
                return out;
            };
            ChainAnchorV2::from_block(parent)
        };
        // From the execution handover an operator request staged earlier can
        // no longer be voted. Drop it unless it is already certified.
        if self.epoch_ending_round.is_none()
            && self.execution_owns(context.height)
            && self
                .pending_reconfig
                .as_ref()
                .is_some_and(|rc| !crate::reconfig::is_execution_reconfig(rc))
        {
            self.pending_reconfig = None;
        }
        let block = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: context.height,
            timestamp_ms: context.timestamp_ms,
            epoch: self.epoch,
            round: context.round,
            parent_qc: context.parent.clone(),
            payload_hash: blake3_id(&payload),
            author: self.me,
            // Before certification this carries a staged request. Afterwards
            // it carries the immutable, certified request again so a timeout
            // cannot permanently close the only adjacent-child window.
            reconfig: self.pending_reconfig.clone(),
        };
        if validate_block_header_v2(&block, parent_anchor, Some(now)).is_err() {
            return out;
        }
        let author_sig = self.signer.sign(
            Domain::Tip,
            &tip_signing_bytes(&self.chain, self.epoch, &block.id()),
        );
        let prop = Proposal::fresh(block, author_sig, fresh, last_round_tc);
        // Built from this node's verified parent QC and justification and
        // signed by it: remember the tip as verified, so the proposal's own
        // delivery does not check the signature again.
        self.remember_verified_tip(&prop.tip);
        self.broadcast_proposal(prop, &mut out);
        out
    }

    /// Sign and broadcast a proposal, recording the round as proposed.
    fn broadcast_proposal(&mut self, prop: Proposal, out: &mut Vec<Command>) {
        self.safety.mark_proposed(prop.round);
        let sig = self.signer.sign(
            Domain::Proposal,
            &proposal_signing_bytes(&self.chain, &prop),
        );
        out.push(Command::Broadcast(ConsensusMessage::Proposal(Signed {
            inner: prop,
            sig,
        })));
    }

    /// Whether `tip`'s parent is known, its header is valid against it, and its
    /// author is the leader of its round after that parent.
    pub(crate) fn tip_schedule_valid(&self, tip: &Tip) -> bool {
        let block = &tip.block;
        let Some(parent) = self.parent_anchor(block) else {
            return false;
        };
        validate_block_header_v2(block, parent, None).is_ok()
            && self.leader_after_parent(block.round, &block.parent_qc) == Some(block.author)
    }

    /// Whether this leader can re-propose `tip` in `round`: it holds the
    /// payload and would vote the re-proposal itself (known parent, valid
    /// header, within the future bound of its clock, author schedule,
    /// reconfiguration, epoch gate).
    fn can_repropose(&self, round: Round, tip: &Tip) -> bool {
        let block = &tip.block;
        block.epoch == self.epoch
            && block.round < round
            && self.available.contains(&block.id())
            && self.tip_schedule_valid(tip)
            && self.reproposal_on_time(block)
            && self.reconfig_admissible(block)
            && self.epoch_gate_allows(round, block)
    }

    /// Whether a re-proposal of `block` passes the voters' timestamp rule on
    /// this leader's clock. A tip stamped beyond the future bound (its author's
    /// clock was ahead) is refused by every voter whose clock agrees with the
    /// leader's, in this round and in every later one whose certificate still
    /// names it, until wall-clock time reaches it. Declining it sends the
    /// leader to the no-endorsement path, which proposes a fresh block once
    /// the validators that did not vote the tip answer. Without a clock (no
    /// transition handled yet) the rule is not applied.
    fn reproposal_on_time(&self, block: &Block) -> bool {
        let (Some(now), Some(parent)) = (self.clock_ms, self.parent_anchor(block)) else {
            return true;
        };
        validate_reproposed_block_header_v2(block, parent, now).is_ok()
    }

    /// The leader's decision for round `r` (see the module documentation).
    /// Idempotent: a payload is requested once per `(round, parent)`, a round
    /// is proposed in once, and a round recovery is sent once.
    pub(crate) fn propose_in_round(&mut self, r: Round, out: &mut Vec<Command>) {
        if r != self.round || !self.safety.may_propose(r) {
            return;
        }
        let parent = self.round_parent(r);
        if self.leader_after_parent(r, &parent) != Some(self.me) {
            return;
        }
        let tip = match self.round_tc(r) {
            None if parent.round.0.checked_add(1) != Some(r.0) => return,
            None => None,
            Some(tc) => tc.high_tip().cloned(),
        };
        let fresh_ok = self.fresh_justification(r, &parent).is_some();
        if fresh_ok {
            // A fresh block needs its parent connected (T2); the fill path
            // fetches it and the connect cascade re-enters here.
            if parent.round.0 != 0 && !self.tree.is_connected(&parent.block_id) {
                return;
            }
            if self.payload_requested != Some((r, parent.block_id)) {
                self.payload_requested = Some((r, parent.block_id));
                out.push(Command::CreatePayload { round: r, parent });
            }
            return;
        }
        let Some(tip) = tip else {
            return;
        };
        let Some(tc) = self.round_tc(r).cloned() else {
            return;
        };
        if self.can_repropose(r, &tip) {
            let prop = Proposal {
                epoch: self.epoch,
                round: r,
                tip,
                last_round_tc: Some(Box::new(tc)),
            };
            self.broadcast_proposal(prop, out);
            return;
        }
        if self.last_recovery_round < r {
            self.last_recovery_round = r;
            let request = RoundRecovery {
                epoch: self.epoch,
                round: r,
                tc,
            };
            let sig = self.signer.sign(
                Domain::RoundRecovery,
                &round_recovery_signing_bytes(&self.chain, &request),
            );
            out.push(Command::Broadcast(ConsensusMessage::RoundRecovery(
                Signed {
                    inner: request,
                    sig,
                },
            )));
        }
    }

    /// Re-evaluate the leader's decision for the current round after blocks
    /// arrived, when this node leads a round justified by a TC that reports a
    /// tip and has not proposed yet.
    pub(crate) fn maybe_repropose(&mut self, out: &mut Vec<Command>) {
        let r = self.round;
        if self.round_tc(r).is_some_and(|tc| tc.high_tip().is_some()) && self.safety.may_propose(r)
        {
            self.propose_in_round(r, out);
        }
    }

    /// Round-recovery path: a leader asks for no-endorsements of the tip its
    /// TC reports. Verify it (signed by the leader after the tip's parent QC,
    /// with a valid TC for the round before), absorb the TC, and, unless this
    /// node's reported rank is the tip's rank, send the leader one
    /// no-endorsement for the round.
    ///
    /// The reported rank is that of the persisted high tip (the last tip this
    /// node voted for while above its high QC) or high QC. Equal to the tip's
    /// rank means this node voted for the tip, or for another tip of the same
    /// round on the same parent round: an equivocating leader's other block,
    /// or a block a member that did not lead the round signed (its schedule is
    /// checked only with its parent). Withholding the no-endorsement in the
    /// second case keeps such a tip from displacing the block this node voted
    /// for. A node whose rank moved past the tip's, or below it, did not vote
    /// for the tip as its highest vote: a TC naming the tip as highest was
    /// formed without its higher report, or the tip is above everything it
    /// voted, and its no-endorsement does not weaken the protection of a tip
    /// that `f + 1` correct validators hold as their highest vote. A tip of
    /// this node's rank that it would now refuse at this round (the
    /// epoch-ending gate) is no-endorsed too, so a certified reconfiguration's
    /// timed-out child cannot stall the epoch.
    pub(crate) fn on_round_recovery(&mut self, srr: Signed<RoundRecovery>) -> Vec<Command> {
        let mut out = Vec::new();
        let request = srr.inner;
        let tc = &request.tc;
        if request.epoch != self.epoch
            || tc.epoch != self.epoch
            || tc.round.0.checked_add(1) != Some(request.round.0)
            || request.round < self.round
        {
            return out;
        }
        let Some(tip) = tc.high_tip().cloned() else {
            return out;
        };
        let Some(leader) = self.leader_after_parent(request.round, &tip.block.parent_qc) else {
            return out;
        };
        let Some(pk) = self.vset.pubkey_of(&leader).map(|p| p.to_vec()) else {
            return out;
        };
        if !azbft_crypto::keypair::verify(
            Domain::RoundRecovery,
            &round_recovery_signing_bytes(&self.chain, &request),
            &srr.sig,
            &pk,
        ) {
            return out;
        }
        if !self.tc_verified(tc) {
            return out;
        }
        self.admit_tip(&tip, &mut out);
        self.process_tc(tc, &mut out);
        if self.round != request.round {
            return out;
        }
        if self.local_rank() == tip.rank() && self.epoch_gate_allows(request.round, &tip.block) {
            return out;
        }
        if !self.safety.may_no_endorse(request.round) {
            return out;
        }
        self.safety.mark_no_endorse(request.round, tip.id());
        let msg = NoEndorsement {
            epoch: self.epoch,
            round: request.round,
            tip_qc_round: tip.block.parent_qc.round,
        };
        let sig = self.signer.sign_bls(
            Domain::NoEndorsement,
            &no_endorsement_digest(&self.chain, &msg).0,
        );
        out.push(Command::Send(
            leader,
            ConsensusMessage::NoEndorsement(Signed {
                inner: NoEndorsementVote {
                    msg,
                    sender: self.me,
                },
                sig,
            }),
        ));
        out
    }

    /// No-endorsement path (run by the leader of the current round while its
    /// TC reports a tip): collect no-endorsements of exactly that tip's
    /// statement, verify them optimistically like votes, and at quorum form
    /// the NEC and propose a fresh block on the tip's parent QC.
    pub(crate) fn on_no_endorsement(&mut self, sne: Signed<NoEndorsementVote>) -> Vec<Command> {
        let mut out = Vec::new();
        let ne = sne.inner;
        let msg = ne.msg;
        let r = self.round;
        if msg.epoch != self.epoch || msg.round != r || self.nec.is_some() {
            return out;
        }
        let Some(tip_qc) = self
            .round_tc(r)
            .and_then(|tc| tc.high_tip())
            .map(|tip| tip.block.parent_qc.clone())
        else {
            return out;
        };
        if msg.tip_qc_round != tip_qc.round || self.leader_after_parent(r, &tip_qc) != Some(self.me)
        {
            return out;
        }
        if self.bls_key_of(&ne.sender).is_none() || BlsSignature::from_bytes(&sne.sig).is_none() {
            return out;
        }
        let key = (r, msg);
        let mut entries = self.no_endorsements.remove(&key).unwrap_or_default();
        if !entries.iter().any(|e| e.signer == ne.sender) {
            entries.push(CollectedSig {
                signer: ne.sender,
                sig: sne.sig,
                verified: false,
            });
        }
        let digest = no_endorsement_digest(&self.chain, &msg);
        let quorum = self.vset.quorum();
        if self.stake_of_entries(entries.iter().map(|e| &e.signer)) >= quorum {
            self.settle_same_message(Domain::NoEndorsement, &digest, &mut entries);
        }
        let verified: Vec<(NodeId, Vec<u8>)> = entries
            .iter()
            .filter(|e| e.verified)
            .map(|e| (e.signer, e.sig.clone()))
            .collect();
        if self.stake_of_entries(verified.iter().map(|(id, _)| id)) >= quorum {
            if let Some(agg) = aggregate(&self.vset, &verified) {
                self.nec = Some(NoEndorsementCert { msg, agg });
                self.no_endorsements.insert(key, entries);
                self.propose_in_round(r, &mut out);
                return out;
            }
        }
        self.no_endorsements.insert(key, entries);
        out
    }
}
