use azbft_types::{Block, Hash, NodeId, Round, Vote};
use borsh::{BorshDeserialize, BorshSerialize};

/// A no-endorsement this validator sent: in `round` it declared that it did
/// not vote for the tip `tip_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NoEndorseMark {
    pub round: Round,
    pub tip_id: Hash,
}

/// The per-validator voting watermarks of the tail-fork-resistant two-chain
/// protocol (MonadBFT's rule set). No IO. Only azbft-types.
///
/// There is no lock gating votes: safety rests on proposal validity (a
/// proposal after a timeout certificate must re-propose, or extend, the
/// certificate's highest reported extension) and on validators reporting their
/// last voted tip and highest QC, signed, in every timeout. See the protocol
/// specification for the argument. `preferred_round` is kept only as a
/// monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyRules {
    /// The highest round this validator voted in, timed out, or cast a tip
    /// vote in. One vote per round.
    pub last_voted_round: Round,
    /// The highest round this validator proposed (or re-proposed) in. One
    /// proposal per round, across restarts.
    pub last_proposed_round: Round,
    /// The last no-endorsement this validator sent.
    pub no_endorse: Option<NoEndorseMark>,
    /// Monitor only, never a vote gate: the two-chain lock, the parent-QC
    /// round of the highest-certified block this validator has seen. Under the
    /// rule set it is implied in the common case; a vote below it is counted by
    /// the core (see `ConsensusCore::votes_below_lock`).
    pub preferred_round: Round,
}

impl Default for SafetyRules {
    /// All watermarks start at genesis (Round(0)). `azbft-types::Round` does not
    /// derive `Default`, so this is written by hand rather than derived.
    fn default() -> Self {
        Self {
            last_voted_round: Round(0),
            last_proposed_round: Round(0),
            no_endorse: None,
            preferred_round: Round(0),
        }
    }
}

impl SafetyRules {
    /// Whether a vote in `round` is allowed: the round is above every round
    /// this validator voted, timed out or cast a tip vote in (V1), and, if this
    /// validator sent a no-endorsement in `round`, the proposal follows a
    /// timeout certificate naming that same tip (V2: no NEC and QC in one round
    /// for different tips). `tc_tip` is the id of the tip the proposal's
    /// timeout certificate names as its highest extension, if any.
    pub fn may_vote(&self, round: Round, tc_tip: Option<Hash>) -> bool {
        if round <= self.last_voted_round {
            return false;
        }
        match self.no_endorse {
            // A no-endorsement is sent from its round, so a later one also
            // closes every earlier round.
            Some(mark) if mark.round > round => false,
            Some(mark) if mark.round == round => tc_tip == Some(mark.tip_id),
            _ => true,
        }
    }

    /// Vote for `b` in `round` (the proposal round) if [`may_vote`](Self::may_vote)
    /// allows it, advancing `last_voted_round`.
    pub fn make_vote(
        &mut self,
        round: Round,
        b: &Block,
        tc_tip: Option<Hash>,
        voter: NodeId,
    ) -> Option<Vote> {
        if !self.may_vote(round, tc_tip) {
            return None;
        }
        self.last_voted_round = round;
        Some(Vote {
            epoch: b.epoch,
            block_id: b.id(),
            round,
            voter,
        })
    }

    /// A timeout is a promise not to vote in that round afterwards. Advancing
    /// the same durable watermark used by votes prevents one validator from
    /// contributing to both a timeout certificate and a conflicting QC.
    pub fn mark_timeout(&mut self, round: Round) {
        self.last_voted_round = self.last_voted_round.max(round);
    }

    /// Whether a timeout for `round` may carry a vote for the tip `tip` (the
    /// block this validator last voted for) at `round`. Call before
    /// [`mark_timeout`](Self::mark_timeout) for that round.
    ///
    /// The tip vote is this validator's one vote of `round`: either it did not
    /// vote in `round` (and did not send a no-endorsement in it), or the vote it
    /// cast in `round` was for this same tip (a fresh tip of `round`, or a
    /// re-proposal of it, which leaves it as the tip).
    pub fn may_tip_vote(&self, round: Round, tip: &Block, voted_this_round: bool) -> bool {
        if voted_this_round {
            return true;
        }
        if round <= self.last_voted_round {
            return false;
        }
        match self.no_endorse {
            Some(mark) if mark.round >= round => tip.round == round,
            _ => true,
        }
    }

    /// Whether a no-endorsement may be sent in `round`: not after voting,
    /// timing out, or sending a no-endorsement in it.
    pub fn may_no_endorse(&self, round: Round) -> bool {
        round > self.last_voted_round && self.no_endorse.is_none_or(|mark| round > mark.round)
    }

    /// Record a no-endorsement of `tip_id` in `round`.
    pub fn mark_no_endorse(&mut self, round: Round, tip_id: Hash) {
        self.no_endorse = Some(NoEndorseMark { round, tip_id });
    }

    /// Whether this validator may propose in `round`: not after proposing in
    /// it, and not after voting or timing out in it.
    pub fn may_propose(&self, round: Round) -> bool {
        round > self.last_proposed_round && round > self.last_voted_round
    }

    /// Record a proposal in `round`.
    pub fn mark_proposed(&mut self, round: Round) {
        self.last_proposed_round = self.last_proposed_round.max(round);
    }

    /// Raise the monitored two-chain lock for a verified QC certifying `b`.
    pub fn observe_certified(&mut self, b: &Block) {
        self.preferred_round = self.preferred_round.max(b.parent_qc.round);
    }

    /// Whether a vote for `b` would be below the monitored lock.
    pub fn is_below_lock(&self, b: &Block) -> bool {
        b.parent_qc.round < self.preferred_round
    }

    /// Two-chain commit rule on QC rounds: a QC of round `qc_round` certifying
    /// `b` commits `b`'s parent iff `qc_round == b.parent_qc.round + 1`.
    ///
    /// The two certificates are then in consecutive rounds. `b` is necessarily
    /// a fresh block of `qc_round` (`qc_round >= b.round > b.parent_qc.round`);
    /// the committed parent may have been re-proposed.
    pub fn commit_target(qc_round: Round, b: &Block) -> Option<Hash> {
        if b.parent_qc.round.0.checked_add(1) == Some(qc_round.0) {
            Some(b.parent_qc.block_id)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azbft_types::*;
    fn block(round: u64, parent_round: u64) -> Block {
        Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 0,
            round: Round(round),
            parent_qc: QuorumCert {
                block_id: Hash([round as u8; 32]),
                round: Round(parent_round),
                agg: BlsAgg::empty(),
            },
            payload_hash: Hash::default(),
            author: NodeId::default(),
            reconfig: None,
        }
    }
    fn v() -> NodeId {
        NodeId([7u8; 20])
    }
    #[test]
    fn votes_then_monotone_rounds() {
        let mut s = SafetyRules::default();
        assert!(s.make_vote(Round(1), &block(1, 0), None, v()).is_some());
        assert!(
            s.make_vote(Round(1), &block(1, 0), None, v()).is_none(),
            "no double vote same round"
        );
        assert!(
            s.make_vote(Round(0), &block(0, 0), None, v()).is_none(),
            "no vote lower round"
        );
        assert!(s.make_vote(Round(2), &block(2, 1), None, v()).is_some());
    }
    #[test]
    fn vote_carries_voter_block_id_and_the_proposal_round() {
        let mut s = SafetyRules::default();
        let b = block(1, 0);
        // A re-proposal: block round 1 voted in round 3.
        let vote = s.make_vote(Round(3), &b, None, v()).unwrap();
        assert_eq!(vote.voter, v());
        assert_eq!(vote.block_id, b.id());
        assert_eq!(vote.round, Round(3));
        assert_eq!(s.last_voted_round, Round(3));
    }
    #[test]
    fn the_lock_is_a_monitor_not_a_vote_gate() {
        let mut s = SafetyRules::default();
        s.observe_certified(&block(6, 5));
        assert_eq!(s.preferred_round, Round(5));
        assert!(s.is_below_lock(&block(7, 4)));
        assert!(
            s.make_vote(Round(7), &block(7, 4), None, v()).is_some(),
            "a vote below the monitored lock is not refused"
        );
        assert!(!s.is_below_lock(&block(8, 5)));
    }
    #[test]
    fn after_a_no_endorsement_only_that_tips_proposals_are_voted() {
        let mut s = SafetyRules::default();
        let tip = Hash([1; 32]);
        assert!(s.may_no_endorse(Round(5)));
        s.mark_no_endorse(Round(5), tip);
        assert!(!s.may_no_endorse(Round(5)), "one no-endorsement per round");
        assert!(!s.may_vote(Round(5), None));
        assert!(!s.may_vote(Round(5), Some(Hash([2; 32]))));
        assert!(s.may_vote(Round(5), Some(tip)));
        assert!(s.may_vote(Round(6), None), "the mark binds its round only");
        assert!(!s.may_vote(Round(4), Some(tip)), "nor any earlier round");
        assert!(s
            .make_vote(Round(5), &block(5, 3), Some(tip), v())
            .is_some());
        assert!(!s.may_no_endorse(Round(5)));
        assert!(!s.may_no_endorse(Round(4)));
        assert!(s.may_no_endorse(Round(6)));
    }
    #[test]
    fn no_no_endorsement_after_a_vote_or_timeout_in_the_round() {
        let mut s = SafetyRules::default();
        s.mark_timeout(Round(4));
        assert!(!s.may_no_endorse(Round(4)));
        assert!(s.may_no_endorse(Round(5)));
        let _ = s.make_vote(Round(5), &block(5, 4), None, v());
        assert!(!s.may_no_endorse(Round(5)));
    }
    #[test]
    fn a_tip_vote_is_the_one_vote_of_its_round() {
        let mut s = SafetyRules::default();
        let old_tip = block(3, 2);
        // Not voted in round 5: the tip vote is the round's vote.
        assert!(s.may_tip_vote(Round(5), &old_tip, false));
        // Voted in round 5 for the tip itself.
        let fresh = block(5, 4);
        let _ = s.make_vote(Round(5), &fresh, None, v());
        assert!(s.may_tip_vote(Round(5), &fresh, true));
        // Voted in round 5, but this is not that vote's tip: refused.
        assert!(!s.may_tip_vote(Round(5), &old_tip, false));
        // After a no-endorsement in round 6, only a tip of round 6 itself.
        s.mark_no_endorse(Round(6), Hash([9; 32]));
        assert!(!s.may_tip_vote(Round(6), &old_tip, false));
        assert!(s.may_tip_vote(Round(6), &block(6, 5), false));
        assert!(s.may_tip_vote(Round(7), &old_tip, false));
    }
    #[test]
    fn one_proposal_per_round_and_none_after_voting_in_it() {
        let mut s = SafetyRules::default();
        assert!(s.may_propose(Round(1)));
        s.mark_proposed(Round(1));
        assert!(!s.may_propose(Round(1)));
        s.mark_timeout(Round(2));
        assert!(!s.may_propose(Round(2)));
        assert!(s.may_propose(Round(3)));
    }
    #[test]
    fn two_chain_commit_rule_on_qc_rounds() {
        let consecutive = block(6, 5);
        assert_eq!(
            SafetyRules::commit_target(Round(6), &consecutive),
            Some(consecutive.parent_qc.block_id)
        );
        let gap = block(6, 4);
        assert_eq!(SafetyRules::commit_target(Round(6), &gap), None);
        // A re-proposed block certified in a later round commits nothing,
        // because the two QCs are not in consecutive rounds.
        assert_eq!(SafetyRules::commit_target(Round(7), &consecutive), None);
    }

    proptest::proptest! {
        #[test]
        fn last_voted_round_never_decreases(
            ops in proptest::collection::vec((0u8..4, 0u64..50), 1..60)
        ) {
            let mut s = SafetyRules::default();
            for (op, r) in ops {
                let before = s.last_voted_round;
                match op {
                    0 => { let _ = s.make_vote(Round(r), &block(r, r.saturating_sub(1)), None, v()); }
                    1 => s.mark_timeout(Round(r)),
                    2 => if s.may_no_endorse(Round(r)) { s.mark_no_endorse(Round(r), Hash([1; 32])) },
                    _ => s.observe_certified(&block(r, r.saturating_sub(1))),
                }
                proptest::prop_assert!(s.last_voted_round >= before);
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn at_most_one_vote_or_no_endorsement_per_round(
            ops in proptest::collection::vec((0u8..3, 1u64..12, 0u8..3), 1..60)
        ) {
            // Per round: votes cast, and whether a no-endorsement was sent.
            let mut votes = std::collections::BTreeMap::<u64, Vec<u8>>::new();
            let mut nes = std::collections::BTreeMap::<u64, u8>::new();
            let mut s = SafetyRules::default();
            for (op, r, tip) in ops {
                let tip_id = Hash([tip; 32]);
                match op {
                    0 => {
                        if s.make_vote(Round(r), &block(r, r - 1), Some(tip_id), v()).is_some() {
                            votes.entry(r).or_default().push(tip);
                        }
                    }
                    1 => s.mark_timeout(Round(r)),
                    _ => if s.may_no_endorse(Round(r)) {
                        s.mark_no_endorse(Round(r), tip_id);
                        nes.insert(r, tip);
                    },
                }
            }
            for (r, cast) in &votes {
                proptest::prop_assert!(cast.len() <= 1, "two votes in round {}", r);
                if let Some(ne_tip) = nes.get(r) {
                    proptest::prop_assert_eq!(cast[0], *ne_tip, "vote and NE for different tips in {}", r);
                }
            }
        }
    }
}
