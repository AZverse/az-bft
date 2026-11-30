use azbft_types::{Block, Hash, NodeId, Round, Vote};

/// The two safety rules of 2-chain HotStuff/Jolteon. No IO. Only azbft-types.
#[derive(Clone, Debug)]
pub struct SafetyRules {
    pub last_voted_round: Round,
    pub preferred_round: Round,
}

impl Default for SafetyRules {
    /// Both rounds start at genesis (Round(0)). `azbft-types::Round` does not derive
    /// `Default`, so this is written by hand rather than derived.
    fn default() -> Self {
        Self {
            last_voted_round: Round(0),
            preferred_round: Round(0),
        }
    }
}

impl SafetyRules {
    /// Rule 1 (voting): vote iff round-monotone AND extends at least the locked round.
    pub fn make_vote(&mut self, b: &Block, voter: NodeId) -> Option<Vote> {
        self.make_vote_justified(b, voter, None)
    }

    /// Rule 1 with the timeout-certificate clause.
    ///
    /// `tc_high_qc_round` is `Some(h)` when `b` follows a verified timeout
    /// certificate for round `b.round - 1` whose signers' highest reported
    /// high-QC round is `h`, and `b.parent_qc.round >= h` was checked. Such a
    /// block is voted even when its parent is below the lock. Otherwise the
    /// parent must be at least the locked round.
    ///
    /// Safety. Let block `B` at round `k` be committed: `QC_k` certifies `B`
    /// and `QC_{k+1}` certifies its child `C` at round `k + 1`. Every honest
    /// voter of `C` processed `QC_k` before voting, so it holds a high QC of
    /// round at least `k` from then on (its persisted lock certificate carries
    /// it across a restart), and it reports that round, signed, in every later
    /// timeout. At least `f + 1` honest validators voted `C`. Any timeout
    /// certificate for a round above `k + 1` has `2f + 1` signers, so one of
    /// those honest voters signed it and its highest reported round is at least
    /// `k`; a block justified by it extends a QC of round at least `k`. A block
    /// at round `k + 2` or later justified by its parent instead (consecutive
    /// rounds) extends a QC of round at least `k + 1`. By induction over rounds,
    /// every QC above round `k + 1` certifies a descendant of `B`. Honest votes
    /// under this rule are a subset of those allowed by the two-chain rule of
    /// Jolteon (vote on a consecutive parent, or on a timeout certificate with
    /// the parent at least its highest reported round): the lock only removes
    /// votes for consecutive proposals. The remaining ingredients of that proof
    /// hold here: one vote per round (`last_voted_round`), no vote in a round
    /// after timing out in it (`mark_timeout`), and authenticated reported
    /// rounds (each timeout signature covers its signer's high-QC round).
    ///
    /// Liveness. Without the clause, a validator that learns a certificate for
    /// round `r` only after the others timed out of `r` would refuse the
    /// round `r + 1` proposal extending round `r - 1`, although the timeout
    /// certificate shows no honest signer had seen round `r` certified.
    pub fn make_vote_justified(
        &mut self,
        b: &Block,
        voter: NodeId,
        tc_high_qc_round: Option<Round>,
    ) -> Option<Vote> {
        if b.round <= self.last_voted_round {
            return None;
        } // ① monotone
        let tc_justified = tc_high_qc_round.is_some_and(|h| b.parent_qc.round >= h);
        if b.parent_qc.round < self.preferred_round && !tc_justified {
            return None;
        } // ② lock, or a timeout certificate the parent reaches
        self.last_voted_round = b.round;
        Some(Vote {
            epoch: b.epoch,
            block_id: b.id(),
            round: b.round,
            voter,
        })
    }

    /// A timeout is a promise not to vote in that round afterwards. Advancing
    /// the same durable watermark used by votes prevents one validator from
    /// contributing to both a timeout certificate and a conflicting QC.
    pub fn mark_timeout(&mut self, round: Round) {
        self.last_voted_round = self.last_voted_round.max(round);
    }

    /// Raise the lock to the round of a verified QC.
    ///
    /// The lock is the highest certified round this validator has seen. With
    /// the two-chain commit rule, a block committed by consecutive QCs at
    /// rounds `k` and `k + 1` has every honest voter of round `k + 1` holding
    /// `QC_k`, so locking on the certified round (and persisting it) keeps those
    /// voters from certifying a conflicting block, including after a restart
    /// that loses the in-memory high QC.
    pub fn observe_qc_round(&mut self, qc_round: Round) {
        if qc_round > self.preferred_round {
            self.preferred_round = qc_round;
        }
    }

    /// 2-chain commit rule: QC(b) with b.parent in the immediately-preceding round commits b's parent.
    pub fn commit_target(&self, b: &Block) -> Option<Hash> {
        if b.parent_qc.round.0 + 1 == b.round.0 {
            Some(b.parent_qc.block_id)
        } else {
            None
        }
    }

    /// Rule 2: on a verified QC at `qc_round` certifying `b`, raise the lock and
    /// return the commit target (if any).
    pub fn update_on_qc(&mut self, qc_round: Round, b: &Block) -> Option<Hash> {
        self.observe_qc_round(qc_round);
        self.commit_target(b)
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
    fn votes_then_monotone_blocks() {
        let mut s = SafetyRules::default();
        assert!(s.make_vote(&block(1, 0), v()).is_some());
        assert!(
            s.make_vote(&block(1, 0), v()).is_none(),
            "no double vote same round"
        );
        assert!(
            s.make_vote(&block(0, 0), v()).is_none(),
            "no vote lower round"
        );
        assert!(s.make_vote(&block(2, 1), v()).is_some());
    }
    #[test]
    fn vote_carries_voter_and_block_id() {
        let mut s = SafetyRules::default();
        let b = block(1, 0);
        let vote = s.make_vote(&b, v()).unwrap();
        assert_eq!(vote.voter, v());
        assert_eq!(vote.block_id, b.id());
        assert_eq!(vote.round, Round(1));
    }
    #[test]
    fn lock_rule_blocks_old_extension() {
        let mut s = SafetyRules::default();
        s.observe_qc_round(Round(5)); // raise preferred_round to 5
        assert!(
            s.make_vote(&block(7, 4), v()).is_none(),
            "parent_qc.round 4 < preferred 5 -> no vote"
        );
        assert!(
            s.make_vote(&block(7, 5), v()).is_some(),
            "parent_qc.round 5 >= preferred 5 -> vote"
        );
    }
    #[test]
    fn two_chain_commit_rule() {
        let s = SafetyRules::default();
        let consecutive = block(6, 5); // r=6, parent round=5 (consecutive)
        assert_eq!(
            s.commit_target(&consecutive),
            Some(consecutive.parent_qc.block_id)
        );
        let gap = block(6, 4); // r=6, parent round=4 (gap) -> no commit
        assert_eq!(s.commit_target(&gap), None);
    }
    #[test]
    fn update_on_qc_raises_lock_and_returns_commit() {
        let mut s = SafetyRules::default();
        let b = block(6, 5);
        let committed = s.update_on_qc(Round(6), &b);
        assert_eq!(s.preferred_round, Round(6)); // lock raised to the certified round
        assert_eq!(committed, Some(b.parent_qc.block_id));
    }

    proptest::proptest! {
        #[test]
        fn last_voted_round_never_decreases(rounds in proptest::collection::vec(0u64..50, 1..40)) {
            let mut s = SafetyRules::default();
            for r in rounds {
                let before = s.last_voted_round;
                let _ = s.make_vote(&block(r, r.saturating_sub(1)), v());
                proptest::prop_assert!(s.last_voted_round >= before);
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn preferred_round_monotone_and_commit_only_consecutive(
            pairs in proptest::collection::vec((1u64..50, 0u64..50), 1..40)
        ) {
            let mut s = SafetyRules::default();
            for (r, pr) in pairs {
                if pr >= r { continue; }
                let before = s.preferred_round;
                let b = block(r, pr);
                let committed = s.update_on_qc(b.round, &b);
                proptest::prop_assert!(s.preferred_round >= before);        // lock monotone
                proptest::prop_assert_eq!(committed.is_some(), pr + 1 == r); // commit only consecutive
            }
        }
    }
}
