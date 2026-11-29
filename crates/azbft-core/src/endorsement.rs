//! Bounded local commitments, not a signed negative attestation or a certificate.
use azbft_types::{Hash, NodeId, Round};

pub const MAX_ENDORSEMENTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndorsementContext {
    pub genesis: Hash,
    pub roster: Hash,
    pub voter: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndorsementWindow {
    context: EndorsementContext,
    votes: Vec<(Round, Hash)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteKnowledge {
    Endorsed(Hash),
    /// Includes timeout-only, evicted, not yet observed and legacy slots.
    Unknown,
}

impl EndorsementWindow {
    /// Only strictly ordered, nonzero signing views up to the durable fence.
    pub fn from_records(
        context: EndorsementContext,
        votes: Vec<(Round, Hash)>,
        fence: Round,
    ) -> Option<Self> {
        if votes.is_empty()
            || votes.len() > MAX_ENDORSEMENTS
            || votes[0].0 == Round(0)
            || votes.last()?.0 > fence
            || votes.windows(2).any(|p| p[0].0 >= p[1].0)
        {
            return None;
        }
        Some(Self { context, votes })
    }

    pub fn records(&self) -> &[(Round, Hash)] {
        &self.votes
    }

    pub fn context(&self) -> EndorsementContext {
        self.context
    }

    pub(crate) fn record(
        slot: &mut Option<Self>,
        context: EndorsementContext,
        round: Round,
        id: Hash,
    ) {
        let window = slot.get_or_insert_with(|| Self {
            context,
            votes: Vec::new(),
        });
        debug_assert_eq!(window.context, context);
        debug_assert!(window.votes.last().is_none_or(|(r, _)| *r < round));
        if window.votes.len() == MAX_ENDORSEMENTS {
            window.votes.remove(0);
        }
        window.votes.push((round, id));
    }

    pub fn at(&self, round: Round) -> VoteKnowledge {
        self.votes
            .binary_search_by_key(&round, |(r, _)| *r)
            .map_or(VoteKnowledge::Unknown, |i| {
                VoteKnowledge::Endorsed(self.votes[i].1)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_endorsement_evicts_oldest_positive_without_claiming_absence() {
        let context = EndorsementContext {
            genesis: Hash([1; 32]),
            roster: Hash([2; 32]),
            voter: NodeId([3; 20]),
        };
        let mut slot = None;
        for i in 1..=(MAX_ENDORSEMENTS as u64 + 2) {
            EndorsementWindow::record(&mut slot, context, Round(2 * i), Hash([i as u8; 32]));
        }
        let w = slot.unwrap();
        assert_eq!(w.records().len(), MAX_ENDORSEMENTS);
        assert_eq!(w.at(Round(4)), VoteKnowledge::Unknown);
        assert_eq!(w.at(Round(5)), VoteKnowledge::Unknown);
        assert_eq!(w.at(Round(6)), VoteKnowledge::Endorsed(Hash([3; 32])));
        for views in [
            vec![],
            vec![0],
            vec![2, 2],
            vec![4, 2],
            vec![5],
            vec![1; MAX_ENDORSEMENTS + 1],
        ] {
            assert!(EndorsementWindow::from_records(
                context,
                views
                    .into_iter()
                    .map(|r| (Round(r), Hash::default()))
                    .collect(),
                Round(4)
            )
            .is_none());
        }
    }
}
