/// Deterministic fault injected before a devnet run starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DevnetFault {
    /// Run all validators normally.
    #[default]
    None,
    /// Keep the round-one leader offline so the remaining quorum must change view.
    UnavailableInitialLeader,
    /// Keep the listed validator indices offline for the whole run.
    UnavailableValidators(Vec<usize>),
    /// The listed validators are faulty leaders that collect votes and keep
    /// the certificate to themselves: they send nothing but their own votes,
    /// and a vote addressed to one of them is not delivered to anyone else.
    /// Every block whose next leader is one of them is left uncertified with
    /// all its votes cast.
    WithholdCertificates(Vec<usize>),
    /// Every `every`-th round's proposal is delivered only to its author and
    /// to the validators in `holders`. The validators in `endorse_anything`
    /// also answer every round-recovery request with a no-endorsement, whether
    /// or not they voted for the tip.
    PartitionedProposals {
        every: u64,
        holders: Vec<usize>,
        endorse_anything: Vec<usize>,
    },
    /// No proposal of a round in `rounds` reaches validator `node`. It learns
    /// the certified chain from later proposals and fetches the missed blocks
    /// through the fill path.
    DropProposalTo {
        node: usize,
        rounds: std::ops::Range<u64>,
    },
    /// No consensus message of a round in `rounds` reaches validator `node`
    /// or leaves it: a minority partition that heals afterwards.
    Isolated {
        node: usize,
        rounds: std::ops::Range<u64>,
    },
    /// Every `every`-th proposal misses `victim`; the `byzantine` members
    /// answer every proposal they see with `copies` blocks of their own on the
    /// same parent certificate, so the victim, which lacks that parent, holds
    /// them as pending blocks.
    PendingFlood {
        byzantine: Vec<usize>,
        victim: usize,
        every: u64,
        copies: usize,
    },
    /// Every `every`-th proposal misses `victim`; the `byzantine` members
    /// answer fill requests with unrequested, unlinked, oversized or empty
    /// pages.
    JunkAncestry {
        byzantine: Vec<usize>,
        victim: usize,
        every: u64,
    },
}

impl DevnetFault {
    /// Validators whose behaviour departs from the protocol.
    pub fn faulty(&self) -> Vec<usize> {
        match self {
            DevnetFault::WithholdCertificates(byzantine) => byzantine.clone(),
            DevnetFault::PartitionedProposals {
                endorse_anything, ..
            } => endorse_anything.clone(),
            DevnetFault::PendingFlood { byzantine, .. }
            | DevnetFault::JunkAncestry { byzantine, .. } => byzantine.clone(),
            _ => Vec::new(),
        }
    }

    /// Whether the proposal of `round` is kept from validator `target`.
    pub(crate) fn drops_proposal(&self, round: u64, target: usize) -> bool {
        match self {
            DevnetFault::DropProposalTo { node, rounds } => {
                *node == target && rounds.contains(&round)
            }
            DevnetFault::PendingFlood { victim, every, .. }
            | DevnetFault::JunkAncestry { victim, every, .. } => {
                *victim == target && *every > 0 && round.is_multiple_of(*every)
            }
            _ => false,
        }
    }

    /// Whether a message of `round` between `source` and `target` is lost.
    pub(crate) fn isolates(&self, round: u64, source: usize, target: usize) -> bool {
        match self {
            DevnetFault::Isolated { node, rounds } => {
                source != target && (*node == source || *node == target) && rounds.contains(&round)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_runs_all_validators() {
        assert_eq!(DevnetFault::default(), DevnetFault::None);
    }
}
