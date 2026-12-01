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
}

impl DevnetFault {
    /// Validators whose behaviour departs from the protocol.
    pub fn faulty(&self) -> Vec<usize> {
        match self {
            DevnetFault::WithholdCertificates(byzantine) => byzantine.clone(),
            DevnetFault::PartitionedProposals {
                endorse_anything, ..
            } => endorse_anything.clone(),
            _ => Vec::new(),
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
