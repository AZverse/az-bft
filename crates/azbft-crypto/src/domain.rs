#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Vote,
    Timeout,
    Proposal,
    #[cfg(feature = "host-extensions")]
    Handshake,
    Reconfig,
    AppHash,
    /// Reserved host discovery domain with stable tag 7.
    #[cfg(feature = "host-extensions")]
    NameRecord,
    /// Reserved host liveness domain with stable tag 8.
    #[cfg(feature = "host-extensions")]
    PingPong,
    /// No-endorsements and their certificates (BLS vote key), tag 9.
    NoEndorsement,
    /// A block author's signature over its header as a tip (identity key), tag 10.
    Tip,
    /// A leader's round-recovery request (identity key), tag 11.
    RoundRecovery,
}

impl Domain {
    pub fn tag(self) -> u8 {
        match self {
            Domain::Vote => 1,
            Domain::Timeout => 2,
            Domain::Proposal => 3,
            #[cfg(feature = "host-extensions")]
            Domain::Handshake => 4,
            Domain::Reconfig => 5,
            Domain::AppHash => 6,
            #[cfg(feature = "host-extensions")]
            Domain::NameRecord => 7,
            #[cfg(feature = "host-extensions")]
            Domain::PingPong => 8,
            Domain::NoEndorsement => 9,
            Domain::Tip => 10,
            Domain::RoundRecovery => 11,
        }
    }
}

/// Domain-separated digest = blake3(tag ‖ msg).
pub fn digest(d: Domain, msg: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[d.tag()]);
    h.update(msg);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_fork_domains_have_their_own_tags() {
        assert_eq!(Domain::NoEndorsement.tag(), 9);
        assert_eq!(Domain::Tip.tag(), 10);
        assert_eq!(Domain::RoundRecovery.tag(), 11);
        let tags = [
            Domain::Vote,
            Domain::Timeout,
            Domain::Proposal,
            Domain::Reconfig,
            Domain::AppHash,
            Domain::NoEndorsement,
            Domain::Tip,
            Domain::RoundRecovery,
        ]
        .map(Domain::tag);
        let mut unique = tags.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), tags.len());
    }
}

#[cfg(all(test, feature = "host-extensions"))]
mod host_extension_tests {
    use super::*;

    #[test]
    fn reserved_domain_tags_are_7_and_8() {
        assert_eq!(Domain::NameRecord.tag(), 7);
        assert_eq!(Domain::PingPong.tag(), 8);
        let existing = [
            Domain::Vote,
            Domain::Timeout,
            Domain::Proposal,
            Domain::Handshake,
            Domain::Reconfig,
            Domain::AppHash,
        ];
        for domain in existing {
            assert_ne!(domain.tag(), 7);
            assert_ne!(domain.tag(), 8);
        }
        assert_ne!(Domain::NameRecord.tag(), Domain::PingPong.tag());
    }
}
