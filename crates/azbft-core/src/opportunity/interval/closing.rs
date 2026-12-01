use super::*;
use crate::CommittedBlock;
pub mod opening;

/// The selected native commit, the retained old-epoch ECC, and the next roster
/// independently announced by execution for this particular height.
pub struct ClosingEvidence<'a> {
    pub committed: &'a CommittedBlock,
    pub ecc: &'a EpochChangeCert,
    pub execution_next: &'a ValidatorSet,
    pub last_tc: Option<&'a TimeoutCert>,
}

/// No mutable consensus tree is needed for a retained close. The native
/// caller must supply the execution-authorized set independently of the ECC
/// and the exact committed parent selected by the prior prefix.
pub struct RecordedClosingEvidence<'a> {
    pub committed: &'a CommitCert,
    pub ecc: &'a EpochChangeCert,
    pub execution_next: &'a ValidatorSet,
    pub parent: &'a Block,
    pub last_tc: Option<&'a TimeoutCert>,
}

pub struct ClosingScan {
    scan: Scan,
    ecc: EpochChangeCert,
}
pub enum ClosingSlice {
    Pending(ClosingScan),
    Complete(ClosedEpoch),
}

/// No rows or close cursor escape until work reaches the exact certified boundary.
/// Not a normal old-epoch prefix, and not authority for opening the next epoch.
pub struct ClosedEpoch {
    terminal: NominalPrefix,
    ecc: EpochChangeCert,
}
impl ClosedEpoch {
    pub fn counts(&self) -> &[(NodeId, u64)] {
        self.terminal.counts()
    }
    pub fn cursor(&self) -> Hash {
        self.terminal.cursor()
    }
    pub fn previous_cursor(&self) -> Hash {
        self.terminal.source_cursor()
    }
    pub fn domain(&self) -> (Hash, u64, Hash, Hash) {
        self.terminal.domain()
    }
    pub fn ecc(&self) -> &EpochChangeCert {
        &self.ecc
    }
    pub fn next_set(&self) -> &ValidatorSet {
        self.ecc.next_set()
    }
}
impl ClosingScan {
    pub fn start_recorded(
        previous: &NominalPrefix,
        roster: &ValidatorSet,
        expected_cursor: Hash,
        expected_target: Hash,
        evidence: RecordedClosingEvidence<'_>,
    ) -> Result<Self, Rejected> {
        let RecordedClosingEvidence { committed, ecc, execution_next, parent, last_tc } = evidence;
        let n = roster.len();
        if !bounded_header(&ecc.reconfig_block, n)
            || !bounded_header(&ecc.child_block, n)
            || !bounded_qc(&ecc.commit_qc, n)
            || committed.block != ecc.reconfig_block
            || committed.child != ecc.child_block
            || TimeoutQcRef::from(&committed.commit_qc) != TimeoutQcRef::from(&ecc.commit_qc)
        {
            return Err(Rejected::Proof);
        }
        let rc = committed.block.reconfig.as_ref().ok_or(Rejected::Context)?;
        if !roster_shape(execution_next)
            || !crate::is_execution_reconfig(rc)
            || rc.next_set != *execution_next
            || !verify_vset_transition(roster, execution_next)
        {
            return Err(Rejected::Context);
        }
        let scan = Scan::start_recorded_inner(
            &previous.shape, roster, expected_cursor, expected_target, Some(parent), committed,
            last_tc, RetainedProof::Direct(Some(ecc)),
        )?;
        Ok(Self { scan, ecc: ecc.clone() })
    }

    pub fn start(
        previous: &NominalPrefix,
        old: &ConsensusCore,
        expected_cursor: Hash,
        expected_target: Hash,
        evidence: ClosingEvidence<'_>,
    ) -> Result<Self, Rejected> {
        let ClosingEvidence {
            committed,
            ecc,
            execution_next,
            last_tc,
        } = evidence;
        let n = old.vset().len();
        let b = &ecc.reconfig_block;
        if !committed.two_chain
            || !bounded_header(b, n)
            || !bounded_header(&ecc.child_block, n)
            || !bounded_qc(&ecc.commit_qc, n)
            || committed.block != *b
            || committed.cert.block != *b
            || committed.cert.child != ecc.child_block
            || !bounded_qc(&committed.cert.commit_qc, n)
            || TimeoutQcRef::from(&committed.cert.commit_qc) != TimeoutQcRef::from(&ecc.commit_qc)
        {
            return Err(Rejected::Proof);
        }
        let rc = b.reconfig.as_ref().ok_or(Rejected::Context)?;
        if old
            .execution_reconfig_from()
            .is_none_or(|first| b.height < first)
            || !roster_shape(execution_next)
            || rc.next_set != *execution_next
            || !verify_vset_transition(old.vset(), execution_next)
        {
            return Err(Rejected::Context);
        }
        // redb retains the first valid quorum for this immutable transition. Another
        // valid signer subset can certify the same child at live delivery or restart.
        if committed.cert.commit_qc != ecc.commit_qc
            && !crate::verify_commit_cert(&committed.cert, old.vset())
        {
            return Err(Rejected::Proof);
        }
        let scan = Scan::start_checked(
            &previous.shape,
            old,
            expected_cursor,
            expected_target,
            &committed.cert,
            last_tc,
            Some(ecc),
        )?;
        Ok(Self {
            scan,
            ecc: ecc.clone(),
        })
    }
    pub fn work(self, budget: NonZeroU16) -> Result<ClosingSlice, Rejected> {
        Ok(match self.scan.work(budget)? {
            Slice::Pending(scan) => ClosingSlice::Pending(Self {
                scan,
                ecc: self.ecc,
            }),
            Slice::Complete(terminal) => ClosingSlice::Complete(ClosedEpoch {
                terminal,
                ecc: self.ecc,
            }),
        })
    }
}
