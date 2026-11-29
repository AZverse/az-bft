//! A post-roll opening proves the new committee's first directly committed
//! block without assigning it any opportunity yet. Its first opportunity can
//! be settled only upon the next distinct directly committed delivery.
use super::*;

pub struct Opening {
    anchor: Block,
    close_cursor: Hash,
    zero: OpportunityFold,
    first: CommitCert,
    first_scan: Scan,
}
pub struct PostScan {
    first_scan: Scan,
    delivery: Box<CommitCert>,
    close_cursor: Hash,
    previous: (Hash, u64, Round),
    target: Box<Block>,
}
pub enum PostSlice {
    Pending(PostScan),
    Complete(Post),
}
pub struct Post {
    first: NominalPrefix,
    delivery: Box<Block>,
    close_cursor: Hash,
    previous: (Hash, u64, Round),
    following: Box<Scan>,
    following_child: Hash,
}
impl Post {
    /// Physical identity of the preceding settled point, with epoch-relative round.
    pub fn previous(&self) -> (Hash, u64, Round) {
        self.previous
    }
    /// Continue from the verified scan already selected by the prior delivery.
    /// A row from storage carries no privileged two-chain flag: both of its
    /// direct quorum proofs are checked against this epoch before producing Post.
    pub fn start_retained(self, expected: Hash, cert: &CommitCert) -> Result<PostScan, Rejected> {
        if self.first.cursor() != expected {
            return Err(Rejected::Predecessor);
        }
        let n = self.first.counts().len();
        if !bounded_header(&cert.block, n)
            || !bounded_header(&cert.child, n)
            || !bounded_qc(&cert.commit_qc, n)
            || cert.block.reconfig.is_some()
            || cert.block.id() != self.following_child
        {
            return Err(Rejected::Proof);
        }
        let (id, header) = self.first.anchor();
        Ok(PostScan {
            first_scan: *self.following,
            delivery: Box::new(cert.clone()),
            close_cursor: self.close_cursor,
            previous: (id, header.height, self.first.through()),
            target: self.delivery,
        })
    }
    pub fn close_cursor(&self) -> Hash {
        self.close_cursor
    }
    pub fn first(&self) -> &NominalPrefix {
        self.target()
    }
    /// The block settled by this delivery (not the delivery block itself).
    pub fn target(&self) -> &NominalPrefix {
        &self.first
    }
    pub fn delivery(&self) -> &Block {
        &self.delivery
    }
}
impl ClosedEpoch {
    /// Open the next local scan using only the authenticated retained close
    /// and the new committee's exact first two-chain. Its new roster comes
    /// from the previously checked execution-authorized transition.
    pub fn recorded_opening(
        &self,
        expected_closed: Hash,
        first: &CommitCert,
        last_tc: Option<&TimeoutCert>,
    ) -> Result<Opening, Rejected> {
        if expected_closed != self.cursor() {
            return Err(Rejected::Predecessor);
        }
        let anchor = &self.ecc.reconfig_block;
        let set = self.next_set();
        let epoch = anchor.epoch.checked_add(1).ok_or(Rejected::Context)?;
        let zero = OpportunityFold::zero_at(epoch, set, self.domain().0, anchor.id(),
            ChainAnchorV2::from_block(anchor), validator_set_hash(set));
        let first_scan = Scan::start_recorded(
            &zero, set, zero.cursor(), first.block.id(), Some(anchor), first, last_tc,
        )?;
        Ok(Opening {
            anchor: anchor.clone(),
            close_cursor: expected_closed,
            zero,
            first: first.clone(),
            first_scan,
        })
    }

    /// `expected_closed` is a compare-and-advance token, not an app receipt.
    /// The opaque receiver was constructed from the exact old ECC and the
    /// independent execution announcement at T; a new core or genesis QC
    /// cannot supply that authority.
    pub fn opening(
        &self,
        old: &ConsensusCore,
        expected_closed: Hash,
        new: &ConsensusCore,
        event: &CommittedBlock,
        last_tc: Option<&TimeoutCert>,
    ) -> Result<Opening, Rejected> {
        if expected_closed != self.cursor() {
            return Err(Rejected::Predecessor);
        }
        let new_digest = validator_set_hash(self.next_set());
        let zero =
            self.terminal
                .shape
                .next_epoch(old, expected_closed, &self.ecc, new, new_digest)?;
        let n = new.vset().len();
        if !event.two_chain
            || !bounded_header(&event.block, n)
            || !bounded_header(&event.cert.block, n)
            || !bounded_header(&event.cert.child, n)
            || !bounded_qc(&event.cert.commit_qc, n)
            || event.block != event.cert.block
            || event.block.epoch != zero.epoch
            || event.block.parent_qc != QuorumCert::genesis()
            || event.block.reconfig.is_some()
        {
            return Err(Rejected::Proof);
        }
        let first_scan = Scan::start(
            &zero,
            new,
            zero.cursor(),
            event.block.id(),
            &event.cert,
            last_tc,
        )?;
        Ok(Opening {
            anchor: self.ecc.reconfig_block.clone(),
            close_cursor: expected_closed,
            zero,
            first: event.cert.clone(),
            first_scan,
        })
    }
}
impl Opening {
    pub fn old_anchor(&self) -> &Block {
        &self.anchor
    }
    pub fn close_cursor(&self) -> Hash {
        self.close_cursor
    }
    pub fn zero(&self) -> &OpportunityFold {
        &self.zero
    }
    pub fn first(&self) -> &Block {
        &self.first.block
    }
    pub fn start_post_recorded(self, cert: &CommitCert) -> Result<PostScan, Rejected> {
        let n = self.zero.counts.len();
        if !bounded_header(&cert.block, n)
            || !bounded_header(&cert.child, n)
            || !bounded_qc(&cert.commit_qc, n)
            || cert.block != self.first.child
            || cert.block.reconfig.is_some()
        {
            return Err(Rejected::Proof);
        }
        Ok(PostScan {
            first_scan: self.first_scan,
            delivery: Box::new(cert.clone()),
            close_cursor: self.close_cursor,
            previous: (self.anchor.id(), self.anchor.height, Round(0)),
            target: Box::new(self.first.block),
        })
    }
    /// The first commit already binds its immediate child. Do not substitute a
    /// same-height child (including the old epoch's witnessing block). The
    /// second commit is verified independently before a Post is returned.
    pub fn start_post(
        self,
        expected_zero: Hash,
        event: &CommittedBlock,
        last_tc: Option<&TimeoutCert>,
    ) -> Result<PostScan, Rejected> {
        if expected_zero != self.zero.cursor() {
            return Err(Rejected::Predecessor);
        }
        let n = self.zero.counts.len();
        if !event.two_chain
            || last_tc.is_some()
            || !bounded_header(&event.block, n)
            || !bounded_header(&event.cert.block, n)
            || !bounded_header(&event.cert.child, n)
            || !bounded_qc(&event.cert.commit_qc, n)
            || event.block != self.first.child
            || event.cert.block != event.block
            || event.block.reconfig.is_some()
        {
            return Err(Rejected::Proof);
        }
        Ok(PostScan {
            first_scan: self.first_scan,
            delivery: Box::new(event.cert.clone()),
            close_cursor: self.close_cursor,
            previous: (self.anchor.id(), self.anchor.height, Round(0)),
            target: Box::new(self.first.block),
        })
    }
}
impl PostScan {
    pub fn work_recorded(self, budget: NonZeroU16) -> Result<PostSlice, Rejected> {
        let roster = self.first_scan.set.clone();
        match self.first_scan.work(budget)? {
            Slice::Pending(first_scan) => Ok(PostSlice::Pending(Self { first_scan, ..self })),
            Slice::Complete(first) => {
                let following = first.start_next_recorded(
                    &roster, first.cursor(), self.delivery.block.id(), &self.target,
                    &self.delivery, None,
                )?;
                Ok(PostSlice::Complete(Post {
                    following: Box::new(following),
                    following_child: self.delivery.child.id(),
                    first,
                    delivery: Box::new(self.delivery.block),
                    close_cursor: self.close_cursor,
                    previous: self.previous,
                }))
            }
        }
    }
    pub fn work(self, new: &ConsensusCore, budget: NonZeroU16) -> Result<PostSlice, Rejected> {
        match self.first_scan.work(budget)? {
            Slice::Pending(first_scan) => Ok(PostSlice::Pending(Self {
                first_scan,
                delivery: self.delivery,
                close_cursor: self.close_cursor,
                previous: self.previous,
                target: self.target,
            })),
            Slice::Complete(first) => {
                // Verify the next delivery in the *same* authenticated context,
                // but never count it in this delivery's reported prefix.
                let following = first.start_next(
                    new,
                    first.cursor(),
                    self.delivery.block.id(),
                    &self.delivery,
                    None,
                )?;
                Ok(PostSlice::Complete(Post {
                    following: Box::new(following),
                    following_child: self.delivery.child.id(),
                    first,
                    delivery: Box::new(self.delivery.block),
                    close_cursor: self.close_cursor,
                    previous: self.previous,
                }))
            }
        }
    }
}
