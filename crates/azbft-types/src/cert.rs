use crate::block::Block;
use crate::ids::{Hash, Round};
use borsh::{BorshDeserialize, BorshSerialize};

/// Compressed length of a BLS12-381 min-pk signature (G2).
pub const BLS_SIGNATURE_BYTES: usize = 96;

/// The set of contributing validators, as a bitmap over the indices of the
/// epoch's validator set (members sorted by `NodeId`). Bit `i` is bit `i % 8`
/// of byte `i / 8`.
///
/// Canonical form (load-bearing, because certificates are hashed into
/// `Block::id()`): exactly `ceil(n / 8)` bytes for a set of `n` members, and no
/// bit at or above `n` set. Verifiers reject any other encoding, so one signer
/// set has exactly one byte representation.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize,
)]
pub struct SignerBitmap(Vec<u8>);

impl SignerBitmap {
    /// An all-zero bitmap sized for a set of `n` members.
    pub fn zeros(n: usize) -> Self {
        Self(vec![0; n.div_ceil(8)])
    }

    /// Wraps raw bytes without validation; see [`is_canonical_for`](Self::is_canonical_for).
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Builds a canonical bitmap for `n` members. `None` if an index is out of range.
    pub fn from_indices(n: usize, indices: impl IntoIterator<Item = usize>) -> Option<Self> {
        let mut bitmap = Self::zeros(n);
        for index in indices {
            if index >= n {
                return None;
            }
            bitmap.0[index / 8] |= 1 << (index % 8);
        }
        Some(bitmap)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn contains(&self, index: usize) -> bool {
        self.0
            .get(index / 8)
            .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }

    /// Set bit indices in ascending order.
    pub fn indices(&self) -> Vec<usize> {
        (0..self.0.len() * 8)
            .filter(|i| self.contains(*i))
            .collect()
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|byte| byte.count_ones() as usize).sum()
    }

    /// Whether this is the canonical encoding for a set of `n` members.
    pub fn is_canonical_for(&self, n: usize) -> bool {
        if self.0.len() != n.div_ceil(8) {
            return false;
        }
        match self.0.last() {
            None => true,
            Some(last) => {
                let used = n - (self.0.len() - 1) * 8;
                used == 8 || last >> used == 0
            }
        }
    }

    /// Whether no index is set in both bitmaps.
    pub fn is_disjoint(&self, other: &SignerBitmap) -> bool {
        self.0.iter().zip(other.0.iter()).all(|(a, b)| a & b == 0)
    }
}

/// A BLS aggregate signature carried by a QC or other certificate.
///
/// `agg_sig` is the 96-byte compressed G2 sum of the contributors' signatures
/// over one message; `signers` is a signer bitmap naming them by validator
/// index. Verification
/// derives each signer's public key from the validator set, requires stake
/// quorum, and runs one fast-aggregate-verify. Every admitted BLS key carries a
/// verified proof of possession, which is what makes same-message aggregation
/// sound against rogue keys.
///
/// `azbft-types` stores bytes only; aggregation and verification live in
/// `azbft-crypto`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlsAgg {
    pub agg_sig: [u8; BLS_SIGNATURE_BYTES],
    pub signers: SignerBitmap,
}

impl BlsAgg {
    /// The empty aggregate used only by the genesis QC.
    pub fn empty() -> Self {
        Self {
            agg_sig: [0; BLS_SIGNATURE_BYTES],
            signers: SignerBitmap::default(),
        }
    }
}

impl Default for BlsAgg {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct QuorumCert {
    pub block_id: Hash,
    pub round: Round,
    pub agg: BlsAgg,
}

impl QuorumCert {
    /// Genesis QC: round 0, empty aggregate. Trusted by convention.
    pub fn genesis() -> Self {
        Self {
            block_id: Hash::default(),
            round: Round(0),
            agg: BlsAgg::empty(),
        }
    }
}

/// What a validator signs when it times out a round.
///
/// Binding the reported ranks makes the highest extension each signer
/// reported part of the signed statement, so the extension a timeout
/// certificate presents as its highest can be checked against what its
/// signers actually reported. `high_tip_round` is the round of the tip the
/// signer last voted for (`0` when it reports a QC instead); `high_qc_round` is
/// then that tip's parent-QC round, otherwise the signer's high-QC round. See
/// [`Rank`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct TimeoutInfo {
    pub epoch: u64,
    pub round: Round,
    pub high_qc_round: Round,
    pub high_tip_round: Round,
}

impl TimeoutInfo {
    /// The rank this statement reports.
    pub fn rank(&self) -> Rank {
        Rank::from_rounds(self.high_qc_round, self.high_tip_round)
    }

    /// Whether the statement is well formed: the reported QC is below the
    /// timed-out round and a reported tip lies above its QC and not above the
    /// timed-out round.
    pub fn is_well_formed(&self) -> bool {
        self.high_qc_round < self.round
            && (self.high_tip_round == Round(0)
                || (self.high_tip_round > self.high_qc_round && self.high_tip_round <= self.round))
    }
}

/// The rank of an extension a validator reports in a timeout: its highest
/// QC, or the tip (the last block it voted for) when that is higher.
///
/// Order (MonadBFT's): two QC ranks compare by round; two tip ranks compare by
/// tip round, then by the round of the tip's parent QC; a QC rank and a tip rank
/// compare the QC round with the tip round, and the QC wins a tie.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rank {
    Qc(Round),
    Tip { round: Round, qc_round: Round },
}

impl Rank {
    /// The rank encoded by a `(high_qc_round, high_tip_round)` pair; a zero tip
    /// round means a QC rank.
    pub fn from_rounds(high_qc_round: Round, high_tip_round: Round) -> Self {
        if high_tip_round == Round(0) {
            Rank::Qc(high_qc_round)
        } else {
            Rank::Tip {
                round: high_tip_round,
                qc_round: high_qc_round,
            }
        }
    }

    /// The round of the QC this rank extends.
    pub fn qc_round(self) -> Round {
        match self {
            Rank::Qc(round) => round,
            Rank::Tip { qc_round, .. } => qc_round,
        }
    }

    /// The tip round, `0` for a QC rank.
    pub fn tip_round(self) -> Round {
        match self {
            Rank::Qc(_) => Round(0),
            Rank::Tip { round, .. } => round,
        }
    }

    fn key(self) -> (Round, bool, Round) {
        match self {
            Rank::Qc(round) => (round, true, Round(0)),
            Rank::Tip { round, qc_round } => (round, false, qc_round),
        }
    }
}

impl Ord for Rank {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for Rank {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The signers of one distinct `(high_qc_round, high_tip_round)` statement
/// inside a [`TimeoutCert`] or [`NoTipCert`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TcGroup {
    pub high_qc_round: Round,
    pub high_tip_round: Round,
    pub signers: SignerBitmap,
}

impl TcGroup {
    pub fn rank(&self) -> Rank {
        Rank::from_rounds(self.high_qc_round, self.high_tip_round)
    }
}

/// The highest rank among `groups`, if any.
pub fn max_group_rank(groups: &[TcGroup]) -> Option<Rank> {
    groups.iter().map(TcGroup::rank).max()
}

/// What a no-endorsement signs: the signer did not vote for the tip a timeout
/// certificate for `round - 1` names, whose parent QC has round `tip_qc_round`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct NoEndorsement {
    pub epoch: u64,
    pub round: Round,
    pub tip_qc_round: Round,
}

/// A quorum of no-endorsements for one statement (an NEC). It lets the leader
/// of `msg.round` propose a fresh block on the tip's parent QC instead of
/// re-proposing the tip.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NoEndorsementCert {
    pub msg: NoEndorsement,
    pub agg: BlsAgg,
}

/// A timeout certificate for `round` whose highest reported rank is the QC
/// rank of `high_qc`: the justification of a fresh block proposed at
/// `round + 1` on `high_qc`. It has the shape of a [`TimeoutCert`] whose
/// high extension is that QC.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NoTipCert {
    pub epoch: u64,
    pub round: Round,
    pub groups: Vec<TcGroup>,
    pub agg_sig: [u8; BLS_SIGNATURE_BYTES],
    pub high_qc: QuorumCert,
}

/// How a block proposed at a round that does not follow its parent QC's round
/// was justified. Carried in the [`Tip`] so the tip stays self-contained when
/// it is later reported in timeouts and certificates.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum FreshCert {
    Nec(NoEndorsementCert),
    NoTip(NoTipCert),
}

/// A block header as proposed, signed by its author, with the certificate
/// that justified its round when that round does not follow its parent QC.
///
/// `block.round` is the round the block was first proposed in. A re-proposal
/// carries the same tip unchanged at a later round.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Tip {
    pub block: Block,
    /// The author's identity-key signature over
    /// [`tip_signing_bytes`](crate::tip_signing_bytes) of the block.
    pub author_sig: Vec<u8>,
    /// Boxed to keep a tip (and every message carrying one) small; the
    /// encoding is that of the certificate itself.
    pub fresh: Option<Box<FreshCert>>,
}

impl Tip {
    pub fn id(&self) -> Hash {
        self.block.id()
    }

    pub fn rank(&self) -> Rank {
        Rank::Tip {
            round: self.block.round,
            qc_round: self.block.parent_qc.round,
        }
    }
}

/// The highest extension a validator reports: its high QC, or its high tip.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum HighExtend {
    Qc(QuorumCert),
    Tip(Box<Tip>),
}

impl HighExtend {
    pub fn rank(&self) -> Rank {
        match self {
            HighExtend::Qc(qc) => Rank::Qc(qc.round),
            HighExtend::Tip(tip) => tip.rank(),
        }
    }

    /// The QC a proposal following this extension builds on: the QC itself,
    /// or the tip's parent QC.
    pub fn qc(&self) -> &QuorumCert {
        match self {
            HighExtend::Qc(qc) => qc,
            HighExtend::Tip(tip) => &tip.block.parent_qc,
        }
    }

    pub fn tip(&self) -> Option<&Tip> {
        match self {
            HighExtend::Qc(_) => None,
            HighExtend::Tip(tip) => Some(tip),
        }
    }
}

/// A quorum of timeouts for `round`.
///
/// Signers are grouped by the statement they signed; `groups` is sorted by
/// `(high_qc_round, high_tip_round)` with pairwise-disjoint signers. `agg_sig`
/// is one aggregate over all signatures (one distinct message per group).
/// `high_extend` must have exactly the highest [`Rank`] among the groups.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TimeoutCert {
    pub epoch: u64,
    pub round: Round,
    pub groups: Vec<TcGroup>,
    pub agg_sig: [u8; BLS_SIGNATURE_BYTES],
    pub high_extend: HighExtend,
}

impl TimeoutCert {
    /// The highest rank any signer reported, if there is a group.
    pub fn max_rank(&self) -> Option<Rank> {
        max_group_rank(&self.groups)
    }

    /// The highest `high_qc_round` any signer reported, if there is a group.
    pub fn max_high_qc_round(&self) -> Option<Round> {
        self.groups.iter().map(|group| group.high_qc_round).max()
    }

    /// The statement signed by the members of `group`.
    pub fn info_of(&self, group: &TcGroup) -> TimeoutInfo {
        TimeoutInfo {
            epoch: self.epoch,
            round: self.round,
            high_qc_round: group.high_qc_round,
            high_tip_round: group.high_tip_round,
        }
    }

    /// The QC a proposal following this certificate builds on.
    pub fn high_qc(&self) -> &QuorumCert {
        self.high_extend.qc()
    }

    /// The tip this certificate names as its highest extension, if any.
    pub fn high_tip(&self) -> Option<&Tip> {
        self.high_extend.tip()
    }

    /// This certificate as the justification of a fresh block on its high QC,
    /// when its highest extension is a QC.
    pub fn to_no_tip(&self) -> Option<NoTipCert> {
        match &self.high_extend {
            HighExtend::Qc(qc) => Some(NoTipCert {
                epoch: self.epoch,
                round: self.round,
                groups: self.groups.clone(),
                agg_sig: self.agg_sig,
                high_qc: qc.clone(),
            }),
            HighExtend::Tip(_) => None,
        }
    }
}

impl NoTipCert {
    /// The timeout certificate this justification carries.
    pub fn to_timeout_cert(&self) -> TimeoutCert {
        TimeoutCert {
            epoch: self.epoch,
            round: self.round,
            groups: self.groups.clone(),
            agg_sig: self.agg_sig,
            high_extend: HighExtend::Qc(self.high_qc.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use borsh::{from_slice, to_vec};

    #[test]
    fn bitmap_round_trips_indices_and_is_canonical() {
        let bitmap = SignerBitmap::from_indices(10, [0, 3, 9]).unwrap();
        assert_eq!(bitmap.as_bytes(), &[0b0000_1001, 0b0000_0010]);
        assert_eq!(bitmap.indices(), vec![0, 3, 9]);
        assert_eq!(bitmap.count(), 3);
        assert!(bitmap.is_canonical_for(10));
        assert!(
            !bitmap.is_canonical_for(9),
            "bit 9 is out of range for 9 members"
        );
        assert!(!bitmap.is_canonical_for(17), "wrong length");
        assert!(SignerBitmap::from_indices(10, [10]).is_none());
        assert!(SignerBitmap::zeros(0).is_canonical_for(0));
        assert!(SignerBitmap::from_indices(8, [7])
            .unwrap()
            .is_canonical_for(8));
    }

    #[test]
    fn bitmap_rejects_trailing_bits_and_detects_overlap() {
        let trailing = SignerBitmap::from_bytes(vec![0, 0b1000_0000]);
        assert!(!trailing.is_canonical_for(10));
        let a = SignerBitmap::from_indices(10, [1, 2]).unwrap();
        let b = SignerBitmap::from_indices(10, [3]).unwrap();
        let c = SignerBitmap::from_indices(10, [2]).unwrap();
        assert!(a.is_disjoint(&b));
        assert!(!a.is_disjoint(&c));
    }

    #[test]
    fn certificates_round_trip() {
        let qc = QuorumCert {
            block_id: Hash([1; 32]),
            round: Round(4),
            agg: BlsAgg {
                agg_sig: [7; BLS_SIGNATURE_BYTES],
                signers: SignerBitmap::from_indices(4, [0, 1, 2]).unwrap(),
            },
        };
        assert_eq!(from_slice::<QuorumCert>(&to_vec(&qc).unwrap()).unwrap(), qc);
        let tc = TimeoutCert {
            epoch: 2,
            round: Round(6),
            groups: vec![TcGroup {
                high_qc_round: Round(4),
                high_tip_round: Round(0),
                signers: SignerBitmap::from_indices(4, [0, 1, 3]).unwrap(),
            }],
            agg_sig: [9; BLS_SIGNATURE_BYTES],
            high_extend: HighExtend::Qc(qc),
        };
        assert_eq!(
            from_slice::<TimeoutCert>(&to_vec(&tc).unwrap()).unwrap(),
            tc
        );
        assert_eq!(tc.max_high_qc_round(), Some(Round(4)));
        assert_eq!(tc.max_rank(), Some(Rank::Qc(Round(4))));
        assert_eq!(tc.to_no_tip().unwrap().to_timeout_cert(), tc);
        assert_eq!(tc.info_of(&tc.groups[0]).high_qc_round, Round(4));
    }

    #[test]
    fn rank_order_follows_monad() {
        let qc = |r: u64| Rank::Qc(Round(r));
        let tip = |t: u64, q: u64| Rank::Tip {
            round: Round(t),
            qc_round: Round(q),
        };
        // QC vs QC: by round.
        assert!(qc(3) < qc(4));
        // Tip vs tip: by tip round, then by parent-QC round.
        assert!(tip(5, 3) < tip(6, 1));
        assert!(tip(5, 3) < tip(5, 4));
        assert_eq!(tip(5, 4).cmp(&tip(5, 4)), std::cmp::Ordering::Equal);
        // QC vs tip: QC round against tip round, the QC wins a tie.
        assert!(qc(5) > tip(5, 4));
        assert!(qc(4) < tip(5, 0));
        assert!(qc(6) > tip(5, 4));
        // Transitivity across the three kinds.
        let mut ranks = vec![
            tip(5, 4),
            qc(5),
            tip(5, 3),
            qc(4),
            tip(6, 2),
            qc(6),
            tip(4, 3),
        ];
        ranks.sort();
        assert_eq!(
            ranks,
            vec![
                tip(4, 3),
                qc(4),
                tip(5, 3),
                tip(5, 4),
                qc(5),
                tip(6, 2),
                qc(6)
            ]
        );
        assert_eq!(Rank::from_rounds(Round(4), Round(0)), qc(4));
        assert_eq!(Rank::from_rounds(Round(4), Round(6)), tip(6, 4));
    }

    #[test]
    fn timeout_statements_bound_the_tip_round() {
        let info = |round: u64, q: u64, t: u64| TimeoutInfo {
            epoch: 0,
            round: Round(round),
            high_qc_round: Round(q),
            high_tip_round: Round(t),
        };
        assert!(info(5, 4, 0).is_well_formed());
        assert!(
            info(5, 3, 5).is_well_formed(),
            "a tip voted in the timed-out round"
        );
        assert!(info(5, 3, 4).is_well_formed());
        assert!(!info(5, 5, 0).is_well_formed(), "QC at the timed-out round");
        assert!(
            !info(5, 3, 6).is_well_formed(),
            "tip above the timed-out round"
        );
        assert!(!info(5, 3, 3).is_well_formed(), "tip not above its QC");
    }

    #[test]
    fn genesis_qc_has_an_empty_aggregate() {
        let genesis = QuorumCert::genesis();
        assert_eq!(genesis.round, Round(0));
        assert_eq!(genesis.agg, BlsAgg::empty());
        assert_eq!(genesis.agg.signers.count(), 0);
    }
}
