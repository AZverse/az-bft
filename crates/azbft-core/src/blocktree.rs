//! The block tree: the committed root, the blocks connected to it, and pending
//! blocks whose ancestry is not known yet.
//!
//! Invariants:
//!
//! * **T1.** A connected entry's parent is the root or a connected entry, and
//!   its header was validated against that parent before it connected.
//! * **T2.** Only connected blocks are voted, proposed on, re-proposed,
//!   committed, or returned by [`BlockTree::get`].
//! * **T3.** Every entry has `block.round > root.round`; a pending entry's
//!   parent is the root or has a parent-QC round above the root's round.
//! * **T4.** `certified` means a verified QC references the block, directly or
//!   as the parent of a certified entry. Certified pending entries are bounded
//!   by [`TreeLimits::max_fill_blocks`]; uncertified ones by one per
//!   `(round, author)` and [`TreeLimits::max_uncertified`].
//! * **T5.** A commit moves the root and prunes every entry that cannot
//!   descend from it.
//!
//! A pending entry never has a connected parent: the moment its parent
//! connects, the core either connects it or drops it (see the connect cascade
//! in the core). [`BlockTree::commit`] therefore walks connected entries only
//! and always ends at the root.

use azbft_types::{Block, Hash, NodeId, QuorumCert, Round, Tip};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Default number of blocks above the committed root the fill path fetches
/// before it hands over to committed synchronization.
pub const LIVE_FILL_LIMIT: u64 = 1024;
/// Most blocks a single fill page may carry.
pub const MAX_FILL_PAGE: u16 = 64;
/// Default byte budget of all pending entries.
pub const MAX_PENDING_BYTES: usize = 16 * 1024 * 1024;
/// Remembered block ids whose branch does not extend the root.
const DEAD_IDS: usize = 64;

/// Whether a block is connected to the committed root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockState {
    /// Admitted, but some ancestor is not held yet.
    Pending,
    /// The root, or every ancestor up to the root is held and validated.
    Connected,
}

/// The two admission classes of a pending block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingClass {
    /// Referenced by a verified certificate: fetched by the fill path, or the
    /// block a QC certifies.
    Certified,
    /// A live proposal no certificate references yet.
    Uncertified,
}

/// Capacity of the pending part of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeLimits {
    /// Certified pending entries (the fill window).
    pub max_fill_blocks: usize,
    /// Uncertified pending entries.
    pub max_uncertified: usize,
    /// Encoded bytes of all pending entries.
    pub max_pending_bytes: usize,
}

impl Default for TreeLimits {
    fn default() -> Self {
        Self {
            max_fill_blocks: LIVE_FILL_LIMIT as usize,
            max_uncertified: 200,
            max_pending_bytes: MAX_PENDING_BYTES,
        }
    }
}

/// Why a pending block was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// The block is already in the tree.
    Known,
    /// The block cannot descend from the root.
    BelowRoot,
    /// Another block of the same round and author is pending.
    SlotTaken(Hash),
    /// The pending capacity is exhausted.
    Full,
}

/// Where the parent chain of a block leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk {
    /// It reaches the root through held blocks.
    Known,
    /// It cannot extend the root.
    Dead,
    /// `target` is the first block on it that is not held; `child` is the
    /// held child of `target` and its height, when one is held.
    Missing {
        target: Hash,
        child: Option<(Hash, u64)>,
    },
}

/// Pending entries removed to make room or because their round passed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evictions {
    /// Uncertified entries whose proposal round passed.
    pub stale: u64,
    /// Entries removed to respect a capacity bound.
    pub capacity: u64,
}

#[derive(Clone, Debug)]
struct Entry {
    block: Block,
    connected: bool,
    certified: bool,
    /// The round the block was proposed in, for an uncertified entry.
    live_round: Round,
    /// The signed tip of an uncertified pending entry (equivocation evidence).
    tip: Option<Tip>,
    bytes: usize,
}

/// The committed root and the uncommitted blocks above it.
#[derive(Clone, Debug)]
pub struct BlockTree {
    /// The last committed block; `None` is the epoch's genesis.
    root: Option<Block>,
    entries: BTreeMap<Hash, Entry>,
    /// Parent id to child ids. The parent need not be held.
    children: BTreeMap<Hash, BTreeSet<Hash>>,
    /// Uncertified pending entries by `(block round, author)`.
    uncertified: BTreeMap<(Round, NodeId), Hash>,
    pending_bytes: usize,
    pending_certified: usize,
    dead: VecDeque<Hash>,
    limits: TreeLimits,
    evictions: Evictions,
}

impl Default for BlockTree {
    fn default() -> Self {
        Self::new()
    }
}

fn encoded_len(block: &Block) -> usize {
    borsh::to_vec(block).map_or(0, |bytes| bytes.len())
}

impl BlockTree {
    pub fn new() -> Self {
        Self {
            root: None,
            entries: BTreeMap::new(),
            children: BTreeMap::new(),
            uncertified: BTreeMap::new(),
            pending_bytes: 0,
            pending_certified: 0,
            dead: VecDeque::new(),
            limits: TreeLimits::default(),
            evictions: Evictions::default(),
        }
    }

    /// Replace the capacity bounds. Entries already held are kept.
    pub fn set_limits(&mut self, limits: TreeLimits) {
        self.limits = limits;
    }

    pub fn limits(&self) -> TreeLimits {
        self.limits
    }

    /// The committed root block; `None` while the epoch has committed nothing.
    pub fn root(&self) -> Option<&Block> {
        self.root.as_ref()
    }

    /// The id the root's children name in their parent QC: the epoch genesis
    /// QC's block id while nothing is committed.
    pub fn root_id(&self) -> Hash {
        self.root
            .as_ref()
            .map_or(QuorumCert::genesis().block_id, Block::id)
    }

    pub fn root_round(&self) -> Round {
        self.root.as_ref().map_or(Round(0), |b| b.round)
    }

    /// Install a durable committed block as the root of a fresh tree.
    pub(crate) fn set_root(&mut self, block: Block) -> bool {
        if self.root.is_some() || !self.entries.is_empty() {
            return false;
        }
        self.root = Some(block);
        true
    }

    fn is_root(&self, id: &Hash) -> bool {
        *id == self.root_id()
    }

    /// A connected block (or the root). Pending blocks are not returned (T2).
    pub fn get(&self, id: &Hash) -> Option<&Block> {
        if let Some(root) = &self.root {
            if root.id() == *id {
                return Some(root);
            }
        }
        self.entries
            .get(id)
            .filter(|e| e.connected)
            .map(|e| &e.block)
    }

    /// Any held block, connected or pending.
    pub fn get_any(&self, id: &Hash) -> Option<&Block> {
        if let Some(root) = &self.root {
            if root.id() == *id {
                return Some(root);
            }
        }
        self.entries.get(id).map(|e| &e.block)
    }

    pub fn state(&self, id: &Hash) -> Option<BlockState> {
        if self.root.as_ref().is_some_and(|r| r.id() == *id) {
            return Some(BlockState::Connected);
        }
        self.entries.get(id).map(|e| {
            if e.connected {
                BlockState::Connected
            } else {
                BlockState::Pending
            }
        })
    }

    pub fn is_certified(&self, id: &Hash) -> bool {
        self.entries.get(id).is_some_and(|e| e.certified)
    }

    /// Whether `id` is the committed root block or a connected entry.
    pub fn is_connected(&self, id: &Hash) -> bool {
        self.root.as_ref().is_some_and(|r| r.id() == *id)
            || self.entries.get(id).is_some_and(|e| e.connected)
    }

    /// Whether `block`'s parent is the root or a connected entry.
    pub fn extends_connected(&self, block: &Block) -> bool {
        let parent = &block.parent_qc.block_id;
        if self.root.is_none() && block.parent_qc.round.0 == 0 {
            return *parent == QuorumCert::genesis().block_id;
        }
        block.parent_qc.round.0 != 0 && self.is_connected(parent)
    }

    /// Whether `block` could descend from the root (T3).
    pub fn may_extend_root(&self, block: &Block) -> bool {
        let root_round = self.root_round();
        if self.root.is_some() && block.round <= root_round {
            return false;
        }
        block.parent_qc.block_id == self.root_id() || block.parent_qc.round > root_round
    }

    fn link(&mut self, id: Hash, block: &Block) {
        self.children
            .entry(block.parent_qc.block_id)
            .or_default()
            .insert(id);
    }

    /// Insert a block whose parent is connected and which the caller has
    /// validated against that parent. A pending entry of the same id is
    /// connected instead. Returns whether the tree changed.
    pub(crate) fn insert_connected(&mut self, block: Block, certified: bool) -> bool {
        let id = block.id();
        if self.is_root(&id) {
            return false;
        }
        if let Some(entry) = self.entries.get(&id) {
            if entry.connected {
                if certified {
                    self.mark_certified(&id);
                }
                return false;
            }
            self.connect(&id);
            if certified {
                self.mark_certified(&id);
            }
            return true;
        }
        self.link(id, &block);
        let bytes = encoded_len(&block);
        self.entries.insert(
            id,
            Entry {
                live_round: block.round,
                block,
                connected: true,
                certified,
                tip: None,
                bytes,
            },
        );
        true
    }

    /// Test hook: insert `block` as connected without checking its parent.
    #[cfg(test)]
    pub(crate) fn insert(&mut self, block: Block) {
        self.insert_connected(block, false);
    }

    /// Admit a block whose parent is not connected. An uncertified block takes
    /// the `(round, author)` slot and is kept while `live_round` is current.
    pub(crate) fn insert_pending(
        &mut self,
        block: Block,
        class: PendingClass,
        live_round: Round,
        tip: Option<Tip>,
    ) -> Result<(), AdmitError> {
        let id = block.id();
        if self.is_root(&id) || self.entries.contains_key(&id) {
            return Err(AdmitError::Known);
        }
        if !self.may_extend_root(&block) || self.dead.contains(&block.parent_qc.block_id) {
            return Err(AdmitError::BelowRoot);
        }
        let bytes = encoded_len(&block)
            + tip
                .as_ref()
                .map_or(0, |t| borsh::to_vec(t).map_or(0, |b| b.len()));
        let certified = class == PendingClass::Certified;
        if certified {
            if self.pending_certified >= self.limits.max_fill_blocks {
                return Err(AdmitError::Full);
            }
        } else {
            if let Some(other) = self.uncertified.get(&(block.round, block.author)) {
                return Err(AdmitError::SlotTaken(*other));
            }
            while self.uncertified.len() >= self.limits.max_uncertified {
                if !self.evict_uncertified() {
                    return Err(AdmitError::Full);
                }
            }
        }
        while self.pending_bytes + bytes > self.limits.max_pending_bytes {
            if !self.evict_uncertified() {
                return Err(AdmitError::Full);
            }
        }
        if !certified {
            self.uncertified.insert((block.round, block.author), id);
        } else {
            self.pending_certified += 1;
        }
        self.pending_bytes += bytes;
        self.link(id, &block);
        self.entries.insert(
            id,
            Entry {
                block,
                connected: false,
                certified,
                live_round,
                tip,
                bytes,
            },
        );
        Ok(())
    }

    /// Evict one uncertified pending entry: the lowest proposal round, then
    /// the author holding the most entries.
    fn evict_uncertified(&mut self) -> bool {
        let mut per_author: BTreeMap<NodeId, usize> = BTreeMap::new();
        for (_, author) in self.uncertified.keys() {
            *per_author.entry(*author).or_default() += 1;
        }
        let victim = self
            .uncertified
            .iter()
            .filter_map(|((_, author), id)| {
                let entry = self.entries.get(id)?;
                Some((
                    entry.live_round,
                    std::cmp::Reverse(per_author.get(author).copied().unwrap_or(0)),
                    *id,
                ))
            })
            .min()
            .map(|(_, _, id)| id);
        match victim {
            Some(id) => {
                self.remove_pending_subtree(&id);
                self.evictions.capacity += 1;
                true
            }
            None => false,
        }
    }

    /// Record that a verified certificate references `id`.
    pub(crate) fn mark_certified(&mut self, id: &Hash) {
        let Some(entry) = self.entries.get_mut(id) else {
            return;
        };
        if entry.certified {
            return;
        }
        entry.certified = true;
        if !entry.connected {
            let key = (entry.block.round, entry.block.author);
            self.uncertified.remove(&key);
            self.pending_certified += 1;
        }
    }

    /// Move a pending entry to connected. The caller validated it (T1).
    pub(crate) fn connect(&mut self, id: &Hash) {
        let Some(entry) = self.entries.get_mut(id) else {
            return;
        };
        if entry.connected {
            return;
        }
        entry.connected = true;
        self.pending_bytes = self.pending_bytes.saturating_sub(entry.bytes);
        if entry.certified {
            self.pending_certified = self.pending_certified.saturating_sub(1);
        } else {
            let key = (entry.block.round, entry.block.author);
            if self.uncertified.get(&key) == Some(id) {
                self.uncertified.remove(&key);
            }
        }
    }

    /// The pending children of `id`.
    pub(crate) fn pending_children(&self, id: &Hash) -> Vec<Hash> {
        self.children
            .get(id)
            .map(|set| {
                set.iter()
                    .filter(|c| self.entries.get(*c).is_some_and(|e| !e.connected))
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Remove a pending entry and every pending entry descending from it.
    pub(crate) fn remove_pending_subtree(&mut self, id: &Hash) {
        let mut stack = vec![*id];
        while let Some(next) = stack.pop() {
            let Some(entry) = self.entries.get(&next) else {
                continue;
            };
            if entry.connected {
                continue;
            }
            let entry = self.entries.remove(&next).expect("present");
            self.pending_bytes = self.pending_bytes.saturating_sub(entry.bytes);
            if entry.certified {
                self.pending_certified = self.pending_certified.saturating_sub(1);
            } else {
                let key = (entry.block.round, entry.block.author);
                if self.uncertified.get(&key) == Some(&next) {
                    self.uncertified.remove(&key);
                }
            }
            if let Some(set) = self.children.get_mut(&entry.block.parent_qc.block_id) {
                set.remove(&next);
                if set.is_empty() {
                    self.children.remove(&entry.block.parent_qc.block_id);
                }
            }
            if let Some(kids) = self.children.get(&next) {
                stack.extend(kids.iter().copied());
            }
        }
    }

    /// Drop uncertified pending entries proposed before `round`.
    pub(crate) fn prune_uncertified_below(&mut self, round: Round) {
        let stale: Vec<Hash> = self
            .uncertified
            .values()
            .filter(|id| self.entries.get(*id).is_some_and(|e| e.live_round < round))
            .copied()
            .collect();
        for id in stale {
            self.remove_pending_subtree(&id);
            self.evictions.stale += 1;
        }
    }

    /// Remember that `id`'s branch does not extend the root, and drop the
    /// pending entries that hang from it.
    pub(crate) fn mark_dead(&mut self, id: Hash) {
        let kids: Vec<Hash> = self.pending_children(&id);
        for kid in kids {
            self.remove_pending_subtree(&kid);
        }
        if !self.dead.contains(&id) {
            if self.dead.len() >= DEAD_IDS {
                self.dead.pop_front();
            }
            self.dead.push_back(id);
        }
    }

    /// Commit `target` and its uncommitted ancestors, ancestors first. `target`
    /// must be connected; the walk ends at the root, which moves to `target`.
    /// Every entry that cannot descend from the new root is pruned (T5).
    pub fn commit(&mut self, target: Hash) -> Vec<Block> {
        if !self.entries.get(&target).is_some_and(|e| e.connected) {
            return Vec::new();
        }
        let root_id = self.root_id();
        let mut chain = Vec::new();
        let mut cur = target;
        while cur != root_id {
            match self.entries.get(&cur) {
                Some(entry) if entry.connected => {
                    chain.push(entry.block.clone());
                    cur = entry.block.parent_qc.block_id;
                }
                // T1 guarantees the walk reaches the root.
                _ => return Vec::new(),
            }
        }
        chain.reverse();
        for block in &chain {
            self.entries.remove(&block.id());
        }
        self.root = chain.last().cloned();
        self.prune();
        chain
    }

    fn prune(&mut self) {
        let root_id = self.root_id();
        let root_round = self.root_round();
        let mut keep = BTreeSet::new();
        let mut queue = VecDeque::from([root_id]);
        while let Some(parent) = queue.pop_front() {
            if let Some(kids) = self.children.get(&parent) {
                for kid in kids {
                    if self.entries.get(kid).is_some_and(|e| e.connected) && keep.insert(*kid) {
                        queue.push_back(*kid);
                    }
                }
            }
        }
        self.entries.retain(|id, entry| {
            if entry.connected {
                keep.contains(id)
            } else {
                entry.block.round > root_round
                    && (entry.block.parent_qc.round > root_round
                        || entry.block.parent_qc.block_id == root_id)
            }
        });
        let entries = &self.entries;
        self.children.retain(|_, kids| {
            kids.retain(|kid| entries.contains_key(kid));
            !kids.is_empty()
        });
        self.uncertified
            .retain(|_, id| entries.get(id).is_some_and(|e| !e.connected));
        self.pending_bytes = 0;
        self.pending_certified = 0;
        for entry in self.entries.values().filter(|e| !e.connected) {
            self.pending_bytes += entry.bytes;
            if entry.certified {
                self.pending_certified += 1;
            }
        }
    }

    /// Follow the parent chain from `start` (whose child, when known, is
    /// `child` with its height) to the first block that is not held.
    pub fn walk(&self, start: Hash, child: Option<(Hash, u64)>) -> Walk {
        let root_id = self.root_id();
        let root_round = self.root_round();
        let mut id = start;
        let mut child = child;
        for _ in 0..=self.entries.len() {
            if self.is_connected(&id) {
                return Walk::Known;
            }
            if self.dead.contains(&id) {
                return Walk::Dead;
            }
            match self.entries.get(&id) {
                Some(entry) => {
                    let parent = &entry.block.parent_qc;
                    if parent.block_id != root_id && parent.round <= root_round {
                        return Walk::Dead;
                    }
                    if parent.round.0 == 0 {
                        // Only the epoch's first blocks extend the genesis QC,
                        // and such a block connects as soon as it is held.
                        return if self.root.is_none() {
                            Walk::Known
                        } else {
                            Walk::Dead
                        };
                    }
                    child = Some((id, entry.block.height));
                    id = parent.block_id;
                }
                None => return Walk::Missing { target: id, child },
            }
        }
        Walk::Dead
    }

    /// Whether a fetched block with this id is wanted: not held, and the
    /// parent of a held block.
    pub fn is_wanted(&self, id: &Hash) -> bool {
        !self.is_root(id)
            && !self.entries.contains_key(id)
            && !self.dead.contains(id)
            && self.children.contains_key(id)
    }

    /// Up to `limit` held blocks from `target` down its parent chain, child
    /// first, ending at the root at the latest.
    pub fn ancestors(&self, target: Hash, limit: usize) -> Vec<Block> {
        let root_id = self.root_id();
        let mut blocks = Vec::new();
        let mut id = target;
        while blocks.len() < limit {
            let Some(block) = self.get_any(&id) else {
                break;
            };
            blocks.push(block.clone());
            if id == root_id || block.parent_qc.round.0 == 0 {
                break;
            }
            id = block.parent_qc.block_id;
        }
        blocks
    }

    /// The signed tip of an uncertified pending entry.
    pub fn pending_tip(&self, id: &Hash) -> Option<&Tip> {
        self.entries.get(id).and_then(|e| e.tip.as_ref())
    }

    /// A certificate a held child carries for `id`.
    pub fn certificate_for(&self, id: &Hash) -> Option<QuorumCert> {
        self.children.get(id)?.iter().find_map(|kid| {
            self.entries
                .get(kid)
                .map(|e| e.block.parent_qc.clone())
                .filter(|qc| qc.block_id == *id)
        })
    }

    /// The uncertified pending entries, highest proposal round first.
    pub(crate) fn uncertified_by_round(&self) -> Vec<&Block> {
        let mut blocks: Vec<(Round, &Block)> = self
            .uncertified
            .values()
            .filter_map(|id| self.entries.get(id).map(|e| (e.live_round, &e.block)))
            .collect();
        blocks.sort_by(|a, b| b.0.cmp(&a.0));
        blocks.into_iter().map(|(_, b)| b).collect()
    }

    /// The highest height of a certified pending entry.
    pub fn highest_pending_certified(&self) -> Option<u64> {
        self.entries
            .values()
            .filter(|e| !e.connected && e.certified)
            .map(|e| e.block.height)
            .max()
    }

    /// Certified pending entries.
    pub fn pending_certified(&self) -> usize {
        self.pending_certified
    }

    /// Uncertified pending entries.
    pub fn pending_uncertified(&self) -> usize {
        self.uncertified.len()
    }

    /// Encoded bytes of all pending entries.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Connected entries above the root.
    pub fn connected_len(&self) -> usize {
        self.entries.values().filter(|e| e.connected).count()
    }

    pub fn evictions(&self) -> Evictions {
        self.evictions
    }

    /// Check T1, T3 and the pending counters. For tests.
    #[cfg(test)]
    pub(crate) fn check_invariants(&self) {
        let root_round = self.root_round();
        let mut bytes = 0;
        let mut certified = 0;
        for (id, entry) in &self.entries {
            assert_eq!(*id, entry.block.id());
            if self.root.is_some() {
                assert!(entry.block.round > root_round, "T3: entry above the root");
            }
            if entry.connected {
                assert!(self.extends_connected(&entry.block), "T1: connected parent");
            } else {
                assert!(
                    !self.extends_connected(&entry.block),
                    "a pending entry never has a connected parent"
                );
                bytes += entry.bytes;
                if entry.certified {
                    certified += 1;
                } else {
                    let key = (entry.block.round, entry.block.author);
                    assert_eq!(self.uncertified.get(&key), Some(id));
                }
            }
            assert!(self
                .children
                .get(&entry.block.parent_qc.block_id)
                .is_some_and(|kids| kids.contains(id)));
        }
        assert_eq!(bytes, self.pending_bytes);
        assert_eq!(certified, self.pending_certified);
        assert!(self.pending_certified <= self.limits.max_fill_blocks);
        assert!(self.uncertified.len() <= self.limits.max_uncertified);
        assert!(self.pending_bytes <= self.limits.max_pending_bytes);
        for id in self.uncertified.values() {
            assert!(self
                .entries
                .get(id)
                .is_some_and(|e| !e.connected && !e.certified));
        }
    }
}

#[cfg(test)]
mod tests;
