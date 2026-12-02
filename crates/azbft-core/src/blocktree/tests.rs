use super::*;
use azbft_types::{BlsAgg, BLOCK_HEADER_VERSION_V2};

/// A block of `round` at `height` whose parent QC names `parent` at
/// `parent_round`. Certificates are not verified by the tree.
fn blk(round: u64, height: u64, parent: Hash, parent_round: u64, tag: u8) -> Block {
    Block {
        header_version: BLOCK_HEADER_VERSION_V2,
        height,
        timestamp_ms: height,
        epoch: 0,
        round: Round(round),
        parent_qc: QuorumCert {
            block_id: parent,
            round: Round(parent_round),
            agg: BlsAgg::empty(),
        },
        payload_hash: Hash([tag; 32]),
        author: NodeId([tag; 20]),
        reconfig: None,
    }
}

/// A linear chain of `n` blocks from the genesis QC, rounds and heights 1..=n.
fn chain(n: u64) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    for i in 1..=n {
        let (parent, parent_round) = blocks
            .last()
            .map_or((QuorumCert::genesis().block_id, 0), |b| (b.id(), b.round.0));
        blocks.push(blk(i, i, parent, parent_round, i as u8));
    }
    blocks
}

/// Insert `block` as the core does: connected when its parent is connected
/// (then connect its pending descendants), pending otherwise.
fn add(tree: &mut BlockTree, block: Block, class: PendingClass) -> Result<(), AdmitError> {
    let id = block.id();
    if tree.extends_connected(&block) {
        tree.insert_connected(block, class == PendingClass::Certified);
        cascade(tree, id);
        Ok(())
    } else {
        tree.insert_pending(block, class, Round(0), None)
    }
}

fn cascade(tree: &mut BlockTree, from: Hash) {
    let mut queue = VecDeque::from([from]);
    while let Some(parent) = queue.pop_front() {
        for child in tree.pending_children(&parent) {
            tree.connect(&child);
            queue.push_back(child);
        }
    }
}

#[test]
fn pending_blocks_connect_out_of_order() {
    let blocks = chain(4);
    let mut tree = BlockTree::new();
    for b in [&blocks[3], &blocks[1], &blocks[2]] {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
        tree.check_invariants();
    }
    for b in &blocks[1..] {
        assert_eq!(tree.state(&b.id()), Some(BlockState::Pending));
        assert!(
            tree.get(&b.id()).is_none(),
            "T2: pending blocks are not served"
        );
        assert!(tree.get_any(&b.id()).is_some());
    }
    assert_eq!(
        tree.walk(blocks[3].id(), None),
        Walk::Missing {
            target: blocks[0].id(),
            child: Some((blocks[1].id(), 2)),
        }
    );
    assert!(tree.is_wanted(&blocks[0].id()));
    add(&mut tree, blocks[0].clone(), PendingClass::Certified).unwrap();
    tree.check_invariants();
    for b in &blocks {
        assert_eq!(tree.state(&b.id()), Some(BlockState::Connected));
    }
    assert_eq!(tree.walk(blocks[3].id(), None), Walk::Known);
    assert_eq!(tree.pending_certified(), 0);
    assert_eq!(tree.pending_bytes(), 0);
}

/// After MonadBFT's `test_add_parent_not_exist`: a block whose parent is absent is held
/// but not connected, and the absent parent is what the walk reports.
#[test]
fn a_block_with_an_absent_parent_is_held_but_not_connected() {
    let blocks = chain(2);
    let mut tree = BlockTree::new();
    add(&mut tree, blocks[1].clone(), PendingClass::Uncertified).unwrap();
    assert_eq!(tree.state(&blocks[1].id()), Some(BlockState::Pending));
    assert_eq!(tree.connected_len(), 0);
    assert_eq!(tree.pending_uncertified(), 1);
    assert!(matches!(
        tree.walk(blocks[1].id(), None),
        Walk::Missing { target, .. } if target == blocks[0].id()
    ));
}

/// After MonadBFT's `test_get_missing_ancestor`: the walk reports the first block that is
/// not held on the way down, with the height of its held child.
#[test]
fn the_walk_names_the_first_missing_ancestor() {
    let blocks = chain(6);
    let mut tree = BlockTree::new();
    for b in &blocks[..2] {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
    }
    for b in &blocks[3..] {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
    }
    assert_eq!(
        tree.walk(blocks[5].id(), None),
        Walk::Missing {
            target: blocks[2].id(),
            child: Some((blocks[3].id(), 4)),
        }
    );
    assert_eq!(
        tree.walk(blocks[2].id(), Some((blocks[3].id(), 4))),
        Walk::Missing {
            target: blocks[2].id(),
            child: Some((blocks[3].id(), 4)),
        }
    );
    assert_eq!(tree.walk(blocks[1].id(), None), Walk::Known);
}

/// After MonadBFT's `path_to_root_repair_update_coherency_all_children` and
/// `test_update_coherency_multiple_grandchildren`: when the missing block
/// arrives, every pending descendant connects, across several children and
/// grandchildren.
#[test]
fn a_repaired_path_connects_all_children_and_grandchildren() {
    let blocks = chain(2);
    let (b1, b2) = (&blocks[0], &blocks[1]);
    let child = |tag: u8, round: u64| blk(round, 3, b2.id(), 2, tag);
    let (c1, c2, c3) = (child(31, 3), child(32, 4), child(33, 5));
    let grand =
        |parent: &Block, tag: u8| blk(parent.round.0 + 10, 4, parent.id(), parent.round.0, tag);
    let (g1, g2, g3) = (grand(&c1, 41), grand(&c1, 42), grand(&c2, 43));
    let mut tree = BlockTree::new();
    add(&mut tree, b1.clone(), PendingClass::Certified).unwrap();
    for b in [&g1, &c1, &g3, &c2, &g2, &c3] {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
        tree.check_invariants();
    }
    assert_eq!(tree.connected_len(), 1);
    add(&mut tree, b2.clone(), PendingClass::Certified).unwrap();
    tree.check_invariants();
    for b in [b2, &c1, &c2, &c3, &g1, &g2, &g3] {
        assert_eq!(tree.state(&b.id()), Some(BlockState::Connected), "{b:?}");
    }
}

#[test]
fn commit_refuses_a_pending_target_and_walks_to_the_root() {
    let blocks = chain(4);
    let mut tree = BlockTree::new();
    add(&mut tree, blocks[0].clone(), PendingClass::Certified).unwrap();
    add(&mut tree, blocks[2].clone(), PendingClass::Certified).unwrap();
    add(&mut tree, blocks[3].clone(), PendingClass::Certified).unwrap();
    assert!(tree.commit(blocks[3].id()).is_empty(), "pending target");
    assert!(tree.commit(blocks[2].id()).is_empty(), "pending target");
    assert!(tree.root().is_none());
    add(&mut tree, blocks[1].clone(), PendingClass::Certified).unwrap();
    let committed: Vec<Hash> = tree.commit(blocks[2].id()).iter().map(Block::id).collect();
    assert_eq!(
        committed,
        blocks[..3].iter().map(Block::id).collect::<Vec<_>>()
    );
    assert_eq!(tree.root().map(Block::id), Some(blocks[2].id()));
    assert!(tree.commit(blocks[2].id()).is_empty(), "idempotent");
    assert!(
        tree.get(&blocks[1].id()).is_none(),
        "committed ancestors leave"
    );
    tree.check_invariants();
}

/// A commit prunes every entry that cannot descend from the new root (T5):
/// a connected fork, a pending block below the root, and pending blocks whose
/// parent certificate is not above the root.
#[test]
fn a_commit_prunes_what_cannot_descend_from_the_root() {
    let blocks = chain(4);
    let mut tree = BlockTree::new();
    for b in &blocks {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
    }
    // A connected fork off b1.
    let fork = blk(5, 2, blocks[0].id(), 1, 50);
    add(&mut tree, fork.clone(), PendingClass::Uncertified).unwrap();
    // Pending blocks: one on an unknown parent certified at round 2 (not above
    // the coming root, b3 at round 3), one certified at round 9.
    let stale = blk(10, 9, Hash([7; 32]), 2, 60);
    let live = blk(11, 9, Hash([8; 32]), 9, 61);
    add(&mut tree, stale.clone(), PendingClass::Uncertified).unwrap();
    add(&mut tree, live.clone(), PendingClass::Certified).unwrap();
    tree.check_invariants();
    tree.commit(blocks[2].id());
    tree.check_invariants();
    assert!(tree.get_any(&fork.id()).is_none(), "fork pruned");
    assert!(tree.get_any(&stale.id()).is_none(), "stale pending pruned");
    assert!(tree.get_any(&live.id()).is_some(), "live pending kept");
    assert!(tree.get(&blocks[3].id()).is_some());
    // Below the root: refused.
    assert_eq!(
        tree.insert_pending(
            blk(2, 7, Hash([9; 32]), 1, 70),
            PendingClass::Certified,
            Round(0),
            None
        ),
        Err(AdmitError::BelowRoot)
    );
}

#[test]
fn uncertified_slots_are_one_per_round_and_author() {
    let mut tree = BlockTree::new();
    let a = blk(5, 5, Hash([1; 32]), 4, 1);
    let mut b = a.clone();
    b.payload_hash = Hash([2; 32]);
    tree.insert_pending(a.clone(), PendingClass::Uncertified, Round(5), None)
        .unwrap();
    assert_eq!(
        tree.insert_pending(b.clone(), PendingClass::Uncertified, Round(5), None),
        Err(AdmitError::SlotTaken(a.id()))
    );
    // Another author, or another round, has its own slot.
    let mut other = b.clone();
    other.author = NodeId([9; 20]);
    tree.insert_pending(other, PendingClass::Uncertified, Round(5), None)
        .unwrap();
    // A certificate frees the slot.
    tree.mark_certified(&a.id());
    tree.insert_pending(b, PendingClass::Uncertified, Round(5), None)
        .unwrap();
    tree.check_invariants();
    assert_eq!(tree.pending_certified(), 1);
    assert_eq!(tree.pending_uncertified(), 2);
}

/// At capacity, the lowest proposal round goes first, then the author with
/// the most entries.
#[test]
fn uncertified_eviction_takes_the_lowest_round_then_the_busiest_author() {
    let mut tree = BlockTree::new();
    tree.set_limits(TreeLimits {
        max_uncertified: 3,
        ..TreeLimits::default()
    });
    let entry = |round: u64, author: u8| {
        let mut b = blk(round, round, Hash([round as u8; 32]), round - 1, author);
        b.author = NodeId([author; 20]);
        b
    };
    let (a5, b5, a6) = (entry(5, 1), entry(5, 2), entry(6, 1));
    for (b, r) in [(&a5, 5), (&b5, 5), (&a6, 6)] {
        tree.insert_pending(b.clone(), PendingClass::Uncertified, Round(r), None)
            .unwrap();
    }
    // Round 5 is lowest; author 1 holds two entries, so a5 goes.
    tree.insert_pending(entry(6, 3), PendingClass::Uncertified, Round(6), None)
        .unwrap();
    assert!(tree.get_any(&a5.id()).is_none());
    assert!(tree.get_any(&b5.id()).is_some());
    tree.insert_pending(entry(6, 4), PendingClass::Uncertified, Round(6), None)
        .unwrap();
    assert!(tree.get_any(&b5.id()).is_none());
    assert_eq!(tree.evictions().capacity, 2);
    tree.check_invariants();
    tree.prune_uncertified_below(Round(7));
    assert_eq!(tree.pending_uncertified(), 0);
    assert_eq!(tree.evictions().stale, 3);
    tree.check_invariants();
}

/// The certified fill window and the byte budget bound pending blocks; to fit
/// a certified block, uncertified ones are evicted first.
#[test]
fn certified_pending_blocks_are_bounded_by_count_and_bytes() {
    let one = encoded_len(&blk(5, 5, Hash([1; 32]), 4, 1));
    let mut tree = BlockTree::new();
    tree.set_limits(TreeLimits {
        max_fill_blocks: 2,
        max_uncertified: 10,
        max_pending_bytes: one * 3,
    });
    let pending = |round: u64, tag: u8| blk(round, round, Hash([tag; 32]), round - 1, tag);
    tree.insert_pending(pending(5, 1), PendingClass::Certified, Round(0), None)
        .unwrap();
    tree.insert_pending(pending(6, 2), PendingClass::Certified, Round(0), None)
        .unwrap();
    assert_eq!(
        tree.insert_pending(pending(7, 3), PendingClass::Certified, Round(0), None),
        Err(AdmitError::Full),
        "fill window"
    );
    let live = pending(8, 4);
    tree.insert_pending(live.clone(), PendingClass::Uncertified, Round(8), None)
        .unwrap();
    assert_eq!(
        tree.insert_pending(pending(9, 5), PendingClass::Uncertified, Round(9), None)
            .map(|_| tree.get_any(&live.id()).is_none()),
        Ok(true),
        "the byte budget evicts the older uncertified block"
    );
    tree.set_limits(TreeLimits {
        max_fill_blocks: 3,
        max_uncertified: 10,
        max_pending_bytes: one * 3,
    });
    tree.insert_pending(pending(10, 6), PendingClass::Certified, Round(0), None)
        .unwrap();
    assert_eq!(
        tree.pending_uncertified(),
        0,
        "evicted for a certified block"
    );
    assert!(tree.pending_bytes() <= one * 3);
    tree.check_invariants();
}

#[test]
fn ancestors_are_served_child_first_down_to_the_root() {
    let blocks = chain(5);
    let mut tree = BlockTree::new();
    for b in &blocks {
        add(&mut tree, b.clone(), PendingClass::Certified).unwrap();
    }
    tree.commit(blocks[1].id());
    let page: Vec<u64> = tree
        .ancestors(blocks[4].id(), 10)
        .iter()
        .map(|b| b.height)
        .collect();
    assert_eq!(page, vec![5, 4, 3, 2], "ends at the root");
    assert_eq!(tree.ancestors(blocks[4].id(), 2).len(), 2);
    assert!(tree.ancestors(blocks[0].id(), 2).is_empty(), "pruned");
}

/// xorshift64*, deterministic.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// T1–T5 over random trees inserted in random orders, with commits of random
/// connected blocks in between: the invariants hold after every step, every
/// block whose ancestry is held ends connected, and every commit walks to the
/// root.
#[test]
fn tree_invariants_hold_for_random_insert_orders() {
    for seed in 1..=200u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        // A random tree: each block extends a random earlier block.
        let mut blocks: Vec<Block> = Vec::new();
        for i in 0..24u64 {
            let parent = if blocks.is_empty() || rng.below(6) == 0 {
                None
            } else {
                Some(blocks[rng.below(blocks.len())].clone())
            };
            let block = match &parent {
                None if blocks.is_empty() => blk(1, 1, QuorumCert::genesis().block_id, 0, 1),
                None => continue,
                Some(p) => blk(p.round.0 + 1 + i, p.height + 1, p.id(), p.round.0, i as u8),
            };
            blocks.push(block);
        }
        let mut order: Vec<usize> = (0..blocks.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        let mut tree = BlockTree::new();
        for index in order {
            let block = blocks[index].clone();
            let class = if rng.below(2) == 0 {
                PendingClass::Certified
            } else {
                PendingClass::Uncertified
            };
            let _ = add(&mut tree, block, class);
            tree.check_invariants();
            if rng.below(8) == 0 {
                let connected: Vec<Hash> = blocks
                    .iter()
                    .map(Block::id)
                    .filter(|id| tree.get(id).is_some() && tree.root().map(Block::id) != Some(*id))
                    .collect();
                if !connected.is_empty() {
                    let target = connected[rng.below(connected.len())];
                    let chain = tree.commit(target);
                    assert_eq!(chain.last().map(Block::id), Some(target));
                    for pair in chain.windows(2) {
                        assert_eq!(pair[1].parent_qc.block_id, pair[0].id());
                    }
                    tree.check_invariants();
                }
            }
        }
        // Every held block whose parent is held (or is the root) is connected.
        for block in &blocks {
            if tree.get_any(&block.id()).is_some() && tree.extends_connected(block) {
                assert_eq!(
                    tree.state(&block.id()),
                    Some(BlockState::Connected),
                    "seed {seed}"
                );
            }
        }
    }
}
