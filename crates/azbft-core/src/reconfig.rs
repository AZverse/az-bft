//! Verification of commit, epoch-change, and checkpoint certificates.
//!
//! These functions bind certificate structure, quorum signatures, epochs, and
//! validator-set transitions without adding a trust root beyond the configured
//! genesis validator set.

use azbft_crypto::aggregator::verify_agg;
use azbft_crypto::domain::Domain;
use azbft_crypto::hybrid::{verify_hybrid_qc, NoPqVerifier, PqVerifier};
use azbft_types::{
    hybrid_required, Block, ChainAnchorV2, Checkpoint, CheckpointRecoveryStateV1, CommitCert,
    EpochChangeCert, Hash, HybridEpochChangeCertV1, HybridQuorumCertV1, NodeId, QuorumCert,
    Reconfig, ValidatorSet,
};
use std::collections::{BTreeMap, BTreeSet};

/// Verifies that `block` is committed by a certified child: two QCs in
/// consecutive rounds.
///
/// * `commit_qc` certifies `child` in `child`'s own round;
/// * `child.parent_qc` certifies `block`, in a round at least `block.round`
///   (above it when `block` was re-proposed);
/// * `child.round == child.parent_qc.round + 1`: the two QCs are in
///   consecutive rounds.
///
/// Both quorum certificates must verify against `vset`.
pub fn verify_two_chain_commit(
    chain: &Hash,
    block: &Block,
    child: &Block,
    commit_qc: &QuorumCert,
    vset: &ValidatorSet,
) -> bool {
    if commit_qc.block_id != child.id() || commit_qc.round != child.round {
        return false;
    }
    // Each certificate selects its aggregate-signature scheme, allowing a
    // checkpoint chain to contain certificates created under either scheme.
    if verify_agg(
        &commit_qc.agg,
        &azbft_types::vote_digest(chain, child.epoch, &child.id(), commit_qc.round),
        Domain::Vote,
        vset,
    )
    .is_err()
    {
        return false;
    }
    if child.parent_qc.block_id != block.id() || child.parent_qc.round < block.round {
        return false;
    }
    if verify_agg(
        &child.parent_qc.agg,
        &azbft_types::vote_digest(chain, block.epoch, &block.id(), child.parent_qc.round),
        Domain::Vote,
        vset,
    )
    .is_err()
    {
        return false;
    }
    child.parent_qc.round.0.checked_add(1) == Some(child.round.0)
}

/// Verifies a generic two-chain commit certificate against `vset`.
pub fn verify_commit_cert(chain: &Hash, cc: &CommitCert, vset: &ValidatorSet) -> bool {
    verify_two_chain_commit(chain, &cc.block, &cc.child, &cc.commit_qc, vset)
}

/// Apply the jail/return effects carried by a committed reconfiguration.
pub fn apply_reconfiguration_jail(
    jailed: &mut BTreeMap<NodeId, u64>,
    current: &ValidatorSet,
    reconfiguration: &Reconfig,
) {
    if let Some(record) = &reconfiguration.jail {
        jailed.insert(record.offender, record.until_epoch);
    } else {
        for member in reconfiguration.next_set.members() {
            if !current.contains(&member.node_id) {
                jailed.remove(&member.node_id);
            }
        }
    }
}

/// Record the evidence acts consumed by a committed reconfiguration.
pub fn record_reconfiguration_evidence(
    consumed: &mut BTreeSet<(NodeId, u64, u64)>,
    reconfiguration: &Reconfig,
) {
    for proof in &reconfiguration.evidence {
        let vote = &proof.vote_a.inner;
        consumed.insert((vote.voter, vote.epoch, vote.round.0));
    }
}

/// The active validator set and reconfiguration state verified from genesis.
pub struct VerifiedCheckpointEpochChain {
    validator_set: ValidatorSet,
    recovery_state: CheckpointRecoveryStateV1,
}

impl VerifiedCheckpointEpochChain {
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    pub fn into_recovery_state(self) -> CheckpointRecoveryStateV1 {
        self.recovery_state
    }
}

/// Authenticate all transitions from genesis into `epoch` and project the
/// state they committed. The active set is the signer set for an in-epoch
/// anchor. An epoch-boundary checkpoint uses the terminal transition signers.
///
/// BLS-only: a transition whose signing set requires hybrid certificates fails
/// here. Use [`verify_checkpoint_epoch_chain_hybrid`] for such chains.
pub fn verify_checkpoint_epoch_chain(
    chain: &Hash,
    genesis_vset: &ValidatorSet,
    epoch: u64,
    ecc_chain: &[EpochChangeCert],
) -> Option<VerifiedCheckpointEpochChain> {
    verify_checkpoint_epoch_chain_hybrid(chain, genesis_vset, epoch, ecc_chain, &[], &NoPqVerifier)
}

/// [`verify_checkpoint_epoch_chain`] for a chain whose transitions may require
/// hybrid certificates. `hybrid_qcs` holds, in ascending epoch order, exactly
/// one hybrid QC for each transition whose signing set requires hybrid
/// ([`hybrid_required`]) and none for any other; the QC certifies that
/// transition's child block (see [`verify_epoch_transition`]). A missing,
/// extra, misplaced or invalid hybrid QC fails the whole chain.
pub fn verify_checkpoint_epoch_chain_hybrid(
    chain: &Hash,
    genesis_vset: &ValidatorSet,
    epoch: u64,
    ecc_chain: &[EpochChangeCert],
    hybrid_qcs: &[HybridQuorumCertV1],
    pq: &dyn PqVerifier,
) -> Option<VerifiedCheckpointEpochChain> {
    verify_epoch_chain(
        chain,
        genesis_vset,
        epoch,
        ecc_chain,
        Some((hybrid_qcs, pq)),
    )
}

/// [`verify_checkpoint_epoch_chain`] for a node's own durable transitions only:
/// every transition is checked as a BLS two-chain
/// ([`verify_epoch_change_cert_classical`]), whether or not its set requires
/// hybrid certificates. Those records were verified in full (hybrid QC
/// included) when they were first accepted, or committed by this node itself;
/// a restart must not depend on a hybrid QC that may still be forming. Never
/// use it for a chain received from a peer.
pub fn verify_checkpoint_epoch_chain_classical(
    chain: &Hash,
    genesis_vset: &ValidatorSet,
    epoch: u64,
    ecc_chain: &[EpochChangeCert],
) -> Option<VerifiedCheckpointEpochChain> {
    verify_epoch_chain(chain, genesis_vset, epoch, ecc_chain, None)
}

fn verify_epoch_chain(
    chain: &Hash,
    genesis_vset: &ValidatorSet,
    epoch: u64,
    ecc_chain: &[EpochChangeCert],
    hybrid: Option<(&[HybridQuorumCertV1], &dyn PqVerifier)>,
) -> Option<VerifiedCheckpointEpochChain> {
    use azbft_crypto::aggregator::verify_vset_pops;

    if ecc_chain.len() as u64 != epoch || !verify_vset_pops(genesis_vset) {
        return None;
    }
    let mut validator_set = genesis_vset.clone();
    let mut recovery_state = CheckpointRecoveryStateV1::default();
    let mut hybrid_qcs = hybrid.map(|(qcs, _)| qcs.iter());
    for (index, ecc) in ecc_chain.iter().enumerate() {
        let verified = match (&mut hybrid_qcs, hybrid) {
            (Some(qcs), Some((_, pq))) => {
                let hybrid_qc = if hybrid_required(&validator_set) {
                    Some(qcs.next()?)
                } else {
                    None
                };
                verify_epoch_transition(chain, ecc, hybrid_qc, &validator_set, index as u64, pq)
            }
            _ => verify_epoch_change_cert_classical(chain, ecc, &validator_set, index as u64),
        };
        if !verified {
            return None;
        }
        let reconfiguration = ecc.reconfig_block.reconfig.as_ref()?;
        if !verify_vset_pops(&reconfiguration.next_set) {
            return None;
        }
        apply_reconfiguration_jail(
            &mut recovery_state.jailed_validators,
            &validator_set,
            reconfiguration,
        );
        record_reconfiguration_evidence(&mut recovery_state.consumed_evidence, reconfiguration);
        validator_set = reconfiguration.next_set.clone();
    }
    if hybrid_qcs.is_some_and(|mut qcs| qcs.next().is_some()) {
        return None;
    }
    Some(VerifiedCheckpointEpochChain {
        validator_set,
        recovery_state,
    })
}

/// Verifies a boundary checkpoint and returns the state from the authenticated
/// epoch-change chain. An epoch-zero proof must precede the first handoff.
/// BLS-only, see [`verify_checkpoint_epoch_chain`].
pub fn verify_checkpoint_recovery_state(
    chain: &Hash,
    cp: &Checkpoint,
    genesis_vset: &ValidatorSet,
    ecc_chain: &[EpochChangeCert],
) -> Option<CheckpointRecoveryStateV1> {
    verify_checkpoint_recovery_state_hybrid(chain, cp, genesis_vset, ecc_chain, &[], &NoPqVerifier)
}

/// [`verify_checkpoint_recovery_state`] with the hybrid QCs of the chain, see
/// [`verify_checkpoint_epoch_chain_hybrid`].
pub fn verify_checkpoint_recovery_state_hybrid(
    chain: &Hash,
    cp: &Checkpoint,
    genesis_vset: &ValidatorSet,
    ecc_chain: &[EpochChangeCert],
    hybrid_qcs: &[HybridQuorumCertV1],
    pq: &dyn PqVerifier,
) -> Option<CheckpointRecoveryStateV1> {
    let certified_anchor = ChainAnchorV2::from_block(&cp.commit_cert.block);
    if cp.chain_anchor != certified_anchor || cp.height != certified_anchor.height {
        return None;
    }

    let verified = verify_checkpoint_epoch_chain_hybrid(
        chain,
        genesis_vset,
        cp.epoch,
        ecc_chain,
        hybrid_qcs,
        pq,
    )?;
    if verified.validator_set != cp.validator_set {
        return None;
    }

    if let Some(last) = ecc_chain.last() {
        if cp.commit_cert.block != last.reconfig_block
            || cp.commit_cert.child != last.child_block
            || cp.commit_cert.commit_qc != last.commit_qc
        {
            return None;
        }
    } else if cp.commit_cert.block.epoch != 0
        || cp.commit_cert.child.epoch != 0
        || cp.commit_cert.block.reconfig.is_some()
        || !verify_commit_cert(chain, &cp.commit_cert, genesis_vset)
    {
        return None;
    }

    Some(verified.recovery_state)
}

/// Verifies a checkpoint from the configured genesis validator set.
pub fn verify_checkpoint(
    chain: &Hash,
    cp: &Checkpoint,
    genesis_vset: &ValidatorSet,
    ecc_chain: &[EpochChangeCert],
) -> bool {
    verify_checkpoint_recovery_state(chain, cp, genesis_vset, ecc_chain).is_some()
}

/// [`verify_checkpoint`] with the hybrid QCs of the chain.
pub fn verify_checkpoint_hybrid(
    chain: &Hash,
    cp: &Checkpoint,
    genesis_vset: &ValidatorSet,
    ecc_chain: &[EpochChangeCert],
    hybrid_qcs: &[HybridQuorumCertV1],
    pq: &dyn PqVerifier,
) -> bool {
    verify_checkpoint_recovery_state_hybrid(chain, cp, genesis_vset, ecc_chain, hybrid_qcs, pq)
        .is_some()
}

/// Who authorizes a change of the validator set.
///
/// The default is [`ExecutionDerived`](Self::ExecutionDerived). The operator,
/// evidence and jail paths (`Operator`) exist only with the non-default
/// `operator-reconfig` cargo feature, and a host must still ask for them
/// explicitly. A build without the feature cannot select them at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReconfigAuthority {
    /// From genesis, every reconfiguration names the set the host's execution
    /// derived, and nothing else ([`is_execution_reconfig`]). The core:
    ///
    /// * refuses to stage an operator, evidence or jail request;
    /// * does not vote for a block whose reconfiguration carries an operator
    ///   signature, evidence or a jail record, at any height, whatever
    ///   operator keys it was built with;
    /// * ignores [`ConsensusCore::set_execution_reconfig_from`](crate::ConsensusCore::set_execution_reconfig_from),
    ///   so no handover height can reopen the operator path.
    #[default]
    ExecutionDerived,
    /// Operator-signed, evidence-justified and jail reconfigurations, until an
    /// optional handover height set with
    /// [`ConsensusCore::set_execution_reconfig_from`](crate::ConsensusCore::set_execution_reconfig_from).
    /// For tests, simulations and development networks; only with the
    /// `operator-reconfig` feature.
    #[cfg(feature = "operator-reconfig")]
    Operator,
}

impl ReconfigAuthority {
    /// Whether this is the non-production operator authority. Always `false`
    /// without the `operator-reconfig` feature.
    pub const fn is_operator(self) -> bool {
        #[cfg(feature = "operator-reconfig")]
        {
            matches!(self, Self::Operator)
        }
        #[cfg(not(feature = "operator-reconfig"))]
        {
            false
        }
    }
}

/// The only reconfiguration shape accepted once execution owns the validator
/// set: a non-empty next set and nothing an operator or evidence would add.
pub fn is_execution_reconfig(rc: &Reconfig) -> bool {
    rc.operator_sig.is_none()
        && rc.evidence.is_empty()
        && rc.jail.is_none()
        && !rc.next_set.is_empty()
}

/// Verifies a BLS-only two-chain epoch-change certificate for `expected_epoch`.
///
/// A set that requires hybrid certificates ([`hybrid_required`]) has no valid
/// BLS-only epoch-change certificate: this returns `false` for it (no
/// downgrade). Use [`verify_hybrid_epoch_change_cert`] or
/// [`verify_epoch_transition`] there.
pub fn verify_epoch_change_cert(
    chain: &Hash,
    ecc: &EpochChangeCert,
    vset: &ValidatorSet,
    expected_epoch: u64,
) -> bool {
    !hybrid_required(vset) && verify_epoch_change_cert_classical(chain, ecc, vset, expected_epoch)
}

/// The BLS two-chain checks of an epoch-change certificate, whatever the set
/// requires. Only for a host's own durable records that it fully verified
/// (hybrid part included) before writing them; anything received from a peer
/// goes through [`verify_epoch_transition`].
pub fn verify_epoch_change_cert_classical(
    chain: &Hash,
    ecc: &EpochChangeCert,
    vset: &ValidatorSet,
    expected_epoch: u64,
) -> bool {
    verify_two_chain_commit(
        chain,
        &ecc.reconfig_block,
        &ecc.child_block,
        &ecc.commit_qc,
        vset,
    ) && ecc.reconfig_block.reconfig.is_some()
        && ecc.reconfig_block.epoch == ecc.child_block.epoch
        && ecc.reconfig_block.epoch == expected_epoch
}

/// Verifies the hybrid QC of an epoch change: it names `ecc.child_block` (id and
/// round) and verifies against `vset`, the set of `ecc`'s epoch.
pub fn verify_hybrid_commit_qc(
    chain: &Hash,
    ecc: &EpochChangeCert,
    hybrid_qc: &HybridQuorumCertV1,
    vset: &ValidatorSet,
    pq: &dyn PqVerifier,
) -> bool {
    hybrid_qc.block_id == ecc.child_block.id()
        && hybrid_qc.round == ecc.child_block.round
        && verify_hybrid_qc(chain, ecc.child_block.epoch, hybrid_qc, vset, pq).is_ok()
}

/// Verifies a hybrid epoch-change certificate for `expected_epoch`: the BLS
/// two-chain proof and the hybrid QC over its child block. Valid only for a set
/// that requires hybrid certificates.
pub fn verify_hybrid_epoch_change_cert(
    chain: &Hash,
    cert: &HybridEpochChangeCertV1,
    vset: &ValidatorSet,
    expected_epoch: u64,
    pq: &dyn PqVerifier,
) -> bool {
    verify_epoch_transition(
        chain,
        &cert.ecc,
        Some(&cert.hybrid_qc),
        vset,
        expected_epoch,
        pq,
    )
}

/// Verifies one epoch transition in whichever form `vset` requires: a set that
/// requires hybrid certificates needs `hybrid_qc` (see
/// [`verify_hybrid_commit_qc`]); any other set needs none.
pub fn verify_epoch_transition(
    chain: &Hash,
    ecc: &EpochChangeCert,
    hybrid_qc: Option<&HybridQuorumCertV1>,
    vset: &ValidatorSet,
    expected_epoch: u64,
    pq: &dyn PqVerifier,
) -> bool {
    match (hybrid_required(vset), hybrid_qc) {
        (false, None) => verify_epoch_change_cert_classical(chain, ecc, vset, expected_epoch),
        (true, Some(hybrid_qc)) => {
            verify_epoch_change_cert_classical(chain, ecc, vset, expected_epoch)
                && verify_hybrid_commit_qc(chain, ecc, hybrid_qc, vset, pq)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azbft_crypto::aggregator::aggregate;
    use azbft_crypto::test_keys::{validator_set, TestValidator};
    use azbft_types::*;

    const CHAIN: Hash = Hash([0xa5; 32]);
    type Keypair = TestValidator;

    /// 4 validator(seeds 1..=4),quorum=3.
    fn validators() -> (Vec<Keypair>, ValidatorSet) {
        let kps: Vec<Keypair> = (1..=4u64).map(Keypair::from_seed).collect();
        let vset = validator_set(&kps, 1);
        (kps, vset)
    }

    fn qc_over(block_id: Hash, round: Round, kps: &[Keypair]) -> QuorumCert {
        qc_over_in(0, block_id, round, kps)
    }

    fn qc_over_in(epoch: u64, block_id: Hash, round: Round, kps: &[Keypair]) -> QuorumCert {
        let vset = validator_set(kps, 1);
        let sigs: Vec<(NodeId, Vec<u8>)> = kps
            .iter()
            .take(3)
            .map(|k| {
                (
                    k.node_id(),
                    k.sign_bls(
                        Domain::Vote,
                        &azbft_types::vote_digest(&CHAIN, epoch, &block_id, round).0,
                    ),
                )
            })
            .collect();
        QuorumCert {
            block_id,
            round,
            agg: aggregate(&vset, &sigs).unwrap(),
        }
    }

    fn valid_ecc(epoch: u64, r0: u64) -> (EpochChangeCert, ValidatorSet) {
        let (kps, vset) = validators();
        let next = validator_set(&kps[..3], 1);
        let recfg = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch,
            round: Round(r0),
            parent_qc: QuorumCert::genesis(),
            payload_hash: blake3_id(&b"recfg".to_vec()),
            author: vset.leader(Round(r0)),
            reconfig: Some(Reconfig {
                next_set: next,
                evidence: vec![],
                operator_sig: None,
                jail: None,
            }),
        };
        let qc_recfg = qc_over_in(epoch, recfg.id(), Round(r0), &kps);
        let child = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch,
            round: Round(r0 + 1),
            parent_qc: qc_recfg,
            payload_hash: blake3_id(&b"child".to_vec()),
            author: vset.leader(Round(r0 + 1)),
            reconfig: None,
        };
        let qc_child = qc_over_in(epoch, child.id(), Round(r0 + 1), &kps);
        (
            EpochChangeCert {
                reconfig_block: recfg,
                child_block: child,
                commit_qc: qc_child,
            },
            vset,
        )
    }

    #[test]
    fn valid_commit_cert_verifies() {
        let (kps, vset) = validators();
        let b1 = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 0,
            round: Round(5),
            parent_qc: QuorumCert::genesis(),
            payload_hash: blake3_id(&b"b1".to_vec()),
            author: vset.leader(Round(5)),
            reconfig: None,
        };
        let b2 = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 0,
            round: Round(6),
            parent_qc: qc_over(b1.id(), Round(5), &kps),
            payload_hash: blake3_id(&b"b2".to_vec()),
            author: vset.leader(Round(6)),
            reconfig: None,
        };
        let cc = CommitCert {
            block: b1,
            child: b2.clone(),
            commit_qc: qc_over(b2.id(), Round(6), &kps),
        };
        assert!(verify_commit_cert(&CHAIN, &cc, &vset));
        let mut bad = cc.clone();
        bad.commit_qc.agg = BlsAgg::empty(); // empty agg → below quorum
        assert!(!verify_commit_cert(&CHAIN, &bad, &vset));
    }

    #[test]
    fn valid_cert_verifies() {
        let (ecc, vset) = valid_ecc(0, 5);
        assert!(verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
        assert_eq!(ecc.epoch(), 0);
        assert_eq!(ecc.next_set().len(), 3);
    }

    #[test]
    fn reconfig_none_fails() {
        let (mut ecc, vset) = valid_ecc(0, 5);
        ecc.reconfig_block.reconfig = None;
        assert!(!verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
    }

    #[test]
    fn tampered_commit_qc_fails() {
        let (mut ecc, vset) = valid_ecc(0, 5);
        ecc.commit_qc.agg = BlsAgg::empty();
        assert!(!verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
    }

    #[test]
    fn nonconsecutive_rounds_fail() {
        let (kps, _v) = validators();
        let (mut ecc, vset) = valid_ecc(0, 5);
        ecc.child_block.round = Round(8);
        ecc.commit_qc = qc_over(ecc.child_block.id(), Round(8), &kps);
        assert!(!verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
    }

    #[test]
    fn wrong_vset_fails() {
        let (ecc, _vset) = valid_ecc(0, 5);
        let other = validator_set(&(10..=13u64).map(Keypair::from_seed).collect::<Vec<_>>(), 1);
        assert!(!verify_epoch_change_cert(&CHAIN, &ecc, &other, 0));
    }

    #[test]
    fn wrong_expected_epoch_fails() {
        let (ecc, vset) = valid_ecc(0, 5);
        assert!(!verify_epoch_change_cert(&CHAIN, &ecc, &vset, 1));
        assert!(verify_epoch_change_cert(&CHAIN, &ecc, &vset, 0));
    }

    // ===== Checkpoint validation: verify_checkpoint adversarial tests =====

    use azbft_types::Checkpoint;

    /// A validator set built from keypair seeds (stake 1 each).
    fn vset_from_seeds(seeds: &[u64]) -> (Vec<Keypair>, ValidatorSet) {
        let kps: Vec<Keypair> = seeds.iter().copied().map(Keypair::from_seed).collect();
        let vset = validator_set(&kps, 1);
        (kps, vset)
    }

    /// Build a real, cryptographically-valid ECC for `epoch` whose 2-chain is
    /// QC'd by `signer_kps` (the ACTIVE set at `epoch`) and whose reconfig hands
    /// off to `next` (the active set for `epoch+1`). Rounds are arbitrary but
    /// consecutive (R0=5, child=6).
    fn ecc_handoff(epoch: u64, signer_kps: &[Keypair], next: ValidatorSet) -> EpochChangeCert {
        ecc_handoff_reconfiguration(
            epoch,
            signer_kps,
            Reconfig {
                next_set: next,
                evidence: vec![],
                operator_sig: None,
                jail: None,
            },
        )
    }

    fn ecc_handoff_reconfiguration(
        epoch: u64,
        signer_kps: &[Keypair],
        reconfiguration: Reconfig,
    ) -> EpochChangeCert {
        let r0 = 5u64;
        let recfg = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch,
            round: Round(r0),
            parent_qc: QuorumCert::genesis(),
            payload_hash: blake3_id(&format!("recfg-{epoch}")),
            author: NodeId::default(),
            reconfig: Some(reconfiguration),
        };
        let qc_recfg = qc_over_in(epoch, recfg.id(), Round(r0), signer_kps);
        let child = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch,
            round: Round(r0 + 1),
            parent_qc: qc_recfg,
            payload_hash: blake3_id(&format!("child-{epoch}")),
            author: NodeId::default(),
            reconfig: None,
        };
        let qc_child = qc_over_in(epoch, child.id(), Round(r0 + 1), signer_kps);
        EpochChangeCert {
            reconfig_block: recfg,
            child_block: child,
            commit_qc: qc_child,
        }
    }

    /// Build a genesis-anchored chain of `n` epoch boundaries (epoch 0..n) plus a
    /// checkpoint taken at the epoch (n-1)->n boundary. Each epoch e's active set
    /// is seeds `[10+e .. 10+e+4)` (4 validators, quorum 3), so consecutive epochs
    /// have genuinely different sets and the handoff is non-trivial.
    ///
    /// Returns `(genesis_vset, ecc_chain, checkpoint)`. The checkpoint's
    /// commit_cert IS the last ECC's three-tuple (anchor = the reconfig block that
    /// ends epoch n-1), epoch = n, validator_set = the active set for epoch n.
    fn build_chain(n: u64) -> (ValidatorSet, Vec<EpochChangeCert>, Checkpoint) {
        assert!(n >= 1, "epoch-boundary checkpoint needs n>=1");
        // Active set for each epoch e in 0..=n.
        let active: Vec<(Vec<Keypair>, ValidatorSet)> = (0..=n)
            .map(|e| vset_from_seeds(&[10 + e, 11 + e, 12 + e, 13 + e]))
            .collect();
        let genesis_vset = active[0].1.clone();
        let mut chain = Vec::new();
        for e in 0..n {
            // ECC ending epoch e is signed by epoch e's active set; hands off to
            // epoch e+1's active set.
            let signer_kps = &active[e as usize].0;
            let next = active[(e + 1) as usize].1.clone();
            chain.push(ecc_handoff(e, signer_kps, next));
        }
        let last = chain.last().unwrap();
        let cp = Checkpoint {
            height: last.reconfig_block.height,
            epoch: n,
            validator_set: active[n as usize].1.clone(),
            chain_anchor: ChainAnchorV2::from_block(&last.reconfig_block),
            commit_cert: CommitCert {
                block: last.reconfig_block.clone(),
                child: last.child_block.clone(),
                commit_qc: last.commit_qc.clone(),
            },
        };
        (genesis_vset, chain, cp)
    }

    #[test]
    fn valid_checkpoint_adopts() {
        let (genesis_vset, chain, cp) = build_chain(3);
        assert!(verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
        assert_eq!(cp.epoch, 3);
        assert_eq!(&cp.validator_set, chain.last().unwrap().next_set());
    }

    #[test]
    fn epoch_zero_checkpoint_ends_before_the_first_handoff() {
        let (genesis, chain, mut cp) = build_chain(1);
        assert!(verify_checkpoint(&CHAIN, &cp, &genesis, &chain));
        cp.epoch = 0;
        cp.validator_set = genesis.clone();
        assert!(verify_checkpoint_recovery_state(&CHAIN, &cp, &genesis, &[]).is_none());
    }

    #[test]
    fn epoch_zero_checkpoint_requires_both_certified_blocks_in_epoch_zero() {
        let (keys, genesis) = validators();
        let checkpoint = |block_epoch, child_epoch| {
            let (ecc, _) = valid_ecc(0, 5);
            let mut block = ecc.reconfig_block;
            block.reconfig = None;
            block.epoch = block_epoch;
            let mut child = ecc.child_block;
            child.epoch = child_epoch;
            child.height = block.height + 1;
            child.timestamp_ms = block.timestamp_ms + 1;
            child.parent_qc = qc_over_in(block_epoch, block.id(), block.round, &keys);
            let commit_qc = qc_over_in(child_epoch, child.id(), child.round, &keys);
            Checkpoint {
                height: block.height,
                chain_anchor: ChainAnchorV2::from_block(&block),
                epoch: 0,
                validator_set: genesis.clone(),
                commit_cert: CommitCert {
                    block,
                    child,
                    commit_qc,
                },
            }
        };
        assert!(verify_checkpoint(&CHAIN, &checkpoint(0, 0), &genesis, &[]));
        for (block, child) in [(1, 1), (0, 1), (1, 0)] {
            let cp = checkpoint(block, child);
            assert!(!verify_checkpoint(&CHAIN, &cp, &genesis, &[]));
        }
    }

    #[test]
    fn checkpoint_rebuilds_verified_jail_and_consumed_evidence_across_return() {
        let (keys, genesis) = validators();
        let (key_without_last, _) = vset_from_seeds(&[1, 2, 3]);
        let (key_without_first, jailed_set) = vset_from_seeds(&[2, 3, 4]);
        let voter = keys[3].node_id();
        let vote = |block_id| Signed {
            inner: Vote {
                epoch: 0,
                block_id,
                round: Round(1),
                voter,
            },
            sig: keys[3].sign_bls(Domain::Vote, &vote_digest(&CHAIN, 0, &block_id, Round(1)).0),
        };
        let proof = EquivocationProof::new(vote(Hash([1; 32])), vote(Hash([2; 32])));
        let offender = keys[0].node_id();
        let mut chain = vec![
            ecc_handoff_reconfiguration(
                0,
                &keys,
                Reconfig {
                    next_set: genesis.without(&voter),
                    evidence: vec![proof],
                    operator_sig: None,
                    jail: None,
                },
            ),
            ecc_handoff(1, &key_without_last, genesis.clone()),
            ecc_handoff_reconfiguration(
                2,
                &keys,
                Reconfig {
                    next_set: jailed_set.clone(),
                    evidence: vec![],
                    operator_sig: None,
                    jail: Some(JailRecord {
                        offender,
                        until_epoch: 3,
                    }),
                },
            ),
        ];
        let checkpoint = |chain: &[EpochChangeCert], validator_set| {
            let last = chain.last().unwrap();
            Checkpoint {
                height: last.reconfig_block.height,
                epoch: chain.len() as u64,
                validator_set,
                chain_anchor: ChainAnchorV2::from_block(&last.reconfig_block),
                commit_cert: CommitCert {
                    block: last.reconfig_block.clone(),
                    child: last.child_block.clone(),
                    commit_qc: last.commit_qc.clone(),
                },
            }
        };
        let cp = checkpoint(&chain, jailed_set);
        let state = verify_checkpoint_recovery_state(&CHAIN, &cp, &genesis, &chain).unwrap();
        assert_eq!(state.jailed_validators, BTreeMap::from([(offender, 3)]));
        assert_eq!(state.consumed_evidence, BTreeSet::from([(voter, 0, 1)]));

        let mut wrong = chain.clone();
        wrong[2]
            .reconfig_block
            .reconfig
            .as_mut()
            .unwrap()
            .jail
            .as_mut()
            .unwrap()
            .until_epoch = 99;
        assert!(verify_checkpoint_recovery_state(&CHAIN, &cp, &genesis, &wrong).is_none());

        chain.push(ecc_handoff(3, &key_without_first, genesis.clone()));
        let cp = checkpoint(&chain, genesis.clone());
        let state = verify_checkpoint_recovery_state(&CHAIN, &cp, &genesis, &chain).unwrap();
        assert!(state.jailed_validators.is_empty());
        assert_eq!(state.consumed_evidence, BTreeSet::from([(voter, 0, 1)]));
    }

    #[test]
    fn checkpoint_rejects_a_tampered_chain_anchor() {
        let (genesis_vset, chain, mut cp) = build_chain(3);
        cp.chain_anchor.timestamp_ms += 1;
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn checkpoint_rejects_a_height_outside_the_signed_anchor() {
        let (genesis_vset, chain, mut cp) = build_chain(3);
        cp.height += 1;
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn tampered_vset_rejected() {
        let (genesis_vset, chain, mut cp) = build_chain(3);
        // Swap the claimed active set to a different one ⇒ step 2 fails.
        cp.validator_set = vset_from_seeds(&[200, 201, 202, 203]).1;
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn tampered_commit_cert_rejected() {
        let (genesis_vset, chain, mut cp) = build_chain(3);
        // Strip the commit_qc signatures ⇒ step 3 (verify_commit_cert) fails.
        cp.commit_cert.commit_qc.agg = BlsAgg::empty();
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn wrong_epoch_length_mismatch_rejected() {
        let (genesis_vset, chain, cp) = build_chain(3);
        // cp.epoch=3 but pass only a 2-ECC chain ⇒ step 0 length check fails.
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain[..2]));
        // cp.epoch declared smaller than the (correct) chain length ⇒ step 0 fails.
        let mut cp2 = cp.clone();
        cp2.epoch = 2;
        assert!(!verify_checkpoint(&CHAIN, &cp2, &genesis_vset, &chain));
    }

    #[test]
    fn anchor_epoch_self_inconsistent_rejected() {
        // Chain length matches cp.epoch, but the anchor block's epoch is wrong.
        let (genesis_vset, chain, mut cp) = build_chain(3);
        // Anchor (commit_cert.block) is epoch 2 (= cp.epoch-1). Mutate it to epoch
        // 1 — this breaks step 4's `block.epoch == cp.epoch-1` check. (We mutate a
        // standalone field copy so the ECC chain itself is untouched and step 1
        // still passes; step 3 verify_commit_cert would also fail on the mutated
        // block, but step 4 is the documented guard for anchor self-consistency.)
        cp.commit_cert.block.epoch = 1;
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn broken_ecc_chain_gap_rejected() {
        let (genesis_vset, mut chain, cp) = build_chain(3);
        // Drop the middle ECC (epoch 1) and duplicate epoch 0 to keep length=3:
        // chain becomes [e0, e0, e2] — length matches cp.epoch but epoch labels
        // are 0,0,2 not 0,1,2 ⇒ step 1's expected_epoch=k binding rejects at k=1.
        chain[1] = chain[0].clone();
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn out_of_order_ecc_chain_rejected() {
        let (genesis_vset, mut chain, cp) = build_chain(3);
        // Swap epoch-0 and epoch-1 ECCs ⇒ first ECC has epoch 1 != expected 0,
        // AND it isn't signed by genesis_vset ⇒ step 1 fails immediately.
        chain.swap(0, 1);
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
    }

    #[test]
    fn forged_chain_from_genesis_rejected() {
        // An attacker fabricates a full chain signed by THEIR OWN keys (seeds
        // 900..), anchored on an attacker-controlled genesis. It is internally
        // self-consistent, but presented to a node whose REAL genesis set is
        // seeds 10.. it must be rejected: step 1's first verify_epoch_change_cert
        // checks the attacker's commit_qc against the real genesis set and fails
        // (no historical majority private keys ⇒ no chain forks from the real root).
        let attacker_genesis = vset_from_seeds(&[900, 901, 902, 903]).1;
        let real_genesis = vset_from_seeds(&[10, 11, 12, 13]).1;
        let active: Vec<(Vec<Keypair>, ValidatorSet)> = (0..=2u64)
            .map(|e| vset_from_seeds(&[900 + e, 901 + e, 902 + e, 903 + e]))
            .collect();
        let mut forged_chain = Vec::new();
        for e in 0..2u64 {
            forged_chain.push(ecc_handoff(
                e,
                &active[e as usize].0,
                active[(e + 1) as usize].1.clone(),
            ));
        }
        let last = forged_chain.last().unwrap().clone();
        let forged_cp = Checkpoint {
            height: last.reconfig_block.height,
            epoch: 2,
            validator_set: active[2].1.clone(),
            chain_anchor: ChainAnchorV2::from_block(&last.reconfig_block),
            commit_cert: CommitCert {
                block: last.reconfig_block.clone(),
                child: last.child_block.clone(),
                commit_qc: last.commit_qc.clone(),
            },
        };
        // Internally self-consistent against the attacker's own genesis…
        assert!(verify_checkpoint(
            &CHAIN,
            &forged_cp,
            &attacker_genesis,
            &forged_chain
        ));
        // …but rejected against the real genesis root.
        assert!(!verify_checkpoint(
            &CHAIN,
            &forged_cp,
            &real_genesis,
            &forged_chain
        ));
    }

    #[test]
    fn anchor_not_reconfig_rejected() {
        // cp.epoch>0 requires the anchor to be the last ECC's reconfig block.
        // Point the checkpoint's commit_cert at a NON-reconfig 2-chain (a plain
        // committed block) signed by the correct epoch-1 active set. The anchor
        // is then NOT equal to the last ECC's reconfig block → step-3 identity
        // check rejects (and the reconfig.is_some() guard would too). The
        // commit_cert is itself cryptographically valid for epoch-1's set, so the
        // ONLY reason for rejection is the anchor/reconfig binding — not a bad sig.
        let (genesis_vset, _chain, mut cp) = build_chain(2);
        // Epoch 1 (= cp.epoch-1) active set = seeds [11,12,13,14] (build_chain's
        // active[1]). It signs a plain 2-chain.
        let (kps, signer) = vset_from_seeds(&[11, 12, 13, 14]);
        let b1 = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 1,
            timestamp_ms: 1,
            epoch: 1,
            round: Round(9),
            parent_qc: QuorumCert::genesis(),
            payload_hash: blake3_id(&b"plain1".to_vec()),
            author: NodeId::default(),
            reconfig: None, // NOT a reconfig block
        };
        let b2 = Block {
            header_version: BLOCK_HEADER_VERSION_V2,
            height: 2,
            timestamp_ms: 2,
            epoch: 1,
            round: Round(10),
            parent_qc: qc_over_in(1, b1.id(), Round(9), &kps),
            payload_hash: blake3_id(&b"plain2".to_vec()),
            author: NodeId::default(),
            reconfig: None,
        };
        cp.height = b1.height;
        cp.chain_anchor = ChainAnchorV2::from_block(&b1);
        cp.commit_cert = CommitCert {
            block: b1,
            child: b2.clone(),
            commit_qc: qc_over_in(1, b2.id(), Round(10), &kps),
        };
        // Sanity: the commit_cert IS valid for epoch-1's signer set (rejection is
        // purely the anchor/reconfig binding, not a signature failure).
        assert!(verify_commit_cert(&CHAIN, &cp.commit_cert, &signer));
        assert!(!verify_checkpoint(
            &CHAIN,
            &cp,
            &genesis_vset,
            &cp_chain_for(&cp, &genesis_vset)
        ));
    }

    /// Rebuild the (correct) ECC chain for a checkpoint produced by build_chain,
    /// so a test can mutate cp.commit_cert independently while keeping the chain
    /// intact (the chain's last ECC still describes the true anchor).
    fn cp_chain_for(cp: &Checkpoint, _genesis: &ValidatorSet) -> Vec<EpochChangeCert> {
        // build_chain(n) is deterministic; reconstruct its chain for cp.epoch.
        let (_g, chain, _cp) = build_chain(cp.epoch);
        chain
    }

    // ===== BLS proof-of-possession validation during checkpoint adoption =====

    /// Build a 1-epoch genesis-anchored checkpoint (epoch 0 → 1) whose single ECC
    /// hands off to a `next_set` carrying a BLS column on every member.
    /// `pop_valid` selects whether member 0's proof-of-possession matches its own
    /// BLS key (accept) or is borrowed from an unrelated BLS key (rogue-key
    /// forgery → reject on adoption).
    ///
    /// Genesis set (epoch 0, the signer of the ECC) and all QCs stay secp — only
    /// the *adopted* committee for epoch 1 carries BLS keys, isolating the PoP
    /// gate from the forming scheme (the gate is CONTENT-driven). The checkpoint's
    /// `validator_set` is set to the same adopted committee so step 2 (vset match)
    /// passes; rejection, when it happens, is purely the PoP gate.
    fn checkpoint_with_bls_next_set(
        pop_valid: bool,
    ) -> (ValidatorSet, Vec<EpochChangeCert>, Checkpoint) {
        use azbft_crypto::bls::BlsSecretKey;
        // Epoch-0 active set (signer of the ECC), secp-only.
        let (gen_kps, genesis_vset) = vset_from_seeds(&[10, 11, 12, 13]);
        // Epoch-1 committee with BLS columns (4 validators, quorum 3).
        let next_seeds = [20u64, 21, 22, 23];
        let next_members: Vec<Member> = next_seeds
            .iter()
            .enumerate()
            .map(|(i, &seed)| {
                let k = Keypair::from_seed(seed).secp;
                let bsk = BlsSecretKey::from_seed(800 + i as u64);
                let pop = if !pop_valid && i == 0 {
                    BlsSecretKey::from_seed(515_151)
                        .prove_possession()
                        .to_bytes()
                        .to_vec()
                } else {
                    bsk.prove_possession().to_bytes().to_vec()
                };
                Member::new(
                    k.node_id(),
                    k.pubkey_bytes(),
                    bsk.public().to_bytes().to_vec(),
                    pop,
                    1u64,
                )
            })
            .collect();
        let next = ValidatorSet::new_members(next_members);
        // ECC ending epoch 0, signed by the genesis set, handing off to `next`.
        let ecc = ecc_handoff(0, &gen_kps, next.clone());
        let cp = Checkpoint {
            height: ecc.reconfig_block.height,
            epoch: 1,
            validator_set: next.clone(),
            chain_anchor: ChainAnchorV2::from_block(&ecc.reconfig_block),
            commit_cert: CommitCert {
                block: ecc.reconfig_block.clone(),
                child: ecc.child_block.clone(),
                commit_qc: ecc.commit_qc.clone(),
            },
        };
        (genesis_vset, vec![ecc], cp)
    }

    #[test]
    fn checkpoint_adopts_next_set_with_valid_pop() {
        // Accept counterpart: a checkpoint rolling into a BLS-keyed committee with
        // valid PoPs verifies exactly like a secp-only one.
        let (genesis_vset, chain, cp) = checkpoint_with_bls_next_set(true);
        assert!(
            verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain),
            "checkpoint handing off to a BLS committee with valid PoPs must verify"
        );
    }

    #[test]
    fn checkpoint_rejects_next_set_with_invalid_pop() {
        // A peer presents a checkpoint that rolls the chain into a committee
        // carrying a rogue BLS key (member 0's PoP is for a different key). The
        // ECC's 2-chain crypto is valid (secp QCs over the genesis set) and the
        // claimed validator_set matches the adopted set, so the ONLY reason to
        // reject is the failed proof-of-possession — closing the rogue-key hole on
        // checkpoint adoption. CONTENT-driven, independent of forming scheme.
        let (genesis_vset, chain, cp) = checkpoint_with_bls_next_set(false);
        assert!(
            !verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain),
            "checkpoint handing off to a committee with a forged PoP must be rejected (rogue-key defense)"
        );
    }

    #[test]
    fn i1_same_selection_chain_coverage_mismatch_rejected() {
        // Adversarial selection test: a chain whose LENGTH equals cp.epoch but whose epoch
        // labels are shifted (1..=cp.epoch instead of 0..cp.epoch). verify must
        // reject — proving the ECC sequence selection is uniquely determined (the
        // apply path will roll the SAME sequence verify accepted, so a chain
        // verify rejects can never be applied).
        let (genesis_vset, _chain, cp) = build_chain(3);
        // Build a length-3 chain labelled epochs 1,2,3 (active sets shifted up).
        let active: Vec<(Vec<Keypair>, ValidatorSet)> = (1..=4u64)
            .map(|e| vset_from_seeds(&[10 + e, 11 + e, 12 + e, 13 + e]))
            .collect();
        let mut shifted = Vec::new();
        for idx in 0..3usize {
            let e = (idx as u64) + 1; // epochs 1,2,3
            shifted.push(ecc_handoff(e, &active[idx].0, active[idx + 1].1.clone()));
        }
        // Length is 3 == cp.epoch, so step 0 passes, but step 1 expects epoch 0
        // at k=0 while shifted[0].epoch == 1 ⇒ rejected.
        assert!(!verify_checkpoint(&CHAIN, &cp, &genesis_vset, &shifted));
    }

    #[test]
    fn checkpoint_rejects_a_genesis_set_without_valid_proofs_of_possession() {
        // The chain is otherwise valid: the ECCs are signed by the genesis
        // members' real keys. Only the trust root's proof of possession is bad.
        let (genesis_vset, chain, cp) = build_chain(1);
        assert!(verify_checkpoint(&CHAIN, &cp, &genesis_vset, &chain));
        let mut members = genesis_vset.members().to_vec();
        members[3].bls_pop = azbft_crypto::bls::BlsSecretKey::from_seed(4_242)
            .prove_possession()
            .to_bytes()
            .to_vec();
        let bad_root = ValidatorSet::new_members(members);
        assert!(!verify_checkpoint(&CHAIN, &cp, &bad_root, &chain));
    }
}
