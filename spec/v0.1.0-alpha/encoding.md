# Canonical Encoding and Cryptography

## Integer and byte order

All protocol structures use Borsh canonical encoding. Fixed-width integers use
Borsh little-endian encoding. Vector lengths and enum discriminants follow
Borsh. Struct fields are encoded in declaration order. Implementations MUST NOT
substitute JSON, platform-native layout or unordered-map iteration in a signed
or hashed preimage.

`Hash` is 32 bytes, `NodeId` is 20 bytes and `Round` is a Borsh-encoded `u64`.
A `NodeId` is the first 20 bytes of `BLAKE3(secp256k1_public_key_bytes)`.

## Identifiers and inner digests

For a Borsh-serializable value `x`, and `chain` the 32-byte genesis hash of
the chain:

```text
blake3_id(x)   = BLAKE3(BORSH(x))
block_id       = blake3_id(Block)
vote_digest            = blake3_id((chain, epoch, block_id, round))
timeout_digest         = blake3_id((chain, TimeoutInfo))
no_endorsement_digest  = blake3_id((chain, NoEndorsement))
TimeoutInfo            = { epoch: u64, round: Round, high_qc_round: Round,
                           high_tip_round: Round }
NoEndorsement          = { epoch: u64, round: Round, tip_qc_round: Round }
```

A vote's `round` is the round it was cast in. `TimeoutInfo` encodes the
signer's rank: `high_tip_round = 0` for a QC rank `Qc(high_qc_round)`;
otherwise the tip rank `Tip(high_tip_round, high_qc_round)` with
`high_qc_round < high_tip_round <= round`. In both cases
`high_qc_round < round`.

The block identifier therefore commits to header version, height, timestamp,
epoch, round, parent QC, payload hash, author and optional reconfiguration.

## Signing domains

Consensus signing uses a one-byte stable domain tag:

| Domain | Tag |
|---|---:|
| Vote | 1 |
| Timeout | 2 |
| Proposal | 3 |
| Reconfiguration | 5 |
| Application hash | 6 |
| No-endorsement | 9 |
| Tip | 10 |
| Round recovery | 11 |

Tags 4, 7 and 8 are reserved Host-extension domains and are absent unless the
`host-extensions` feature is explicitly enabled.

The domain-separated digest is:

```text
signing_digest(domain, message) = BLAKE3(domain_tag || message)
```

secp256k1 signatures are deterministic ECDSA signatures over that 32-byte
prehash. BLS signatures use BLS12-381 min-pk with signatures in G2 and apply the
same domain-separated message bytes through the implementation's fixed ciphersuite.

A validator holds a secp256k1 identity key (its `NodeId`, proposals, tips and
round-recovery requests) and a BLS12-381 vote key (votes, tip votes, timeouts,
no-endorsements and application-hash votes).

## Signed preimages

- Proposal (secp256k1 identity key): `BORSH((chain, Proposal))` in the
  Proposal domain.
- Vote and QC contribution (BLS vote key): the 32 raw bytes of
  `vote_digest(chain, epoch, block_id, round)` in the Vote domain.
- Timeout and TC contribution (BLS vote key): the 32 raw bytes of
  `timeout_digest(chain, TimeoutInfo)` in the Timeout domain. A tip vote is a
  vote for the tip's block id at the timeout's round.
- No-endorsement and NEC contribution (BLS vote key): the 32 raw bytes of
  `no_endorsement_digest(chain, NoEndorsement)` in the No-endorsement domain.
- Tip (author's identity key): `BORSH((chain, epoch, block_id))` in the Tip
  domain.
- Round recovery (leader's identity key): `BORSH((chain, RoundRecovery))` in
  the Round-recovery domain.
- Reconfiguration (operator keys): `BORSH((chain, next_set, epoch))`, or
  `BORSH((chain, next_set, epoch, jail))` when a jail record is present, in the
  Reconfiguration domain.
- Application-hash statements: their canonical statement bytes in the
  Application-hash domain.

A signature from one domain MUST NOT verify in another domain, and a signature
bound to one genesis hash MUST NOT verify on another chain.

## Certificate encoding

Every certificate is a BLS12-381 aggregate. A signer set is a `SignerBitmap`:
a byte vector over the indices of the validator set's members (sorted by
`NodeId`), bit `i` being bit `i mod 8` of byte `i div 8`. Its only valid
encoding for a set of `n` members has exactly `ceil(n / 8)` bytes and no bit at
or above `n`.

- `BlsAgg { agg_sig: [u8; 96], signers: SignerBitmap }` carries one aggregate
  over a single message (QCs and application-hash certificates). Verification
  requires a canonical bitmap, quorum stake and one fast-aggregate-verify.
- `TimeoutCert { epoch, round, groups: Vec<TcGroup>, agg_sig: [u8; 96],
  high_extend: HighExtend }` with `TcGroup { high_qc_round, high_tip_round,
  signers }` and `HighExtend = Qc(QuorumCert) | Tip(Tip)`. Groups are
  non-empty, strictly ascending by `(high_qc_round, high_tip_round)` and
  pairwise disjoint; every statement is well formed for `round`; the union
  holds quorum stake; `agg_sig` verifies as one aggregate over each group's
  distinct `timeout_digest`; and `high_extend` has exactly the highest rank
  among the groups and is itself valid (a QC of the epoch or the genesis QC;
  or a valid tip of the epoch).
- `NoTipCert { epoch, round, groups, agg_sig, high_qc }`: the same signature
  structure, whose highest rank is the QC rank of `high_qc`. It justifies a
  fresh block on `high_qc` in round `round + 1`.
- `NoEndorsementCert { msg: NoEndorsement, agg: BlsAgg }`: quorum stake over
  `no_endorsement_digest`.

## Messages

```text
Tip              = { block: Block, author_sig: bytes,
                     fresh: Option<FreshCert> }
FreshCert        = Nec(NoEndorsementCert) | NoTip(NoTipCert)
Proposal         = { epoch, round, tip: Tip, last_round_tc: Option<TimeoutCert> }
Timeout          = { info: TimeoutInfo, high_extend: HighExtend,
                     tip_vote: Option<[u8; 96]>, sender: NodeId }
RoundRecovery    = { epoch, round, tc: TimeoutCert }
NoEndorsementVote = { msg: NoEndorsement, sender: NodeId }
ConsensusMessage = Proposal(Signed<Proposal>) | Vote(Signed<Vote>)
                 | Timeout(Signed<Timeout>) | RoundRecovery(Signed<RoundRecovery>)
                 | NoEndorsement(Signed<NoEndorsementVote>)
```

A `Signed<Timeout>` carries the BLS signature over its `info`; the tip vote is
a separate signature. A `Signed<NoEndorsementVote>` carries the BLS signature
over its `msg`.

A member public key is a 48-byte compressed key and its proof of possession is
a 96-byte signature. Every member of an adopted validator set MUST carry a BLS
key with a valid proof of possession; a set that does not is rejected.

Changing any canonical bytes above requires a versioned compatibility
disclosure.

## Header version

Blocks in this specification use `header_version = 2`. Receivers reject other
versions. Height must increment exactly; timestamps must increase and must not
advance more than 60,000 ms from their parent. On the live path a timestamp
must also not be more than 5,000 ms ahead of the receiver wall clock and, for a
fresh proposal, not earlier than the receiver wall clock minus 30,000 ms or the
parent timestamp plus 60,000 ms, whichever is earlier. Replay applies only the
parent checks. See `docs/block-time.md`.
