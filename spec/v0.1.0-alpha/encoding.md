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
vote_digest    = blake3_id((chain, epoch, block_id, round))
timeout_digest = blake3_id((chain, TimeoutInfo))
TimeoutInfo    = { epoch: u64, round: Round, high_qc_round: Round,
                   high_tip_round: Round }
```

`high_tip_round` is reserved and MUST be `0` in this protocol version.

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

Tags 4, 7 and 8 are reserved Host-extension domains and are absent unless the
`host-extensions` feature is explicitly enabled.

The domain-separated digest is:

```text
signing_digest(domain, message) = BLAKE3(domain_tag || message)
```

secp256k1 signatures are deterministic ECDSA signatures over that 32-byte
prehash. BLS signatures use BLS12-381 min-pk with signatures in G2 and apply the
same domain-separated message bytes through the implementation's fixed ciphersuite.

A validator holds a secp256k1 identity key (its `NodeId`, proposals) and a
BLS12-381 vote key (votes, timeouts and application-hash votes).

## Signed preimages

- Proposal (secp256k1 identity key): `BORSH((chain, Proposal))` in the
  Proposal domain.
- Vote and QC contribution (BLS vote key): the 32 raw bytes of
  `vote_digest(chain, epoch, block_id, round)` in the Vote domain.
- Timeout and TC contribution (BLS vote key): the 32 raw bytes of
  `timeout_digest(chain, TimeoutInfo)` in the Timeout domain.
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
  high_qc }` with `TcGroup { high_qc_round, high_tip_round, signers }`. Groups
  are non-empty, strictly ascending by `(high_qc_round, high_tip_round)` and
  pairwise disjoint; every statement has `high_qc_round < round` and
  `high_tip_round = 0`; the union holds quorum stake; `agg_sig` verifies as one
  aggregate over each group's distinct `timeout_digest`; and `high_qc` is a
  valid QC (or the genesis QC) whose round equals the largest `high_qc_round`.

A member public key is a 48-byte compressed key and its proof of possession is
a 96-byte signature. Every member of an adopted validator set MUST carry a BLS
key with a valid proof of possession; a set that does not is rejected.

Changing any canonical bytes above requires a versioned compatibility
disclosure.

## Header version

Blocks in this specification use `header_version = 2`. Receivers reject other
versions. Height must increment exactly; timestamps must increase, must not
advance more than 60,000 ms from their parent, and on the live path must not be
more than 5,000 ms ahead of the receiver wall clock.
