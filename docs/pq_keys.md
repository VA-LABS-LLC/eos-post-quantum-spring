# Post-quantum account keys (`PQ_KEYS`, prototype)

**alcor-chain.** This file is shared with the branch `spring`. On alcor-chain, key and signature indices 3
and 4 are EM and ED, so the post-quantum types are 5 ML-DSA-65, 6 SLH-DSA-SHA2-128s, 7 FN-DSA-512, 8 FN-DSA-1024,
9 ML-DSA-44, 10 ML-DSA-87 and 11 to 13 the candidates; where this file gives indices, they are Spring's (3 to 11), two lower. Key and
signature strings are the same but the packed indices differ, so a signed transaction is not portable between the two
chains. Blocks come every 200 ms, 30 per producer turn (Spring: 500 ms, 12). Feature descriptions and digests are the
same on both. Measurements and runs are of the Spring branch unless they say alcor-chain.

Two key types are added behind the `PQ_KEYS` protocol feature:

| | ML-DSA-65 | SLH-DSA-SHA2-128s |
|---|---|---|
| Standard | FIPS 204 | FIPS 205 |
| Public key | 1952 B | 32 B |
| Key id (what authorities store; `public_key_type`) | SHA-256 of the public key, 32 B | the public key itself, 32 B |
| Signature | 3309 B | 7856 B |
| Packed public key (`public_key_type`) | 1 + 32 B | 1 + 32 B |
| Packed signature (carries the full public key) | 1 + 1952 + 3309 B | 1 + 32 + 7856 B |
| Variant index (public key, signature) | 3 | 4 |
| Variant index (private key) | 2 | 3 |
| String prefixes | `PUB_MLDSA65_`, `SIG_MLDSA65_`, `PVT_MLDSA65_` | `PUB_SLHDSA128S_`, `SIG_SLHDSA128S_`, `PVT_SLHDSA128S_` |

Signatures are made over the transaction digest with the FIPS "pure" interface and an empty
context string. A signature carries its full public key; "recovering" a key means verifying the signature
against that key and returning its key id only if verification succeeds. Under `PQ_KEYS` alone, PQ keys are
account keys only: they are refused in proposed producer schedules, before and after its activation, and as the
genesis key. Block signing with them needs `PQ_BLOCK_SIGNING_KEYS` (see the last section).

## Key ids

Authorities, `public_key_type` values, `PUB_MLDSA65_...` strings and `recover_key` results hold a 32-byte
key id, not the full key. For ML-DSA-65 the id is `SHA-256(encoded public key)`; for SLH-DSA-SHA2-128s,
whose public key is already 32 B, the id is the key. The authority check is unchanged: it compares the
recovered id with the ids in the authority, as it compares K1 keys today.

- Chain state: a permission with an ML-DSA-65 key costs the same RAM as one with a K1 key (33 B per key
  instead of 1953 B). The full key is paid for as NET, in each signature.
- Binding: a different key with the same id needs a SHA-256 second preimage (2^256 work, 2^128 with
  Grover's algorithm). The variant index keeps ids of different algorithms apart.
- Wallets keep the full key (it follows from the private key) and show the id as the public key.
- Trade-off: more NET, less RAM. This follows a design tested on WAX; the earlier version of this
  prototype stored the full 1952-byte key in chain state as well, and so paid for it twice.

A key id cannot be checked for well-formedness, so any 32 bytes are accepted as an ML-DSA-65 key in an
authority (a K1 key, by contrast, must be a point on the curve). An id nobody has a key for never matches,
like an authority naming a K1 key whose private key nobody holds.

## Consensus dependency on BoringSSL

Whether a PQ signature verifies decides whether a transaction is valid, so every node must accept and
reject exactly the same signatures. Verification is done by the BoringSSL already vendored at
`libraries/libfc/libraries/boringssl/bssl`, pinned to

    2587c4974dbe9872451151c8e975f58567a1ce0d  (2024-10-15)

Treat this pin as part of consensus once `PQ_KEYS` is active:

- Do not change the submodule commit in a release without reviewing every upstream change under
  `crypto/mldsa/` and `crypto/slhdsa/` (since late 2024: `crypto/fipsmodule/mldsa/` and
  `crypto/fipsmodule/slhdsa/`, and the hash code they use) since the pin, and stating in the
  release notes whether verification results can differ.
- A change that makes verification stricter or looser is a consensus change, even if upstream calls
  it a bug fix. It needs a protocol feature, like any other rule change.
- Run `libraries/libfc/test/test_fc -t pq_vectors` and `-t pq_keys`, and `unittests/unit_test -t pq_keys_tests`,
  on the new commit. The vectors are:
  - NIST ACVP sigVer, external/pure, for both parameter sets (`libraries/libfc/test/crypto/vectors/`,
    source and file hashes in each file's header);
  - Wycheproof ML-DSA-65 verify vectors and NIST ACVP keyGen vectors, read from the BoringSSL tree itself;
  - newer Wycheproof ML-DSA-65 vectors from upstream (verify vectors, and the valid signatures of the
    sign vectors), copied into `libraries/libfc/test/crypto/vectors/` with their source in the header.
- Upstream changes to signing or key generation (for example constant-time fixes) do not affect
  consensus, since other nodes only verify, but they matter for keosd and wallets, and for producers that
  sign blocks with a post-quantum key (`PQ_BLOCK_SIGNING_KEYS`): a producer checks its own block before
  sending it, so a signing regression makes it lose every block it produces.

Only the `MLDSA65_*` and `SLHDSA_SHA2_128S_*` functions are used; see
`libraries/libfc/src/crypto/elliptic_pq.cpp`.

### Upstream review, 2026-12-06

Reviewed upstream `3ee9d4fa365890a2d180ee809764895c8e4f007f` (2026-12-05) against the pin. The pin is an
ancestor; 2242 commits since, 83 of them touching ML-DSA or SLH-DSA.

- No commit changes which signatures verify. The three closest to verification were read in full:
  - `63c8e81ac` constant-time `% 5` in key-generation sampling: same result, signing side only;
  - `0b423828a` SLH-DSA: reorders a `BSSL_CHECK` with its shift: no change in behaviour;
  - `91c913d1e` declassifies the t0/t1 check on private keys: private-key parsing only.
- The arithmetic and hashing refactors on the verify path are for speed and keep the same output:
  `21544c52b` (modular operations), `a074f282d` (lazy NTT reduction), `b6981118a` (lazy reduction,
  parallel ExpandMask), `8f2554dc3` (`reduce_once` by add-masked-prime), `ff43c4eb7` (s1/s2/t0 in NTT
  form, signing side), `af41e135b` (SLH-DSA-SHA2 PK.seed SHA-256 state computed once per operation).
- The rest are the C++ port, the move into the FIPS module, namespaces, self tests, new APIs
  (ML-DSA-44/87, external mu, prehash, SLH-DSA-SHAKE), EVP integration and comments.
- Checked by running upstream's newest vectors against the pinned code: all 210 Wycheproof ML-DSA-65
  verify cases (79 valid; including 50 infinity-norm violations and 49 zero public keys) and all 147
  valid signatures from the Wycheproof sign vectors give upstream's expected result. Upstream's
  SLH-DSA-SHA2-128s sigVer vectors are byte-identical to the pinned ones.

A later bump would bring the verification speed-ups (upstream reports ML-DSA verify 38-57% faster on
x86 after `21544c52b`). It must still follow the rules above.

## FN-DSA (Falcon), `PQ_FNDSA_PRESTANDARD`

FN-DSA has the smallest signatures and the fastest verification of the three post-quantum schemes here, which
is why it is the one proposed for everyday account keys. ML-DSA-65 and SLH-DSA-SHA2-128s stay available under
`PQ_KEYS` as the options with a final standard.

**FIPS 206 (FN-DSA) is not final and has no public draft.** In September 2026 NIST announced changes to the
planned standard (fixed-point arithmetic) and has not published a date. What this feature fixes in consensus is
the pinned c-fn-dsa commit below, not FIPS 206:

- Once activated, key types 5 and 6 keep this exact verification rule for good; accounts using them keep
  working whatever the final standard says.
- If the final FIPS 206 verifies differently, it needs new key types behind a new protocol feature. Hardware
  wallets and HSMs can be expected to implement only the final standard.
- Whether to activate before FIPS 206 is final is a decision for block producers; the feature is separate from
  `PQ_KEYS` so that `PQ_KEYS` can be activated on its own.

`PQ_FNDSA_PRESTANDARD` depends on `PQ_KEYS` and adds two key types with the same rules as ML-DSA-65:

| | FN-DSA-512 (index 5) | FN-DSA-1024 (index 6) |
|---|---|---|
| NIST security category | 1 | 5 |
| Encoded public key | 897 B | 1793 B |
| Signature (fixed length, padded) | 666 B | 1280 B |
| Key id (what authorities store) | SHA-256 of the key, 32 B | SHA-256 of the key, 32 B |
| Packed signature (index + key + signature) | 1 + 897 + 666 = 1564 B | 1 + 1793 + 1280 = 3074 B |
| Private key (wallet only) | 1345 B signing key + 897 B public key | 2369 B + 1793 B |

- Code: [c-fn-dsa](https://github.com/pornin/c-fn-dsa) by Thomas Pornin, commit
  `1b858880dcac091b5e5f84f0e4d8617c35ba1392` (2026-09-21, before the NIST announcement), Unlicense, copied
  unmodified into `libraries/libfc/libraries/c-fn-dsa` (only the library files and the upstream self test
  `test_fndsa`, which checks key generation, signing and verification against known answers).
- Message: the 32-byte transaction digest, raw (no pre-hash identifier), empty context — the same input
  ML-DSA-65 signs. As with ML-DSA-65, the 256-bit digest caps collision resistance at about 128 bits.
- Verification is integer-only and deterministic; c-fn-dsa selects an AVX2 or a portable path at run time,
  and both are checked against the same known answers. Signing uses floating point; it runs in wallets, and in
  `nodeos` for a producer whose block signing key is FN-DSA (`PQ_BLOCK_SIGNING_KEYS`).
- Second implementation: NIST and Wycheproof publish no FN-DSA vectors yet. `test_fc -t pq_vectors`
  (`fndsa_host_vectors_draft1`) runs the draft FIPS 206 vectors of eosrio/antelope-rust (draft 1,
  commit `52fa1a9e9c61852cb8cc281ec59e3c70d10d32ab`, `fndsa_verify.json`, kept unchanged as
  `libraries/libfc/test/crypto/vectors/host_vectors_fndsa_verify.json`, SHA-256 checked by the test). They
  were made with the `fn-dsa` 0.4.0 Rust crate, by the same author as c-fn-dsa, in the same mode (raw message,
  empty context). 32 of the 51 cases apply here: 9 valid signatures (each also checked to fail on a changed
  message), 12 tampered or malformed ones, and 11 wrong key or signature sizes. The other 19 test that
  file's contract host function (`env.fndsa_verify`: wasm memory bounds, its 64 KiB message cap, and a
  `key_hint || signature` wire form); all 51 run as contract calls under `PQ_FNDSA_VERIFY` below.
- c-fn-dsa cannot derive the public key from the signing key, so a private key is stored as both, and the two
  halves are checked against each other (the signing key ends with a hash of the public key) before use.
- FN-DSA keys can be block signing keys only once `PQ_BLOCK_SIGNING_KEYS` is active as well (see the last section).

### Measurements (test server, x86-64, 2026-12-12; c-fn-dsa uses AVX2 there)

Feature digest of `PQ_FNDSA_PRESTANDARD`: `b85c8619c13edc487463b8e1a53dd8d3c01492856b60366ebb1c7a48dfc46ce5`.

| Key | Packed signature | Signature string | Verify (`test_fc`, µs) | Transfer billed CPU (µs, median of 21, eos-vm-jit) | Billed NET (B) |
|---|---|---|---|---|---|
| K1 | 66 B | 101 chars | 63 (recover) | 224 | 136 |
| ML-DSA-65 | 5262 B | 7202 chars | 396 | 414 | 1184 |
| SLH-DSA-SHA2-128s | 7889 B | 10793 chars | 1228 | 803 | 1720 |
| FN-DSA-512 | 1564 B | 2153 chars | 27 | 210 | 448 |
| FN-DSA-1024 | 3074 B | 4216 chars | 52 | 248 | 752 |

Billed CPU is wall-clock for the whole transfer on a shared server and is noisy; the verify column is the
signature check alone. Account RAM with any of these keys equals the same account with a K1 key.

Rerun on 2026-12-13 after the feature was renamed `PQ_FNDSA_PRESTANDARD` (verification code unchanged): the
full `unittests` and `test_fc` suites pass (151 of 151), the demo passes 32 of 32 checks, and the billed CPU
medians were K1 241, ML-DSA-65 436, SLH-DSA-SHA2-128s 896, FN-DSA-512 210, FN-DSA-1024 236 µs.

### Follow-up runs (test server, 2026-12-14 and 12-15)

Two cases added to `unittests/pq_keys_tests.cpp` (36 cases now; no errors on an OC build of this branch's sources
under `--eos-vm-jit` and `--eos-vm-oc`):

- `bad_signature_in_block` (legacy consensus and Savanna): a producer's block is cloned with the last
  transaction's signature altered (one flipped bit; a signature by a key the account does not have; no
  signature), the merkle root recomputed and the block re-signed, then pushed to a second node. For K1,
  ML-DSA-65, SLH-DSA-SHA2-128s, FN-DSA-512 and FN-DSA-1024 every altered block is refused
  (`unsatisfied_authorization`; `assert_exception` for a flipped bit in a PQ signature), the node stays on its
  head and then accepts the honest block.
- `fndsa1024_owner_fndsa512_active`: an account with an FN-DSA-1024 owner key and an FN-DSA-512 active key. The
  active key does active's work and cannot replace the owner key; the owner key does not sign as active;
  declared as owner it replaces the active key and then itself, and each replaced key stops working.

A multi-node test (`tests/pq_keys_multinode_test.py`, kept on an experiment branch that is not published: Savanna,
4 producer/finalizer nodes, 2 API nodes, a node that joins late, `eosio.msig`, replay) was run against a build
of this branch's sources alone: 46 of 46 checks without OC and with OC enabled on two nodes. Billed by the
producers (median of 21, µs / B): K1 201 / 136, ML-DSA-65 382 / 1168, SLH-DSA-SHA2-128s 1314 / 1696, FN-DSA-512
192 / 432, FN-DSA-1024 206 / 736. The SLH-DSA median moved between about 840 and 1450 µs from run to run on this
machine; the others stayed within about 10%.

The rest of Spring's suite was run on an OC build of the experiment branch (this branch plus one experimental
key type), not of this branch alone: `ctest -R "_unit_test|test_fc"` 228 of 228, `nonparallelizable_tests` 104
of 104, `long_running_tests` 30 of 33. The three failures are the tests that start 21 producer nodes
(`transition_to_if_lr`, `auto_bp_peering_if_test`, `auto_bp_gossip_peering_test`) on a 6-core machine with the
container capped at 8.5 GB; their logs show late blocks and timeouts and no error about signatures, keys or
authorization, but they were not run on an unmodified Spring 1.2.2 build on the same machine, so the cause is
not established.

On 2026-12-15 the unit and integration parts were rerun on an OC build of this branch alone: `ctest -R
"_unit_test|test_fc"` 228 of 228, and `nonparallelizable_tests` plus the multi-node test above 105 of 105. The
long-running tests were not rerun on it.

Jungle4, 2026-12-15 04:15 to 12-16 04:15 UTC: `nodeos` from that build (before `PQ_FNDSA_VERIFY` was added),
none of the new features active on that network, `--wasm-runtime eos-vm-jit`, started from an EOS Nation snapshot with six public Jungle4 peers. Every 10 minutes the id of its last irreversible block was
compared with EOS Nation's public API for the same block number: 144 of 144 matched (blocks 302662787 to
302835214), the head was at most 6 blocks behind, and the log had one error line in 24 hours (a peer reset
the p2p connection). This shows the changed node follows a live Antelope network while the features are not
active; it does not test the new keys there.

Not run: the three 21-node tests on a larger machine or against an unmodified build, nodes on different
machines, a public testnet with the features active, a throughput test with PQ transactions, hardware signers, and no review
by anyone else. A wallet signing with these keys was tested on 2026-12-19 (next paragraph).

Wallet, 2026-12-19: an add-on for WharfKit (`eos-post-quantum-wallet`, kept outside this repository) creates and uses all nine
account key types. On a one-node chain with the prototype `eosio.system`, old accounts moved to each type through it and
transferred tokens, and keys and signatures were exchanged with `cleos` both ways: 117 of 117 checks on this branch and
117 of 117 on the Alcor port. FN-DSA as c-fn-dsa `1b858880` implements it does not interoperate with Falcon round 3
libraries: the signed input differs, and hash output is read as little-endian 16-bit numbers. Not run in a browser or on
a phone.

## Contract host function `fndsa_verify`, `PQ_FNDSA_VERIFY`

`PQ_FNDSA_VERIFY` depends on `PQ_FNDSA_PRESTANDARD` and lets contracts import

```cpp
int32_t fndsa_verify( span<const char> msg, span<const char> sig, span<const char> pk );
```

the convention of the host vectors in eosrio/antelope-rust. It checks an FN-DSA-512 or FN-DSA-1024 signature over `msg` with
the same c-fn-dsa code and mode as account keys (raw message, empty context). `pk` is the encoded public key (897
or 1793 bytes); `sig` is the raw signature (666 or 1280 bytes), or the SHA-256 of `pk` followed by the raw
signature (698 or 1312 bytes), in which case that hash must match. It returns 1 for a valid signature and 0
otherwise, including any other size. A message longer than 65536 bytes (`config::fndsa_verify_max_message_size`)
aborts the transaction, and so does a span outside the contract's memory. A contract importing it is refused
at `setcode` until the feature is active. Feature digest
`16690e5dc443ecaf2a3504fd5ba7b5560ceb32038d7ef8da92813643c935f53f`, description digest
`d58526d4f6efca744a82ffbe226dbe56e5deabdeeca39f27c9a8226105b8f6e6`; both are pinned by the deep-mind reference
log.

`unittests/pq_fndsa_verify_tests.cpp` builds a contract for each of the file's 51 cases (its memory size and the
three spans placed as the case says) and calls it from a transaction. The test expects the file's
outcome in all of them. Spring refuses overlapping span arguments for every host function, so a call whose `msg`,
`sig` or `pk` share bytes aborts the transaction; since 2026-12-17 (antelope-rust pull request 172) the file expects
that too, and five cases about overlapping, adjacent and empty spans are new. Before that the file had 46 cases and
expected 1 for `memory/msg-aliases-pk512-valid`; on the test server, 2026-12-16, under eos-vm, eos-vm-jit and eos-vm-oc, the
other 45 gave the file's outcome. All 51 do on
the test server, 2026-12-18, on the Spring branch and on alcor-chain, under the same three engines. `pq_keys_tests`, `deep_mind_tests`, `protocol_feature_tests` and
`savanna_misc_tests/verify_block_compatibitity` pass with the regenerated reference data (`unittests/deep-mind`,
`unittests/test-data/consensus_blockchain`), which change because the new feature is in the builtin list.

## ML-DSA-44, `PQ_MLDSA44`

ML-DSA-44 is the smallest ML-DSA parameter set (FIPS 204, final since August 2024; NIST security category 2).
It is here as the standardised alternative to FN-DSA-512 for everyday account keys: about twice the size of
FN-DSA-512 on chain, but with a final standard behind it and integer-only signing that is easy to do without
side channels in wallets.

| | ML-DSA-44 (index 9 here; 7 on AntelopeIO Spring) |
|---|---|
| NIST security category | 2 |
| Encoded public key | 1312 B |
| Signature | 2420 B |
| Key id (what authorities store) | SHA-256 of the key, 32 B |
| Packed signature (index + key + signature) | 1 + 1312 + 2420 = 3733 B |
| Private key (wallet only) | the 32-byte FIPS 204 seed |

- Feature: `PQ_MLDSA44` depends on `PQ_FNDSA_PRESTANDARD`, only so that key types are numbered in order (the
  chain counts active key types, `num_supported_key_types`, so index 9 can only come after 7 and 8). Its
  activation sets the count to 10 (8 on AntelopeIO Spring, which has no EM and ED keys). Feature digest: logged by `pq_keys_tests/mldsa44_feature_spec`; description
  digest `1bdb721571c7d673f4b0f8c2f93777f6a65bf9a442f0d4830b1089a6ea3a4540`.
- Code: BoringSSL (the pinned tree) has no ML-DSA-44, so this is
  [mldsa-native](https://github.com/pq-code-package/mldsa-native) (PQ Code Package, Apache-2.0 OR ISC OR MIT),
  the copy shipped in liboqs 0.17.0 (release tarball SHA-256
  `1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7`), copied unmodified into
  `libraries/libfc/libraries/mldsa-native`. fc's own glue (`glue/`) supplies SHAKE from c-fn-dsa's Keccak, which
  fc already links, and randomness from BoringSSL's `RAND_bytes`.
- It is built twice: portable C, and on x86-64 with mldsa-native's AVX2 assembly. fc uses the AVX2 build when the
  CPU has AVX2, BMI2 and POPCNT, and the C build otherwise. `test_fc -t pq_keys/mldsa44_backends_agree` checks
  that the two derive the same keys and verify each other's signatures.
- Message: the 32-byte transaction digest, FIPS 204 "pure" interface, empty context — the same input ML-DSA-65
  signs. Signing is hedged (FIPS 204 default), so two signatures of the same digest differ.
- Known answers: the 15 NIST ACVP sigVer vectors for ML-DSA-44 (external interface, pure), taken from the same
  ACVP-Server files as the ML-DSA-65 ones (`libraries/libfc/test/crypto/vectors/acvp_mldsa44_sigver_pure.txt`),
  run through fc's wrapper and through each build. The extraction reproduces the existing ML-DSA-65 file byte
  for byte. No NIST keyGen vectors for ML-DSA-44 are in the tree; key generation is covered by sign/verify round
  trips and the agreement of the two builds.
- ML-DSA-44 keys can be block signing keys once `PQ_BLOCK_SIGNING_KEYS` is active, and finalizer keys (type 4 in
  `set_finalizers` format 1) once `PQ_FINALIZER_KEYS` is active (see `docs/pq_finalizers_design.md`).

Measured on the test server, 2026-12-17, the same sizes on this branch and on the Alcor port:

| | Spring build | Alcor build |
|---|---|---|
| Sign / verify a 32-byte digest, AVX2 | 457 / 108 µs | 356 / 104 µs |
| Sign / verify a 32-byte digest, portable C | 663 / 155 µs | 818 / 166 µs |
| One transfer signed with it, billed NET | 856 B (K1 128 B) | the same |
| Account RAM after moving from K1 | 2,722 B (K1 2,724 B) | the same |
| Block signature | 3,733 B (K1 66 B) | the same |
| Empty block in the block log | 4,068 B (K1 401 B) | the same |

The shared server makes the times vary. Billed CPU of a transfer on a one-node chain: 328 µs on the Spring
build, 297 on Alcor (K1 267 and 270; median of 15, 2026-12-19). Runs: Spring build under eos-vm, eos-vm-jit and eos-vm-oc, unit suite 237 of 240, integration suite
(`nonparallelizable_tests`) 106 of 106, block-key multi-node test 30 of 30, finalizer multi-node test 38 of 38; Alcor
build under eos-vm and eos-vm-jit, unit suite 163 of 165 and the same two multi-node results. Every failure is the one
case `pq_finalizer_keys_tests/needs_feature`, a fault in the test (see `docs/pq_finalizers_design.md`).

## ML-DSA-87, `PQ_MLDSA87`

ML-DSA-87 is the largest ML-DSA parameter set (FIPS 204; NIST security category 5). It is here for holders who must
use the highest category with a final standard: it is the only general-purpose signature algorithm in the NSA's
CNSA 2.0 suite. FN-DSA-1024 is also category 5 and less than half the size on chain, but its standard is not final.

| | ML-DSA-87 (index 8) |
|---|---|
| NIST security category | 5 |
| Encoded public key | 2592 B |
| Signature | 4627 B |
| Key id (what authorities store) | SHA-256 of the key, 32 B |
| Packed signature (index + key + signature) | 1 + 2592 + 4627 = 7220 B |
| Private key (wallet only) | the 32-byte FIPS 204 seed |

- Feature: `PQ_MLDSA87` depends on `PQ_MLDSA44`, only so that key types are numbered in order. Its activation sets
  `num_supported_key_types` to 9 (11 on alcor-chain, where ML-DSA-87 is index 10). Feature digest: logged by `pq_keys_tests/mldsa87_feature_spec`; description digest
  `4bce35ba5e92ccd7c90754b8a3c1ef84bfaaf0cb4445af01513308e1389d881c`.
- Code: the same mldsa-native source as ML-DSA-44 (above), compiled for parameter set 87; in liboqs 0.17.0 the files
  for the two parameter sets are identical. Also built twice (portable C, and AVX2 picked at run time).
  `test_fc -t pq_keys/mldsa87_backends_agree` checks the two builds against each other.
- Message, hedged signing and key id work as for ML-DSA-44.
- Known answers: the 15 NIST ACVP sigVer vectors for ML-DSA-87 (external interface, pure), from the same ACVP-Server
  files (`acvp_mldsa87_sigver_pure.txt`), run through fc's wrapper and through each build. The extraction reproduces
  the ML-DSA-44 file byte for byte.
- ML-DSA-87 keys can be block signing keys once `PQ_BLOCK_SIGNING_KEYS` is active, and finalizer keys (type 5 in
  `set_finalizers` format 1) once `PQ_FINALIZER_KEYS` is active. As a finalizer key it is the largest: 21 votes add
  about 97 KB to a block, about 6.1 TB a year (computed; with four finalizers the sizes are measured).

Measured on the test server, 2026-12-17, Spring branch, OC build:

| | ML-DSA-87 |
|---|---|
| Sign / verify a 32-byte digest, AVX2 | 1,171 / 315 µs |
| Sign / verify a 32-byte digest, portable C | 1,541 / 518 µs |
| One transfer signed with it, billed NET | 1,552 B (K1 128 B) |
| Account RAM after moving from K1 | 2,722 B (K1 2,724 B) |
| Block signature | 7,220 B (K1 66 B) |
| Empty block in the block log | 7,555 B (K1 401 B) |

That run: `test_fc` `pq_keys` and `pq_vectors` (the 15 ACVP cases through both builds included), the four post-quantum
unit suites under eos-vm-oc without an error, finalizer multi-node test 43 of 43, block-key multi-node test 30 of 30.
With the candidates merged (2026-12-18, OC build) Spring's full suites pass with this key type: unit suite
240 of 240, `test_producer_plugin`, integration suite 106 of 106 (`docs/pq_finalizers_design.md`).

On the Alcor port (2026-12-18, build without OC; key index 10 there) the sizes, billed NET and account RAM are the
same; sign / verify 884 / 337 µs with AVX2 and 1,593 / 417 µs in portable C. Unit suite 165 of 165, finalizer multi-node
test 43 of 43, block-key multi-node test 30 of 30.

## Block signing keys, `PQ_BLOCK_SIGNING_KEYS`

`PQ_BLOCK_SIGNING_KEYS` depends on `PQ_KEYS` and lets a producer's block signing authority hold post-quantum keys.
Feature digest `a2fd0dafeaa787f0f23187f70d7c9e55f20924a01e62f4d2652c543061bb99e8`, description digest
`e94a863634dbb7f88ac1f0b77c7b48ee89c14842b38cd5c5c07c339f34554e01`; both are pinned by the deep-mind reference log.

- Until it is active, `set_proposed_producers` and `set_proposed_producers_ex` refuse a schedule with a post-quantum
  key ("post-quantum keys cannot be used as block signing keys"), as before. Once it is active they accept every key
  type the chain has activated: ML-DSA-65 and SLH-DSA-SHA2-128s, and FN-DSA-512 and FN-DSA-1024 once
  `PQ_FNDSA_PRESTANDARD` is active as well (before that, `unactivated_key_type`). A key type that a later feature
  adds would be accepted too, without a decision of its own (see the open decisions below).
- Nothing else changes in consensus. Blocks are signed and checked by the existing code: the producer signature and
  the additional block signatures extension (block extension 2) may now hold post-quantum signatures; each carries
  its full public key, and the key id it yields must be in the producer's authority, with enough weight in total.
  A schedule reaches the header as before: in the proposer policy (Savanna), in the producer schedule change
  extension (legacy), or, before `WTMSIG_BLOCK_SIGNATURES`, in the header's `new_producers` field, one key per
  producer. All three are tested.
- Finalizer keys stay BLS12-381: Savanna's finality votes and quorum certificates are not post-quantum. Changing
  them is a separate decision.
- A producer now signs with its post-quantum key inside `nodeos`: with BoringSSL for ML-DSA-65 and SLH-DSA, and with
  c-fn-dsa (floating point) for FN-DSA. Signature providers take these keys as they take K1 keys
  (`signature-provider = PUB_FNDSA512_...=KEY:PVT_FNDSA512_...`, or `=KEOSD:<url>`).
- A K1 schedule can be proposed again at any time; no feature change is needed to go back.

Fix outside consensus, in `producer_plugin::get_supported_protocol_features`
(`/v1/producer/get_supported_protocol_features`): after the recursive calls for a feature's dependencies had inserted
into the `flat_map` of visited features, the code marked the feature through an iterator taken before those inserts,
which could then point at another entry. The feature stayed marked as failed, and every feature depending on it was
left out of the result. With this branch's digests that dropped `PQ_BLOCK_SIGNING_KEYS`, so the test harness, which
activates what this call returns, never activated it. The fix looks the entry up again. The same code is in upstream
Spring 1.2.2; it changes this call's result only, not which features a chain can activate.

### Measurements (test server, x86-64, 2026-12-16)

One signature over a block digest, one core (`pq_block_keys_tests/sign_and_check_times`, mean of 200 signatures,
10 for SLH-DSA):

| Key | Block signature (packed) | Sign | Check |
|---|---|---|---|
| K1 | 66 B | 139 µs | 70 µs |
| ML-DSA-65 | 5262 B | 2784 µs | 426 µs |
| SLH-DSA-SHA2-128s | 7889 B | 1.25 s | 1334 µs |
| FN-DSA-512 | 1564 B | 390 µs | 32 µs |
| FN-DSA-1024 | 3074 B | 953 µs | 60 µs |

An empty block with the producer's signatures, packed (`mixed_schedule`, on the tester's chain):

| Block signing authority | Legacy | Savanna |
|---|---|---|
| K1 | 184 B | 401 B |
| FN-DSA-512 | 1682 B | 1899 B |
| K1 and FN-DSA-512, both required | 1752 B | 1969 B |
| FN-DSA-1024 | 3192 B | 3409 B |
| ML-DSA-65 | 5380 B | 5597 B |
| SLH-DSA-SHA2-128s | 8007 B | 8224 B |

If every producer used the same key type, the block log would grow, from empty blocks alone (172,800 blocks a day,
Savanna sizes above): K1 69 MB a day, FN-DSA-512 328 MB, FN-DSA-1024 589 MB, ML-DSA-65 967 MB, SLH-DSA-SHA2-128s
1,421 MB. The multi-node test below measures the growth of a real node's block log, which also stores an 8-byte
position with each block (four finalizers): 409 bytes per block on K1 keys, 3213 under its post-quantum schedule
(+2804).

### Tests

`unittests/pq_block_keys_tests.cpp`, under eos-vm, eos-vm-jit and eos-vm-oc; the cases marked "both" run under
legacy consensus and under Savanna:

- `feature_spec`: the two digests above.
- `needs_feature`: with `PQ_KEYS` active and this feature not, an ML-DSA-65 key, an SLH-DSA key and a K1 +
  ML-DSA-65 pair are refused, an FN-DSA key is refused as an unactivated key type, and a K1 key is accepted. After
  activation ML-DSA-65 and K1 + SLH-DSA are accepted; FN-DSA once `PQ_FNDSA_PRESTANDARD` is active. Legacy
  consensus only: the check is the same function under both.
- `genesis_key`: a chain does not start from a genesis whose initial key is post-quantum (each of the four types);
  with a K1 key it does.
- `mixed_schedule` (both, validating node): five producers with FN-DSA-512, FN-DSA-1024, ML-DSA-65, K1 and
  FN-DSA-512 both required, and SLH-DSA; for two rounds every block carries exactly the expected signature types,
  every producer gets its turn, the validating node checks every block and finality goes on. Then back to K1 keys.
- `forged_block_signatures` (both): blocks whose signatures do not hold are pushed to a node that checks them. Each
  is refused for the expected reason and the node stays on its head: a key that is not in the authority ("block
  signed by unexpected key"), a flipped bit ("signature does not verify"), the account's K1 key in place of the
  block key, one signature twice ("exceeds number of keys"); for the K1 + FN-DSA-512 producer, one of the two
  signatures only ("do not satisfy the block signing authority"), a flipped FN-DSA signature, and either key used
  twice ("signed by same key twice"). The genuine block is then accepted, for that producer with its two signatures
  the other way round, so that an FN-DSA signature is also checked in the additional signatures extension.
- `snapshot_with_pq_schedule` (both): a snapshot taken while a post-quantum schedule is active and another is
  proposed; a node started from it checks the blocks that follow, across the change.
- `format0_before_wtmsig`: a legacy chain without `WTMSIG_BLOCK_SIGNATURES`; schedules proposed with
  `set_proposed_producers` (format 0) and carried in `new_producers`; refused before this feature, working after.
- `sign_and_check_times`: the figures above (informational).

`tests/pq_block_keys_multinode_test.py`: Savanna, four producer/finalizer nodes, one non-producing node and one that
joins at the end, each a separate `nodeos`. A privileged contract sets a schedule in which the four producers sign
with FN-DSA-512, FN-DSA-1024, ML-DSA-65, and K1 with FN-DSA-512 (both required). It checks that the features are
active on every node; that every producer's blocks carry the expected signatures; that finality goes on and the same
block is final with the same id on every node; that a producer restarts and signs again; that the non-producing node
replays its block log with `--replay-blockchain --force-all-checks`, checking every producer signature, and is back
at the head; that the late node syncs from genesis across the change; and that the schedule goes back to K1 keys.

Results on the test server, 2026-12-16: `pq_block_keys_tests` passes, all 11 cases, under eos-vm, eos-vm-jit and eos-vm-oc; the
multi-node test passes 30 of 30 checks (OC build, node options at their defaults). The final code, rebuilt on the
OC build, passes Spring's whole unit suite (234 of 234), `test_producer_plugin`, and the integration suite
(`nonparallelizable_tests`, 106 of 106 in 11,415 s): Spring's 104 tests, this multi-node test and
`pq_keys_multinode_test`, which is registered only on the test server (its script is on the experiment branch).

### Before trying it on a shared network

The first three are done, as prototypes, partly in other repositories.

- System contract. The stock CDT's `eosio::public_key`, and so `regproducer`, `regproducer2` and the bios `setprods`,
  know K1, R1 and WebAuthn only. On a chain running `eosio.system`, `onblock` also re-proposes the elected schedule from
  the producers table about every 60 s (`update_elected_producers`), replacing a schedule set any other way. A shared
  network needs a CDT with these key types and a rebuilt `eosio.system` and `eosio.bios`. Both exist as prototypes
  (`eos-post-quantum-cdt` and the repository `eos-post-quantum-system-contracts`, one build for Spring and one for Alcor). There, elected
  producers with each of the key types except SLH-DSA sign blocks, and a key whose feature is not active is refused when it
  is registered: otherwise nodes would refuse the whole schedule and `onblock` would fail. The tests in this repository
  run bios chains with no system contract. That contract and the CDT also assume blocks every 500 ms since 2000; with Alcor's
  200 ms since 2025, what it computes from block times (pay, auctions, vote weights) is wrong, whatever the keys.
- Readers of blocks. SHiP sends the packed block, and its ABI types `producer_signature` as `signature` and a key
  weight's key as `public_key`. A reader must know the new key types: abieos at the commit this repository pins, the
  deep-mind/Firehose decoders and wharfkit 1.2.0 do not, and cannot decode a block whose producer signature is
  post-quantum, nor a schedule with such a key. Sending transactions is not affected. Two readers are done: `eos-post-quantum-abieos`, to
  be copied over `tests/abieos` (the pinned submodule is unchanged here), and WharfKit with `eos-post-quantum-wallet`. The block that
  sets a finalizer policy with post-quantum keys needs the ABI type `finality_extension_pq`, see
  `docs/pq_finalizers_design.md`. The decoders of deep-mind output are not done. A threshold-2 authority with the K1 key
  listed last keeps the producer signature K1 (the last signature made becomes the producer signature; the post-quantum
  one goes into the extension, which SHiP passes as opaque bytes); the fourth producer of the multi-node test is set up
  this way.
- keosd. `keosd-provider-timeout` defaults to 5 ms for the whole node, and a producer whose signature does not come back
  in time loses the block. With that default, producers with ML-DSA-65 and ML-DSA-87 block keys in `keosd` lose nearly all
  their blocks. Set it to 100 (ms): then none of the eight types loses any. Figures under "Producer tools" below. There is
  no HSM or KMS provider for these keys.
- Peer keys. `peer-private-key`, `peer-key` and the gossip of producers' addresses (`p2p-bp-gossip-endpoint`, with the
  key registered by `regpeerkey`) work with post-quantum keys without a change in `net_plugin`. A node without these key
  types cannot read a handshake that carries one.
- Which keys are loaded. A producer signs with every key of its authority that it has, and starts producing if it
  has at least one, whatever the threshold. Load exactly the keys the threshold needs: with one key of a
  threshold-2 authority missing, every block fails the producer's own check and is aborted (the reason is logged as
  a warning; "Aborting block due to produce_block error" is at debug level); with an extra key loaded, every block
  carries an extra signature.
- Speed. One block signature must fit in the producer's slot: a block every 0.5 s, about 0.46 s of it for building
  and signing. FN-DSA takes under 1 ms and ML-DSA-65 about 3 to 4 ms. SLH-DSA takes about 1.3 s on the main thread,
  so a producer with an SLH-DSA key cannot produce on time: it would miss most of its slots and its late blocks would
  be forked out. The unit tests do not show this (the tester has no clock) and the multi-node test has no SLH-DSA
  producer.
- Size. Nothing limits the number of keys in a block signing authority, and the signature bytes of a block are not
  billed (`max_block_net_usage` counts transactions only). This is already so with K1 keys; post-quantum signatures
  are 24 to 120 times larger. The prototype system contract allows a producer two post-quantum keys.
- Forged blocks. A node checks every signature of an incoming block before it checks that the keys are the
  producer's, so a forged block costs it up to as many signature checks as the producer's authority has keys, about
  1.3 ms each for SLH-DSA, before it is refused. This does not depend on the features being active: the signature
  types of a block are not checked against the activated key types (`verify_signee`).
- Every node must run a build with these key types before `PQ_KEYS` is activated; an unmodified Spring cannot unpack
  them. Activation order: `PQ_KEYS`, then `PQ_FNDSA_PRESTANDARD` if FN-DSA keys are wanted, then this feature.
- Numbering. This feature is builtin value 28, after the other post-quantum features (25 to 27), which continue
  upstream's numbering instead of using the range from 500000 that the enum names
  `reserved_private_fork_protocol_features`. The value is packed into the feature digest
  (`builtin_protocol_feature::digest`). If upstream adds builtin features with these numbers, a rebase must
  renumber the post-quantum features and their digests change; that is only possible before a chain activates them.

### alcor-chain

- EM and ED keys never sign blocks, with or without this feature: a schedule holding one is refused ("producer schedule
  includes an EM or ED key for ...: these keys sign transactions only, not blocks"), and `nodeos` refuses one as a
  signature provider. Before this feature the post-quantum check follows ("post-quantum keys cannot be used as block
  signing keys"); after it, post-quantum keys are accepted as on Spring.
- `nodeos` now accepts a post-quantum key as a signature provider; it is used only once a schedule holds it.
- The genesis key still cannot be EM, ED or post-quantum: it signs the first blocks, before any feature is active.
  Only the wording of that error changed.
- Tests of these rules: `alcor_keys_tests/wallet_keys_cannot_sign_blocks` (EM and ED in a proposed schedule, alone
  and next to a K1 key), `alcor_keys_tests/wallet_keys_cannot_be_the_genesis_key`, and
  `test_producer_plugin/program_options/signature_provider_key_types` (EM and ED providers refused when `nodeos`
  starts; K1, ML-DSA-65 and FN-DSA-512 providers taken).
- Time: a producer has about 185 ms per block (200 ms less 450 ms / 30 of `produce-block-offset-ms`). An FN-DSA
  signature takes under 1 ms and an ML-DSA-65 one about 3 to 4 ms (2.8 ms and 3.6 ms in two runs on the test server); one SLH-DSA
  signature, about 1.3 s, spans about seven slots.
- Size: 432,000 blocks a day, 2.5 times as many as on Spring, so the block log grows 2.5 times as fast for the same
  block size. With the Savanna sizes above, from empty blocks alone: K1 173 MB a day, FN-DSA-512 820 MB, FN-DSA-1024
  1,473 MB, ML-DSA-65 2,418 MB, SLH-DSA-SHA2-128s 3,553 MB.
- Tests on the test server, 2026-12-16 (alcor-chain build without OC): `pq_block_keys_tests` passes, all 11 cases, under eos-vm
  and eos-vm-jit; `alcor_keys_tests` (7 cases), `pq_keys_tests` (36), `protocol_feature_tests`, `deep_mind_tests` and
  `verify_block_compatibitity` pass, the last two with reference data regenerated for this feature;
  `test_producer_plugin` passes; the whole unit suite of this build passes, 161 of 161. `mixed_schedule` gives the
  same bytes per empty block as on Spring, and `sign_and_check_times` the same signature sizes, with times within
  30 %. The multi-node test passes 30 of 30 checks with 30 blocks of 200 ms a turn: 409 bytes per block in the block
  log with K1 producers, 3,216 with the post-quantum schedule.

### Open decisions

Changing the rule for 1 to 3 changes the description and so the digests: cheap now, impossible once a chain has
activated the feature.

1. SLH-DSA-SHA2-128s as a block key: refuse it under this feature, or keep it and state that it cannot produce on
   time.
2. Key types added later: accept them automatically (today's wording, "any key type that is active"), or list the
   allowed types so that a new type needs a new feature.
3. A limit on the keys in a block signing authority, or on the signature bytes of a block, under this feature; or
   leave it to the system contract and say so.
4. Finalizer keys (BLS12-381): a separate feature, `PQ_FINALIZER_KEYS`; see `docs/pq_finalizers_design.md`
   (design, and a prototype of its option A with measurements).

Several nodes with `eosio.system`, 2026-12-19: 21 elected producers on four nodes, 50 ms between nodes each way, all on
one machine. On the running chain they moved their accounts, block keys and finalizer keys to post-quantum keys; blocks
and finality used the eight types other than SLH-DSA at the same time. 42 of 42 checks on this branch and on the Alcor port, no slot missed, finality as
close behind the head as before on Spring (2.0 blocks) and nearly so on Alcor (2.2 before, 2.5 after). The test and its figures are in
`eos-post-quantum-wallet` (`test/net.mjs`, README), outside this repository.

### Producer tools

2026-12-19, 49 of 49 checks on alcor-chain, 52 of 52 on the Spring branch, with
`eos-post-quantum-wallet/test/bp.mjs`: 21 elected producers on four nodes (three on Alcor), all keys post-quantum, the eight types other
than SLH-DSA mixed, on one machine.

- Registration from the command line: `cleos create key --key-type`, `spring-util pq-finalizer create key` and
  `spring-util pq-finalizer create proof`, then `cleos push action` for `regproducer2`, `regfinkey`, `regfinpqkey` and
  `regpeerkey`. One producer used nothing else; the proofs of all 21 came from `spring-util`.
- Block keys in `keosd` (`KEOSD` provider), one producer of each type, one round:

  | Block key | One signature through `keosd`, median / 95 % / worst of 200, ms | Blocks lost at 5 ms, Spring (of 12) | Alcor (of 30) | At 100 ms, both |
  |---|---|---|---|---|
  | ML-DSA-87 | 9.6 / 12.7 / 18.3 | 12 | 30 | 0 |
  | ML-DSA-65 | 9.7 / 14.2 / 20.1 | 12 | 26 | 0 |
  | ML-DSA-44 | 4.6 / 6.7 / 23.5 | 0 | 0 | 0 |
  | FN-DSA-1024 | 4.3 / 5.2 / 9.5 | 0 | 2 | 0 |
  | MAYO-2 | 3.4 / 4.0 / 6.9 | 0 | 0 | 0 |
  | FN-DSA-512 | 3.1 / 3.9 / 6.2 | 0 | 0 | 0 |
  | MAYO-1 | 2.9 / 3.7 / 7.0 | 0 | 1 | 0 |
  | HAWK-512 (withdrawn 2026-07-29, code removed 2026-12-21) | 2.5 / 3.1 / 7.2 | 0 | 0 | 0 |
  | K1, to compare | 3.7 / 5.0 / 7.4 | not run as a block key | | |

  Times are from the Spring run. In earlier runs of the same day ML-DSA-65 lost 10 to 12 of 12 and 25 to 28 of 30 at 5 ms, the
  types other than ML-DSA-65 and ML-DSA-87 up to 1 of 12 and 7 of 30; at 100 ms one block of one Alcor run was lost.
  Left out is one Alcor run on an overloaded machine (see "Load" below), in which this node lost blocks of every type, at 100 ms too.
  Producers with their key in the node missed none. The time is the whole HTTP request, measured from JavaScript with the
  machine otherwise idle.
- Gossip: the producers' nodes, told only about node 0 and node 1, got the signed addresses of all 21 producers and connected to
  each other.
- `allowed-connection = specified`: for K1 and for each of the eight types, a peer with the listed key is let in and one
  with another key is refused. As in stock Spring, whatever the key, a block already under way when a peer is refused is
  still taken (and checked like any other).
- A producer changes its block key to another type by registering it again.
- State history: `ship_streamer --decode-blocks` (abieos) and WharfKit decode every block, with signatures of all eight
  types equal to the API's, the 21 keys of the finalizer policy, the changed schedule and the producers' account keys.

Found on the way, stock behaviour whatever the keys:

- `nodeos` makes no block after a restart until it has received a new one. Restart producers one at a time and wait for new
  blocks in between; when all four nodes restarted without one, the chain stood still.

Load: every node checks all 21 votes of every block, BLS and post-quantum. That took about 0.2 of a core per node on Spring,
so about 0.5 is to be expected on Alcor. Six such nodes under a limit of 3 cores fell behind on Alcor: finality stopped, and
blocks that are not final stay in memory (over 1 GB per node after about 2,500 of them). The Alcor run above therefore has
three producer nodes, not four, and nodes without producers do not check votes.

Not run: a producer with an SLH-DSA key in real time, nodes on different machines, Hyperion or deep-mind consumers, and a
public testnet.

## Transfers per second (test server, x86-64, 2026-12-20)

How many `eosio.token` transfers a second fit, each signed with one key, for K1 and the nine post-quantum key types.
`test/tps.mjs` of `eos-post-quantum-wallet` with `tests/trx_generator/trx_load`, which signs all transfers beforehand and then sends them to the
producer over p2p at a fixed rate. The block limits are those of EOS on that day: 1,048,576 bytes of NET and 200 ms of billed
CPU per block. Savanna, as on EOS, with one finalizer (the producer, BLS). One producer and one node that follows it, default
`nodeos` settings (EOS VM OC in its automatic mode, two chain threads), both on one shared 6-core server.

- Full block: transfers are sent at 1.3 times what can fit, for about 40 blocks (7 for SLH-DSA, where signing takes 1.25 s each). The
  median block is what a full block holds; times the blocks per second it is the most per second.
- Steady: 90 % of that rate for 20 s, else 80, 70 or 60 %. It counts if every transfer is in a block, no slot is missed, the last block is
  made within 1.5 s of the last transfer sent, the two nodes agree, and the second never falls more than 3 s behind.

Two rounds, SLH-DSA one; the ranges are the two rounds. All 150 checks passed, and no run missed a slot, also when overloaded.

Spring, a block every 0.5 s:

| Key | Transfers in a full block | Most per second | Steady for 20 s | Billed CPU per transfer | NET per transfer | What fills the block |
|---|---|---|---|---|---|---|
| K1 | 1,510 to 1,738 | 3,020 to 3,476 | 2,718 to 3,128 | 119 to 137 µs | 128 B | CPU |
| FN-DSA-512 | 1,808 to 1,856 | 3,616 to 3,712 | 3,254 to 3,340 | 109 to 111 µs | 424 B | CPU |
| HAWK-512 (withdrawn 2026-07-29, code removed 2026-12-21) | 1,622 to 1,717 | 3,244 to 3,434 | 2,919 to 3,090 | 118 to 121 µs | 432 B | CPU |
| FN-DSA-1024 | 1,440 | 2,880 | 2,592 | 117 to 119 µs | 728 B | NET |
| MAYO-2 | 1,394 | 2,788 | 2,509 | 115 to 123 µs | 752 B | NET |
| MAYO-1 | 1,398 to 1,521 | 2,796 to 3,042 | 2,516 to 2,737 | 137 to 143 µs | 496 B | CPU |
| ML-DSA-44 | 1,213 | 2,426 | 2,183 | 149 to 150 µs | 864 B | NET |
| ML-DSA-87 | 672 | 1,344 | 1,209 | 287 to 296 µs | 1,560 B | NET |
| ML-DSA-65 | 633 to 664 | 1,266 to 1,328 | 1,139 to 1,195 | 310 to 323 µs | 1,168 B | CPU |
| SLH-DSA-SHA2-128s | 276 | 552 | not tried | 729 µs | 1,696 B | CPU |

alcor-chain, a block every 0.2 s:

| Key | Transfers in a full block | Most per second | Steady for 20 s | Billed CPU per transfer | NET per transfer | What fills the block |
|---|---|---|---|---|---|---|
| K1 | 1,547 to 1,677 | 7,735 to 8,385 | 5,414 to 6,708 | 122 to 131 µs | 128 B | CPU |
| FN-DSA-512 | 1,762 to 1,857 | 8,810 to 9,285 | 7,048 to 7,428 | 109 to 112 µs | 424 B | CPU |
| HAWK-512 (withdrawn 2026-07-29, code removed 2026-12-21) | 1,599 to 1,802 | 7,995 to 9,010 | 5,406 to 5,596 | 114 to 126 µs | 432 B | CPU |
| FN-DSA-1024 | 1,440 | 7,200 | 5,040 to 5,760 | 117 to 122 µs | 728 B | NET |
| MAYO-2 | 1,394 | 6,970 | 5,576 | 122 to 123 µs | 752 B | NET |
| MAYO-1 | 1,234 to 1,487 | 6,170 to 7,435 | 5,204 to 5,553 | 137 to 168 µs | 496 B | CPU |
| ML-DSA-44 | 1,213 | 6,065 | 4,852 | 146 to 156 µs | 864 B | NET |
| ML-DSA-87 | 672 | 3,360 | 2,688 to 3,024 | 277 to 295 µs | 1,560 B | NET |
| ML-DSA-65 | 558 to 670 | 2,790 to 3,350 | 2,345 to 2,511 | 307 to 349 µs | 1,168 B | CPU |
| SLH-DSA-SHA2-128s | 255 | 1,275 | not tried | 780 µs | 1,696 B | CPU |

How to read it:

- Where NET fills the block (FN-DSA-1024, ML-DSA-44, MAYO-2, mostly ML-DSA-87) the figure follows from the size of the signature and
  does not depend on the server. Where CPU does, a faster server fits more. K1 itself varied between the rounds by up to 15 % in a full
  block and 24 % in the steady rate, so differences of that order mean nothing. The steady rate moves in steps of 10 %.
- FN-DSA-512 held more than K1 in all four comparisons of full blocks, by 4 to 23 %. That agrees with its shorter check (32 µs against 70 µs).
- ML-DSA-65 is slower than ML-DSA-87 here because of the code, not the algorithm: it runs on BoringSSL's portable C,
  ML-DSA-44 and ML-DSA-87 on mldsa-native with AVX2.
- The billed CPU is lower than in the one-node test of `eos-post-quantum-wallet/README.md` (K1 119 to 137 µs against 267): full blocks, and
  compiled contracts (OC).
- On alcor-chain 200 ms of billed CPU do not need 200 ms: signatures are checked on other threads, and that time is billed too, so full
  blocks can be made ahead of their slots. The steady rate is lower there (60 to 90 % of the most) because the load comes close to what
  two nodes on this server can do.

Spring was measured with a correction to the producer plugin that is not in 1.2.2: without it, stale "block is full" requests
make nearly empty blocks under overload, with K1 as well. alcor-chain has the same correction (its d2d5b26), so the two
lines can be compared.

### Under the old consensus: missed slots

The same test was first run on the consensus a new chain starts with (before `setfinalizer`), by mistake. The figures were within the
noise above, but under overload alcor-chain skipped slots: 23 in both rounds with ML-DSA-65 and 9 with SLH-DSA-SHA2-128s, always
within the first blocks, after which it went on with full blocks and lost no transfer. Blocks without a transfer took up to 1.3 s to make.

The reason: under that consensus `assemble_block` computes the two merkle roots as tasks on the chain thread pool and waits for them
(`controller.cpp`, `building_block_legacy`). The same pool checks the signatures of incoming transactions, so when they come faster
than its threads can check them, the producer waits behind the queue. Savanna computes the roots on the producer's own thread. Spring
has the same code; with blocks of 0.5 s the queue stays short there. The same overload on alcor-chain with other `chain-threads`:

| Key | `chain-threads` | Missed slots |
|---|---|---|
| ML-DSA-65 | 2 (default) | 21, 22 |
| ML-DSA-65 | 3 | 2 |
| ML-DSA-65 | 4 | 0, 0 |
| ML-DSA-87 | 2 (default) | 0 |
| ML-DSA-87 | 1 | 34, 31 |
| ML-DSA-44 | 1 | 0 |
| K1 | 1 | 0 |

It matters only for a chain that has not moved to Savanna. With four threads full blocks held fewer transfers on this server (about
480 instead of 760 of ML-DSA-65), because the two nodes then compete for its six cores.

Not measured: blocks signed and voted on with post-quantum keys under full load (blocks were signed with K1 here and there was one
finalizer), 21 producers under full load, nodes on different machines, and transactions other than transfers.

## Retiring classic keys, `DISABLE_CLASSIC_KEYS_STAGE_1` and `_STAGE_2`

As long as a K1 signature is accepted, a quantum computer can act for every account that still holds a K1 key, and a chain
whose producers have all moved is no safer for those accounts. These two features end that, for every key type that is not
post-quantum (K1, R1, WebAuthn, EM, ED). Like every protocol feature they cannot be undone. Builtin values 33 and 34.

| | Stage 1 | Stage 2 |
|---|---|---|
| New account, or `updateauth`, with a classic key | refused (`disabled_key_type`) | refused |
| Signature of a classic key on a transaction | accepted | refused (`disabled_signature_type`) |
| Producer schedule with a classic block key | accepted | refused |
| Finalizer policy without post-quantum keys | accepted | refused |
| Depends on | `PQ_KEYS` | stage 1, `PQ_BLOCK_SIGNING_KEYS`, `PQ_FINALIZER_KEYS` |
| Feature digest | `a153d3d68122f3cab9cec784703399786119daca5cd0d56f6e30bd033ae35c16` | `44971e0b6c1c269a9211c1875ffd8c6ade2ec87c3680aa6337c769aeb51a16e6` |

Stage 2 could stop a chain for good, so it can be pre-activated (the `activate` action) only if the chain can go on without
classic keys. The transaction fails, and says why, unless

- consensus is Savanna;
- every producer in the active, pending and proposed schedules has post-quantum block keys only;
- the active, pending and proposed finalizer policies name post-quantum keys (BLS stays next to them);
- `eosio@active` can be satisfied with post-quantum keys alone, looking through the accounts it refers to. On EOS those are
  `eosio.prods` and so 15 of the 21 producers' accounts.

The rules for schedules and policies hold from the pre-activation on, so nothing classic can slip in before the next block
activates the feature.

What follows from stage 2:

- An account that holds classic keys only is frozen: it can send nothing, also not a change of key. An authority with a
  classic and a post-quantum key goes on with the latter. The producers can give a frozen account a new key through
  `eosio.wrap` (15 of 21). How its owner proves that the account is theirs is not a matter for the chain: the old key no longer
  proves it once such keys can be broken, since the public key has been on chain. That needs a rule before the date, not after.
- `get_required_keys` no longer names classic keys, so wallets that ask the node do not sign with them.
- `check_transaction_authorization` and `check_permission_authorization` answer no for a classic key.
- Contracts that check signatures themselves (`recover_key`, `assert_recover_key`, or their own code, as an EVM does) go on
  accepting classic keys. Refusing them there would lock what those contracts hold. Each has to move on its own.
- Peer keys between nodes are configuration, not consensus, and are not affected.
- Blocks from before the activation stay valid: a node that replays the chain applies the rule from the activation on.

Test networks: "activate everything" in the testers and the test harness leaves these two out, and so must scripts that
activate every feature the node lists. (The pre-activation check refuses stage 2 on a chain with K1 producers, but nothing
refuses stage 1.)

The system contract: `switchpqblk` of the prototype passes over producers with a classic block key when the top 21 are
chosen, as `switchpqfin` does for finalizers. Without it one producer that does nothing could hold stage 2 up. After stage 2 the
contract passes over them in any case; otherwise such a producer, once elected, would make `onblock` fail.

A possible order on a live chain: new software everywhere; `PQ_*`; producers move; `switchpqfin` and `switchpqblk`; stage 1
with the date of stage 2 announced; stage 2. The time between the stages is for the producers to decide. NIST's draft
IR 8547 no longer allows elliptic-curve signatures after 2035.

Tests: `unittests/pq_only_tests.cpp`, 8 cases, pass on this branch and on the other line (20 December 2026, eos-vm-jit), and the
234 cases of the related suites (post-quantum keys, protocol features, authorizations, snapshots, schedules) still pass. They try
stage 2 after every step of the move and see it refused with the reason, put a classic schedule or policy next to the
activation in one transaction and in one block, sign with classic keys afterwards, replay the chain, and start from a
snapshot. On a network, 21 producers retired K1 keys on a running chain with the prototype's `eosio.system`; see
"The whole move on a network" in `eos-post-quantum-wallet/README.md` for what was checked and measured.

## Moving existing accounts to post-quantum keys

Every account on a chain today holds K1 keys whose public keys are on chain. No new feature is needed to move one:
once `PQ_KEYS` (and `PQ_FNDSA_PRESTANDARD` for FN-DSA keys) are active, the account's owner signs an ordinary
`updateauth` with its current key, as a wallet does for any key change. `unittests/pq_migration_tests.cpp` takes
accounts of the shapes found on a live chain through that move. Each case runs on a validating tester (a second node
checks every block), under legacy consensus and under Savanna:

- `accounts_from_before_activation`: K1 accounts made and used before the features are active keep working
  unchanged after activation; a move to a post-quantum key is refused before activation and accepted right after.
- `plain_account`: active, then owner, move to FN-DSA-512. Afterwards the old K1 keys sign nothing, whichever
  permission they claim, and cannot take the account back; a transaction that still carries the old key's signature
  next to the new one is refused (`tx_irrelevant_sig`, the chain's existing rule against unneeded signatures, which
  wallets must respect when they stop adding the old key); the new owner key replaces a lost active key.
- `overlap_period`: a gentler path for an account used from several wallets: active is first 1 of {K1, FN-DSA}
  (either signs), then 2 of 2 (both needed, so a forger holding one of them is not enough), then FN-DSA alone.
- `multisig_and_contract_accounts`: a team account whose active is 2 of 3 member accounts; the members move one at
  a time (FN-DSA-512, ML-DSA-65, one stays K1) and `eosio.msig` proposals are approved and executed with every mix;
  one approval is still not enough, and a member's old key no longer approves. The team's owner moves to
  FN-DSA-1024 and still changes the team's active. The `eosio.msig` contract account moves its own keys, keeping
  `eosio.msig@eosio.code`, keeps executing proposals, and takes a new ABI signed with its new key.
- `linked_permission`: a custom permission linked to `eosio.token::transfer` moves alone; active stays K1.
- `cost_per_key_type`, `many_accounts_at_once`: the cost, below.
- `snapshot_after_moving`: a node started from a snapshot taken after accounts moved has the new permissions and
  validates the later blocks signed with the new keys.

Not covered here: a producer's block signing key, which `pq_block_keys_tests` covers; CPU, which the tester bills
at a fixed amount per transaction (the verify times are in the measurements above); and the switch
that stops accepting K1 signatures, which is the section above.

Results on the test server, 2026-12-16: all 8 cases (15 runs) pass under eos-vm, eos-vm-jit and eos-vm-oc on this branch, and
under eos-vm and eos-vm-jit on the Alcor port.

Cost of a move, measured by the same test (identical under both consensus modes and on both branches):

| New key | Account RAM before → after | NET of one transfer signed with it |
|---|---|---|
| K1 (control) | 2,724 → 2,724 B | 128 B |
| FN-DSA-512 | 2,724 → 2,722 B | 416 B |
| FN-DSA-1024 | 2,724 → 2,722 B | 720 B |
| ML-DSA-44 | 2,724 → 2,722 B | 856 B |
| ML-DSA-65 | 2,724 → 2,722 B | 1,160 B |
| ML-DSA-87 | 2,724 → 2,722 B | 1,552 B |
| SLH-DSA-SHA2-128s | 2,724 → 2,722 B | 1,680 B |

Existing accounts on a chain that runs today's `eosio.system` cannot move. The tests above run on chains without it. Its
`updateauth` action reads the whole new authority into CDT's types, and CDT 4.1.1 knows three key types (K1, R1,
WebAuthn) and stops with `invalid variant index` at any other, so the transaction fails. Run on both builds, this
happens with every post-quantum key type; creating an account with such a key works, because `newaccount` does not read
it. With the contract rebuilt by the prototype CDT, existing accounts move to every type and sign with the new key; the
code of `updateauth` did not change.

RAM does not grow: the chain stores a key id, not the public key. 100 accounts moved in a few blocks take
279,040 → 278,840 B of RAM between them. A block of 50 transfers is about 8.4 KB signed with K1 keys and about
82.5 KB signed with FN-DSA-512 keys (on this branch: 8,384 → 82,484 B under legacy consensus, 8,601 → 82,701 B under Savanna).
