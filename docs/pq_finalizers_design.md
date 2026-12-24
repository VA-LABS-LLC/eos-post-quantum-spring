# Post-quantum finality votes (design, and a prototype of option A)

Status: design for discussion, 2026-12-17. Option A has since been built on this branch as a prototype
(`PQ_FINALIZER_KEYS`, see "Prototype" at the end); the rest is not implemented. It follows the
post-quantum account keys (`PQ_KEYS`, `PQ_FNDSA_PRESTANDARD`), the contract host function (`PQ_FNDSA_VERIFY`) and
the producer block signing keys (`PQ_BLOCK_SIGNING_KEYS`) described in `docs/pq_keys.md`. Those leave one part of
Savanna on classical cryptography: the finalizers' BLS12-381 keys, their votes and the quorum certificates (QCs)
built from them. This document sets out what depends on those keys, what a quantum attacker could do with them, the
options for replacing or backing them, and their costs.

## How Savanna uses BLS today

- Each finalizer has one BLS12-381 key. The finalizer policy (`finalizer_policy.hpp`) lists, per finalizer, a
  description, a weight and the public key (96 bytes), with a threshold that must be more than half of the total
  weight. The system contract sets it with the privileged host function `set_finalizers` (`privileged.cpp`). A new
  policy is proposed in the block that sets it, becomes pending when that block is final, and becomes active when the
  block that made it pending is final (`block_header_state.cpp`); while one is pending, a QC must also carry the
  pending policy's votes (`qc_t::pending_policy_sig`). The policy's serialized form is hashed into the finality
  digest that finalizers sign.
- A finalizer votes on a block by signing either its strong digest or its weak digest (the strong digest followed by
  `WEAK`) and sends a `vote_message` (`vote_message.hpp`: block id, strong flag, BLS public key, BLS signature of
  192 bytes) to its peers. Each new vote is checked on arrival (`aggregate_vote` in `qc.cpp`; duplicates are dropped
  first, and a vote that counts for both policies is checked once) and added to an aggregate.
- A QC (`qc.hpp`) is one aggregate BLS signature plus a bitset of who voted strong and, for a weak QC, a bitset of who
  voted weak: about 205 bytes for 21 finalizers, about twice that while a policy is pending. A block carries a QC in
  block extension 3 (`quorum_certificate_extension`) when the QC it claims is newer than its parent's (`get_qc_data` in
  `controller.cpp`); in normal running the claim moves forward with each block, so nearly every block carries one.
- Checking a QC (`qc_sig_t::verify_signatures`) adds the public keys of the voters together and checks the aggregate
  signature against the strong and weak digests with one `aggregate_verify` per policy (2 pairings for a strong QC,
  3 for a weak one). On replay and when applying irreversible blocks the QC signatures are skipped unless
  `force-all-checks` is set.
- Light clients and bridges that follow Savanna's finality (finality proofs) check the same QCs, on chain with the
  BLS host functions of `BLS_PRIMITIVES2`, or off chain.
- A finalizer node keeps its safety state (per key: the last block voted for, the lock, and the time of the latest
  vote on another branch) in one safety file, a map keyed by BLS public key (`finalizer.hpp`, `fsi_map`).
- The BLS public key is also the finalizer's identity: it finds the voter's place in the policy, matches finalizers
  that are in both the active and the pending policy, and is checked for duplicates in `set_finalizers`.
- In the system contract a finalizer registers its key with `regfinkey`, which takes a proof of possession (a BLS
  signature over the key) to stop rogue-key attacks on the aggregate.

On EOS today there are 21 finalizers of weight 1 each and the threshold is 15.

## What a quantum attacker could do

BLS12-381 rests on discrete logarithms in pairing groups; a large quantum computer running Shor's algorithm finds the
private key of any finalizer from its public key, which is on chain in the finalizer policy, and can then sign any
vote as that finalizer. How many keys an attack needs (21 finalizers, threshold 15):

- 15 to finalize anything on its own.
- From 9 for conflicting finality: two strong QCs on conflicting blocks share at least 2 x 15 - 21 = 9 finalizers,
  so 9 stolen keys plus honest votes on each side of a natural fork are enough.
- 7 to stop strong QCs, by weak votes above `max_weak_sum_before_weak_final` (21 - 15 = 6). A forged vote that arrives
  first also makes the honest finalizer's own vote a duplicate at that node.

With `PQ_BLOCK_SIGNING_KEYS` active and the producers on post-quantum keys, the attacker cannot make new blocks. What
forged votes still allow:

1. Finalizing the wrong side of a fork. Short forks happen in normal running (two producers' blocks at a handover).
   Full nodes see QCs only inside blocks signed by producers, so the attacker works through forged votes sent to
   producers. Fork choice prefers the branch with the latest QC claim, so forged votes also steer producers onto the
   branch the attacker wants. Nodes that see a QC on one side mark it final and never switch back; nodes that see the
   other side do the same: a lasting split of the network. Savanna's finality-violation commitments make such a
   violation provable after the fact, but the stolen keys make it look like the honest finalizers' fault.
2. Deceiving light clients and bridges. This is the worst case. A finality proof is checked against the finalizer
   policy alone, and the finality digest the finalizers sign is made of hashes the attacker chooses freely (policy
   generations, `finality_mroot`, the next level's digest). With 15 keys the attacker signs a made-up digest whose
   `finality_mroot` proves any action it likes, with no real block behind it. It can also commit a made-up pending
   policy digest and move the light client to a policy of its own keys for good; a later fix on chain does not bring
   such a client back.
3. Disrupting liveness: forged weak votes in the name of honest finalizers stop strong QCs from forming.

Without `PQ_BLOCK_SIGNING_KEYS`, the same attacker also forges producer signatures, and the finality votes are only
one of several things broken. The order of work so far (accounts, then producers, then finalizers) follows from
this: finalizer keys matter once the rest is post-quantum.

## Requirements

- Keep Savanna's rules (strong and weak votes, the threshold, the two-policy transition, the safety file) unchanged;
  change only how a vote is signed and how a QC proves the votes.
- Blocks every 0.5 s, so checking a QC and the votes must stay well inside a block interval.
- Bytes per block matter twice: every node relays and stores every block, and the block log is kept forever.
- Light clients must still be able to check finality, on chain and off chain.
- A path from today's chain without a stop: activation by protocol feature, keys registered while BLS keeps working,
  and a policy switch at a block the producers choose.
- Only key types with an implementation already in this tree: FN-DSA (Falcon) through c-fn-dsa, ML-DSA-65 and
  SLH-DSA through BoringSSL.

## Signature sizes and speed

Figures for one finalizer's vote signature. Public keys are in the finalizer policy, so a vote and a QC carry
signatures only, in a raw form without the public key (Spring's packed `fc::crypto::signature` for FN-DSA-512 carries
the key and is 1,564 bytes; the QC needs a raw signature type, or its size more than doubles). Each signature also has
a 1 to 2 byte length prefix. Times are single-core on the test server (x86-64); the post-quantum times are from
`docs/pq_keys.md`, the BLS times from Spring's own `benchmark -f bls` on the same machine (host-function forms, so an
upper bound).

| Scheme | Public key | Signature | Sign | Verify one |
|---|---|---|---|---|
| BLS12-381 (today) | 96 B | 192 B, aggregates to 192 B | not measured | ~2.5 ms (2-pair pairing 2.0–3.1 ms) |
| FN-DSA-512 | 897 B | 666 B | 0.4 ms | 0.03 ms |
| FN-DSA-1024 | 1,793 B | 1,280 B | 0.8–1 ms | 0.05–0.06 ms |
| ML-DSA-44 | 1,312 B | 2,420 B | 0.4–0.5 ms | 0.1 ms |
| ML-DSA-65 | 1,952 B | 3,309 B | 2.8–3.6 ms | 0.4 ms |
| ML-DSA-87 | 2,592 B | 4,627 B | 1.1–1.2 ms | 0.3 ms |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | ~1.3 s | 1.2–1.3 ms |

None of the post-quantum schemes aggregates the way BLS does: a QC of n votes carries n signatures. The options
below are written with FN-DSA-512, the smallest. ML-DSA-65 makes a QC of 21 votes about 69 KB, and SLH-DSA-SHA2-128s
cannot sign a vote within a block (1.3 s for a 0.5 s block), so a finalizer on it would vote on only some blocks and
finality would trail. The first prototype accepted it all the same, so that the costs could be measured side by side
rather than estimated; it stopped finality and was taken out (see "Prototype").

## Options

### A. Hybrid: every QC carries the BLS aggregate and one FN-DSA-512 signature per vote

Each finalizer registers an FN-DSA-512 key next to its BLS key. A vote carries both signatures over the same digest;
a QC carries the BLS aggregate as today plus the FN-DSA-512 signatures of the voters, in bitset order. A QC is valid
only if both parts check. Safe as long as either scheme holds, so it also covers a flaw found in the pre-standard
Falcon before FIPS 206 is final.

### B. FN-DSA-512 only

As A without the BLS part: the QC is the bitsets and one FN-DSA-512 signature per vote. About 190 bytes smaller than A
per QC and much cheaper to check (no pairing), but it depends on Falcon alone, and Falcon is not yet a final standard.
It is also more work than A: the BLS key is the finalizer's identity throughout (the vote message, finding the voter,
matching finalizers across two policies, the safety file, vote metrics), so B needs a new identity and a migration of
the safety file. A natural second step after A once FIPS 206 is published.

### C. Hybrid checkpoints: BLS in every QC, FN-DSA-512 signatures every N blocks

Blocks keep today's BLS QCs. Every N blocks (say N = 120, once a minute) the finalizers also sign the strong digest of
that block with FN-DSA-512 and the next blocks carry a post-quantum certificate for it. Algorand's state proofs are
similar in purpose (periodic Falcon-1024 certificates for light clients, with stake-weighted sampling of signatures),
though they serve light clients rather than consensus. Storage grows by 1/N of A's, but between checkpoints finality is only as safe as BLS: a
quantum attacker can still finalize the wrong side of a short fork and fool light clients that accept non-checkpoint
QCs. It protects long-range history and light clients that wait for checkpoints, not live finality.

### D. Aggregated post-quantum signatures (later)

Two research lines aim to shrink n post-quantum signatures to one proof: hash-based multi-signatures aggregated by a
SNARK (Ethereum's lean consensus work, with XMSS-style signatures), and lattice proofs over Falcon signatures (for
example with LaBRADOR). Reported proofs are tens to hundreds of kilobytes and take seconds to make; they pay off for
hundreds or thousands of signers, not 21, and none is standardized or ready for consensus. Not proposed now; the
format in A leaves room to swap the per-vote list for a proof later.

### E. Signature-free certificates (not proposed)

Some new BFT designs drop certificates from blocks and let each node count the votes it received itself. That changes
Savanna's rules and removes the proofs light clients rely on. Listed for completeness only.

### Cost per block on EOS (21 finalizers, threshold 15, 2 blocks per second)

Estimates from the sizes above. The prototype's QCs with four finalizers have exactly the sizes these figures are
built from (see "Prototype").

| Option | QC bytes per block | Per day | Per year | CPU to check one QC |
|---|---|---|---|---|
| Today (BLS) | ~205 | ~35 MB | ~13 GB | ~3 ms |
| A, all 21 signatures | ~14,200 | ~2.4 GB | ~890 GB | ~3.6 ms |
| A, trimmed to 15 signatures | ~10,200 | ~1.8 GB | ~640 GB | ~3.5 ms |
| B, 21 signatures | ~14,000 | ~2.4 GB | ~880 GB | ~0.6 ms |
| C, N = 120 | ~205 + 14,000 / 120 | ~55 MB | ~20 GB | ~3 ms (+0.6 ms per checkpoint) |
| A with FN-DSA-1024, 21 | ~27,100 | ~4.7 GB | ~1.7 TB | ~4.3 ms |
| A with ML-DSA-44, 21 | ~51,100 | ~8.8 GB | ~3.2 TB | ~5 ms |
| A with ML-DSA-65, 21 | ~69,700 | ~12 GB | ~4.4 TB | ~11 ms |
| A with ML-DSA-87, 21 | ~97,400 | ~16.8 GB | ~6.1 TB | ~11 ms |
| A with SLH-DSA-SHA2-128s, 21 | ~165,200 | ~28.5 GB | ~10.4 TB | ~29 ms, and votes trail (1.3 s to sign) |

The checking CPU also changes on the vote path: today each arriving vote costs a pairing check (~2.5 ms), 21 per
block; FN-DSA-512 adds 0.03 ms to that under A and replaces it under B. Vote traffic grows by 666 bytes a vote, about
14 KB per block per connection for 21 votes, which links already carry.

While a policy change is pending, QCs carry the votes of both policies, so a block's QC is about twice the size
above for the length of the transition (about 28 KB per block under A with 21 votes).

A "trimmed" QC carries post-quantum signatures for just enough weight to pass the threshold (15 of 21), with its own
bitset, while the BLS part keeps all votes. That cuts about 28% of A's bytes at the cost of a second bitset and a rule
for which signatures to keep.

## Suggested path (for the producers to decide)

Decision on 2026-12-17 for this prototype: option A (hybrid), with every post-quantum key type accepted as a
finalizer key so that they can be compared. Questions 2 to 6 below are still open.

1. Now: A, hybrid, FN-DSA-512, trimmed or not as decided below. It keeps everything BLS gives today and adds a
   post-quantum check that does not depend on BLS.
2. When FIPS 206 is final and the hybrid has run for a while: B, drop BLS, by a policy change and a feature.
3. If the storage of A is not acceptable: C first, with A later.

## Design of option A

### Protocol feature

`PQ_FINALIZER_KEYS`, builtin value 29, depending on `PQ_FNDSA_PRESTANDARD` (the prototype depends on `PQ_KEYS` and
needs `PQ_FNDSA_PRESTANDARD` only for FN-DSA keys, so that all four key types can be compared; it also differs from
this section in the wire forms, see "Prototype"). Before activation nothing changes.
After activation a finalizer policy may name a post-quantum key for each finalizer, and once a policy that names them
is active, every QC for that policy must carry the post-quantum signatures. A policy without them keeps today's rules,
so the switch (and a switch back) is a policy change by the system contract, not a code change.

### Finalizer policy

- Every existing policy must keep its exact bytes: its serialized form is hashed into the base digest and into the
  pending-policy digest, and so into the finality digest that light clients follow, and it travels as a diff in the
  finality header extension. A field added to `finalizer_authority` would change all of them (and `binary_extension`
  cannot be used inside a vector element). So the post-quantum keys go in a new policy form (a new authority type and
  a new version of the policy diff in the header extension), used only for policies set with format 1 after
  activation. Policies without post-quantum keys keep today's form and bytes.
- The post-quantum public key is stored whole (FN-DSA-512: 897 bytes), because a node needs it to check a signature
  that does not carry it. 21 keys are about 19 KB, only in the blocks that change the policy.
- `set_finalizers` takes a new packed format (format 1) that adds the key; format 0 stays valid. The host function
  refuses format 1 before the feature is active, a key of a type that is not active, a duplicate key, and a policy in
  which some finalizers have a key and others do not.
- Everything that serializes or shows policies needs the new form: snapshots (a new snapshot version), the fork
  database file (it stores the aggregating QCs; a new version), the state history (SHiP) ABI, deep-mind output, the
  string-key form used by APIs, `get_finalizer_info` and the finality data given to light clients.

### Votes

- A new vote message (`vote_message_v2`: block id, strong flag, BLS public key, BLS signature, FN-DSA-512 signature)
  and a net_plugin protocol version that sends it to peers that understand it. The FN-DSA-512 signature covers the
  same digest as the BLS signature, domain-separated with FN-DSA's context string (for example `SAVANNA_PQ_VOTE`), so
  a vote signature cannot be replayed as any other FN-DSA signature (`fndsa_verify` and account signatures use the
  empty context).
- A finalizer's node needs its post-quantum private key under a name that cannot be mistaken for a block signing key:
  `producer_plugin` treats every non-BLS key in `signature-provider` as a block signing key, and since
  `PQ_BLOCK_SIGNING_KEYS` a `PUB_FNDSA512_...` key is a valid one. So a separate option (for example
  `finalizer-pq-key`), naming the BLS key it belongs to. The policy says which post-quantum key belongs to which BLS
  key; the safety file stays keyed by the BLS key.
- A vote whose post-quantum signature is wrong, for a policy that requires it, is refused like a vote with a bad BLS
  signature (net_plugin then closes the connection). An old-format vote for such a policy is dropped quietly instead,
  so that peers still sending old-format votes during an upgrade are not disconnected.

### QCs

- `qc_t` cannot grow in the middle (`qc_sig_t` sits before `pending_policy_sig`), so one trailing field is appended
  to `quorum_certificate_extension`, holding the post-quantum signature lists of the active and, if any, the pending
  part, each in the order of the set bits (strong, then weak). Blocks before the switch parse as today. Old nodes
  would ignore trailing bytes (fc's unpack does not check that all bytes were read), which does not matter since the
  feature needs every node upgraded; new nodes refuse the field before activation and for policies without keys.
- `qc_sig_t::verify_signatures` checks each listed signature against the policy's key for that bit, then the BLS
  aggregate as today; both must pass. The post-quantum part must have exactly one signature per set bit, so it passes
  the same weight check (`verify_weights`) and strong or weak classification as the BLS part, and the rule that a
  finalizer in both the active and the pending policy voted the same way in both applies to it unchanged.
- `aggregating_qc_sig_t` keeps the post-quantum signature of each vote it adds and emits them with the best QC.

### System contract and tools

Prototype: repository `eos-post-quantum-system-contracts`, built with `eos-post-quantum-cdt`; details in its `docs/pq_keys.md`.

- `regfinpqkey` binds a post-quantum key to a registered BLS key. The proof of possession is a signature by the
  post-quantum key over the contract's name, the finalizer's name and the BLS key, checked with `recover_key`, which works
  for every key type. Post-quantum signatures are not aggregated, so there is no rogue-key attack to stop; the proof shows
  that the registrant holds the key.
- A binding is permanent, even when the BLS key is deleted: `set_finalizers` refuses a BLS key that comes with another
  post-quantum key than it has in a policy in use, and a refusal inside `onblock` would stop schedule updates. To change
  the post-quantum key, a finalizer registers a new BLS key as well.
- `switchpqfin` makes policies name post-quantum keys once 21 top producers have one. Until then finality is BLS only.
  Afterwards a producer without one is passed over, as a producer without a finalizer key is today.
- `spring-util` generates FN-DSA-512 finalizer keys as it does BLS keys today.

### Light clients and bridges

A finality proof carries the QC with its FN-DSA-512 signatures. An on-chain light client checks them with
`fndsa_verify` (15 to 21 calls, about 0.03 ms each in the host, plus contract overhead) and the BLS part as today; an
off-chain client uses any Falcon library. Clients that check only the BLS part do not keep working: they recompute the
digest of each new policy without the post-quantum keys, so the proof of the first post-quantum policy fails and they stop
there (Spring's Savanna light client, `svnn_ibc_tests/ibc_stops_at_pq_policy`). They must be updated before the switch.

Two limits. The first hybrid policy's post-quantum keys reach a light client in a proof that only BLS QCs vouch for,
so the switch must be finished (and light clients moved to it) before a quantum attacker exists; after that, every
policy change is vouched for by post-quantum signatures. And a policy-change proof carries about 19 KB of keys,
which an on-chain light client must keep in RAM.

### Rollout on a live chain

1. Upgrade all nodes; activate `PQ_FINALIZER_KEYS` (15 of 21 producers).
2. Each finalizer generates an FN-DSA-512 key, adds it to its node's signature providers and registers it with
   `regfinkey`.
3. The system contract proposes a policy with both keys for every finalizer. Savanna's usual transition applies: the
   policy is pending, QCs cover both policies, then the new one is active and every QC carries both parts.
4. A finalizer whose post-quantum signer fails cannot vote; up to 6 of 21 can fail before finality stops, as today.
5. Going back is another policy without post-quantum keys, unless the producers decide that the switch is one-way.

## Questions for the producers

1. A (hybrid), B (FN-DSA-512 only) or C (checkpoints) first.
2. Trim QCs to the threshold, or carry every vote.
3. Which key type for finalizers: FN-DSA-512, FN-DSA-1024, ML-DSA-65, ML-DSA-44 or ML-DSA-87 (the prototype measures all
   five).
4. Whether going back to a BLS-only policy stays possible once a post-quantum policy is active.
5. Whether to wait for FIPS 206 before activating, as for account keys.
6. Who updates the known light clients and bridges, and when.
7. Settled 2026-12-17: SLH-DSA-SHA2-128s is not a finalizer key type. On a network with 0.5 s blocks it stopped
   finality (see "Prototype"). The same question is still open for block signing keys (`docs/pq_keys.md`).

## Prototype (2026-12-17)

Option A is built on this branch and on the Alcor port as protocol feature `PQ_FINALIZER_KEYS` (builtin value 29,
depending on `PQ_KEYS`; FN-DSA keys also need `PQ_FNDSA_PRESTANDARD`). The first prototype accepted
FN-DSA-512, FN-DSA-1024, ML-DSA-65 and SLH-DSA-SHA2-128s as finalizer keys, so that they could be compared; after
the measurements below SLH-DSA-SHA2-128s was taken out (`set_finalizers` refuses its type number 3, which stays
unused). Which of the others a chain should allow is question 3 above.

### What was built

- Keys and signatures (`libraries/chain/pq_finalizer_key.{hpp,cpp}`): a finalizer's public key is stored whole, with
  its type (0 FN-DSA-512, 1 FN-DSA-1024, 2 ML-DSA-65, 4 ML-DSA-44, 5 ML-DSA-87; 3 is unused); its text form is
  `PQFIN_<TYPE>_<hex>`. A vote signature is the raw signature (no key in it) over the same 32-byte strong or 36-byte
  weak digest as the BLS signature, with the context string `SAVANNA_PQ_VOTE_V1`, so it cannot be used as an account
  signature or a `fndsa_verify` signature (both use the empty context), nor the other way round. `libfc` gained
  `sign_message` with a context for the three algorithms.
- Finalizer policy: `pq_keys`, one per finalizer, empty for a BLS-only policy. Instead of a new authority type, a
  policy or policy diff that holds post-quantum keys sets the top bit of its packed generation (`0x80000000`) and
  carries the keys after the finalizers. A policy without them packs exactly as before, so every existing digest,
  snapshot and block keeps its bytes (tested). The variant form (APIs, `get_finalizer_info`) shows `pq_keys`.
- `set_finalizers` format 1: each finalizer adds `{type, data}`. Refused before the feature, FN-DSA keys without
  `PQ_FNDSA_PRESTANDARD`, an unknown type, a wrong key length, a key named twice, and a BLS key that changes its
  post-quantum key while a policy that names it is active, pending or proposed (one post-quantum vote serves the
  active and the pending policy, as the BLS vote does; two policies proposed in a row become active and pending
  together). A format 0 policy can follow a post-quantum one; that is how the tests switch back.
- Votes: `vote_message` gains an optional post-quantum signature. Instead of `vote_message_v2` and a new net protocol
  version, the `strong` byte gets bit `0x02` when a signature follows. Old votes keep their bytes. A vote for a
  policy with post-quantum keys is counted only with a valid signature: a wrong one is refused like a bad BLS
  signature (the peer is disconnected), a missing one is dropped quietly (`missing_pq_signature`; the peer stays).
- QCs: instead of a trailing field in `quorum_certificate_extension`, each `qc_sig_t` (active and pending part)
  carries its own list `pq_sigs`, flagged by bit `0x02` of the strong-votes optional byte: one signature per set bit,
  strong bits in index order, then weak. `verify_signatures` checks every one against the policy's key for that bit,
  then the BLS aggregate; the count must equal the number of votes (zero for a BLS-only policy). Aggregation keeps
  each vote's post-quantum signature and the best QC carries them.
- Node: option `finalizer-pq-key = <BLS public key>=KEY:<private key>` (any number, for several key types). The key
  is checked at start-up and never logged; it must belong to one of the node's BLS finalizer keys. When a policy names
  a post-quantum key for a local finalizer, its votes are signed with the matching configured key; if none matches,
  the node warns and its votes do not count. `cleos create key` for the four post-quantum types also prints the
  `PQFIN_...` form.
- Fork database and snapshots: post-quantum vote signatures are not written to the fork database; after a restart
  the aggregation of votes starts again for blocks whose policy needs them (QCs already received are kept). The
  policies in snapshots use the policy form above, so no new snapshot version was needed.

### Tests

Unit tests, `unittests/pq_finalizer_keys_tests.cpp` (17 cases, every key type where it matters, under eos-vm,
eos-vm-jit and eos-vm-oc on this branch, eos-vm and eos-vm-jit on the Alcor port):

- `old_bytes_unchanged`: policies, policy diffs, votes and QCs without post-quantum data pack exactly as before;
  with it, they round-trip.
- `context_string` (5 types): a vote signature does not verify with the empty context; key text forms round-trip.
- `needs_feature`, `bad_policies`: format 1 refused before the feature, and each malformed policy listed above.
- `proposed_policy_keeps_keys`: a second policy that changes a finalizer's post-quantum key is refused while the
  first is only proposed; one with the same keys is accepted and finality goes on through both.
- `policy_runs` (5 types, with a validating node): BLS-only to post-quantum through pending to active, finality goes
  on, every QC for the new policy has one signature of the right size per vote.
- `missing_pq_keys_stall`: with keys configured on only two of four finalizers (threshold 3) finality stops; it goes
  on once the other two have theirs.
- `bad_qc_refused`: a validating node refuses a block whose QC has one bit of a signature flipped, two signatures
  swapped, one missing, none, or one extra, each for the expected reason, and then accepts the block as produced.
- `snapshot_and_restart`: the policy's keys survive a snapshot; a node restarted from its state goes on voting.

Multi-node test, `tests/pq_finalizer_keys_multinode_test.py`: four producer/finalizer nodes, a non-producing node and
a node that joins at the end; each finalizer node has a key of every type in its `config.ini`. The policy goes through
FN-DSA-512, FN-DSA-1024, ML-DSA-65, ML-DSA-44 and ML-DSA-87, with a BLS-only policy between them. For each: the policy becomes
active on every node and finality goes on. Under FN-DSA-512 a finalizer restarts, another is stopped, and finality
goes on only with the restarted node's votes. Then the non-producing node replays its block log with
`--force-all-checks` (every QC checked again) and the late node syncs from genesis through all these policies.
In those first runs SLH-DSA-SHA2-128s came last and was only measured (below); the test no longer runs it.

Spring's suites on this branch (OC build, test server): unit suite 240 of 240, `test_producer_plugin` passed, integration
suite (`nonparallelizable_tests`) 105 of 106: the new multi-node test failed in its SLH-DSA part, which is now
measured instead of checked; run again alone, it passed all 33 checks.

With ML-DSA-44 added (2026-12-17): on this branch the multi-node test passed 38 of 38 checks, the integration suite 106
of 106 and the unit suite 237 of 240; on the Alcor port the multi-node test passed 38 of 38 and the unit suite 163 of
165. The failures are one case, `needs_feature`, once per engine, and both causes are in the test. It activated a
feature before the switch to Savanna was complete (complete the switch first, then activate features); and it gave finalizers new post-quantum keys while their policy was in
use, which `set_finalizers` refuses. The second was found on the Alcor run, and led to the rule for proposed policies
and to `proposed_policy_keeps_keys`. Run again
with the corrected test and that rule (2026-12-17, eos-vm-jit), `pq_finalizer_keys_tests` passes without an error.

With ML-DSA-87 and that rule (2026-12-17, branch `spring`, OC build): all post-quantum unit suites pass under eos-vm-oc,
`needs_feature` and `proposed_policy_keeps_keys` included, and the multi-node test passed 43 of 43 checks.

With MAYO-1, MAYO-2 and HAWK-512 merged as well (2026-12-18, branch `spring`, OC
build): the four post-quantum unit suites pass under eos-vm-oc; the finalizer multi-node test passed 43 of
43 checks, the candidates multi-node test 30 of 30 and the block-key multi-node test 30 of 30; the unit suite passed 240
of 240, `test_producer_plugin` passed, and the integration suite 106 of 106. `needs_feature` no longer fails. The run
before it (no OC) failed 17 integration tests that need an OC build, and the two multi-node runs on a fault in
the test script.

On the Alcor port, with ML-DSA-87 and the three candidates (2026-12-18, build without OC): the
four post-quantum unit suites pass under eos-vm-jit; finalizer multi-node test 43 of 43, candidates multi-node test 30 of
30, block-key multi-node test 30 of 30; unit suite 165 of 165; `test_producer_plugin` passes. Bytes per empty block are
as on Spring (within 12 bytes).

The rest of the Alcor port's tests (2026-12-18, same code): the integration suite without the 17 tests that need OC passed
87 of 89. The other two, `nodeos_short_fork_take_over_test` and its Savanna variant, assumed rounds of about
10 blocks where alcor-chain has 30; with the test corrected both pass. An OC build (LLVM 18)
passes the four post-quantum unit suites under eos-vm-oc, the unit suite 249 of 249, `test_producer_plugin` and the 17
integration tests that need OC. Both lines have now passed the same set of tests; the multi-node tests and the other 89
integration tests ran on Alcor without OC, on Spring with it.

### Measurements (test server, x86-64, four finalizers, threshold 3)

| Finalizer key | Vote | QC extension (unit test) | Block log, bytes per empty block (multi-node) | head − LIB |
|---|---|---|---|---|
| BLS only (today) | 324 B | — | 409 | 2 |
| FN-DSA-512 | 992 B | 2,876 B | 3,082 | 2 |
| FN-DSA-1024 | 1,606 B | 5,332 B | 5,538 | 2 |
| ML-DSA-44 | 2,746 B | 9,892 B | 10,101 | 2 |
| ML-DSA-65 | 3,635 B | 13,448 B | 13,661 | 2 |
| ML-DSA-87 | 4,953 B (computed) | 18,720 B | 18,930 | 2 |
| SLH-DSA-SHA2-128s | 8,182 B | 31,636 B | finality stops | — |

The QC sizes are what the signature sizes give: about 204 bytes plus the signature and a 2-byte length per vote, so
with 21 finalizers about 14.2 KB (FN-DSA-512), 27.1 KB, 51.1 KB, 69.7 KB, 97.4 KB (ML-DSA-87) and 165 KB, as in the cost table above. With FN-DSA
and ML-DSA keys finality stays two blocks behind the head, as with BLS alone; signing and checking add no visible
delay at 0.5 s blocks. In the unit tests the switch to a new policy and 12 more blocks took 0.5 to 0.75 s for FN-DSA
and ML-DSA and about 78 s for SLH-DSA (four finalizers on one node, one SLH-DSA signature about 1.3 s).

SLH-DSA-SHA2-128s on the multi-node network: once its policy is pending, every QC needs SLH-DSA signatures, a
finalizer needs about 1.3 s per vote and blocks come every 0.5 s. Votes fall further and further behind, the shared
chain threads that sign them are also needed to apply blocks, blocks arrive late, short forks appear, and the last
irreversible block stops moving. First run: the policy never became active and the last irreversible block did
not move for four minutes. Second run: the policy became active after 14 s, then the last irreversible block stayed
at the same number for the remaining 2.5 minutes, and only 67 blocks were produced in 180 s instead of 360. Signing on a separate thread and voting
only on the newest block would keep the node responsive, but the finalizers would still vote on different blocks and
rarely form a QC. A policy that cannot form QCs also cannot be replaced, since a new policy takes effect only through
finality. So SLH-DSA-SHA2-128s was taken out as a finalizer key (question 7).

### Not built, and limits

- A contract that checks a finality proof with `fndsa_verify`: other repositories. (`spring-util pq-finalizer` makes the
  keys and the proof that `regfinpqkey` of the prototype system contract asks for.)
- Trimming QCs to the threshold (question 2).
- State history (SHiP): the ABI has `finality_extension_pq` next to `finality_extension`, for the header extension of a
  block whose policy diff has post-quantum keys. Consumers must choose: if the extension has a policy diff (byte 5 is 1)
  and the top bit of its generation is set (byte 9 & 0x80), use the new type. `finality_data` still shows pending policies
  without their post-quantum keys; the same block's header extension has them.
- Old nodes cannot read the new vote, QC and policy forms (the flag bits are refused by their parsers); as for every
  protocol feature, all nodes must be upgraded before activation.
- The finalizer safety file is unchanged (keyed by the BLS key). A node whose post-quantum key is missing or wrong
  still produces and votes with BLS, but its votes do not count; only its log says so.
- Not run: nodes on different machines, a public testnet, 21 finalizers on separate nodes (on four nodes they ran: `docs/pq_keys.md`). The system contract's tests run
  21 finalizers on one node, with each key type and with all types mixed.
