# Candidate post-quantum signature schemes, `PQ_CANDIDATES` (measurement only)

> **HAWK-512 was removed from the code on 2026-12-21.** Its authors withdrew it from the NIST process on
> 2026-07-29 after a key-recovery attack (hawk-sign.info: "HAWK is insecure and should not be used"). The figures
> measured with it on 2026-12-17 to 2026-12-19 are kept below as a record; the code that produced them is
> not published here.

Signature schemes that are **not standards**, put on the chain so that their cost can be measured in the same tests as
the standard ones (`docs/pq_keys.md`). The feature is not meant for a public network. Five were tried;
two are here (HAWK-512 was a third until 2026-12-21).

| Scheme | Code | Public key | Signature | Outcome |
|---|---|---|---|---|
| MAYO-1 | liboqs 0.17.0 | 1,456 B | 464 B | kept |
| MAYO-2 | liboqs 0.17.0 | 2,928 B | 239 B | kept |
| HAWK-512 | round-2 submission, AVX2 code | 1,024 B | 555 B | removed 2026-12-21: withdrawn by its authors, see above |
| UOV ov-Is-pkc-skc | liboqs 0.17.0 | 66,576 B | 96 B | dropped: over a chain limit |
| SQIsign p324_3 (level I) | liboqs 0.17.0 | 83 B | 200 B | dropped: works, but checking a signature is too slow |

## How they are wired

* Feature `PQ_CANDIDATES` (builtin 32), depends on `PQ_MLDSA87`. On activation the number of supported key types goes
  from 9 to 11: key, signature and private key variants 9 and 10 (prefixes `MAYO1`, `MAYO2`). With HAWK-512 it was 9 to 12
  and variants 9 to 11. On the development branch the results below come from, it was builtin 31 and variants 8 to 12.
* As for the other post-quantum key types, a signature carries its full public key and an authority holds the
  SHA-256 of that key (32 B in chain state for every scheme).
* Block signing keys: allowed once `PQ_BLOCK_SIGNING_KEYS` is also active (nothing specific to the candidates).
* Finalizer keys: `set_finalizers` format 1 types 6 and 7 (8 was HAWK-512), refused unless `PQ_CANDIDATES` is active.
* A context string (the finalizer vote context) is bound by signing `length byte || context || message`; the schemes
  have no context input of their own.
* liboqs gives no way to compute a public key from a secret key, so a private key here is the secret key followed by
  the public key.

## Code

* liboqs 0.17.0 (`liboqs-0.17.0.tar.gz`, sha256
  `1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7`) is built outside this tree as a minimal static
  library (at least `SIG_mayo_1;SIG_mayo_2` in `-DOQS_MINIMAL_BUILD`, with `-DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DOQS_OPT_TARGET=auto`) and given with `-DFC_LIBOQS_PREFIX=<install dir>`; the
  build stops without it. `OQS_OPT_TARGET=haswell` leaves out the AES instructions, and MAYO, which expands its keys
  with AES, is then much slower (measured: MAYO-1 verify 1,981 us instead of 109 us).
* `libraries/libfc/src/crypto/elliptic_pq_candidates.cpp`: the schemes behind the same interface as the others.

## Tests

* `test_fc`: `pq_keys/candidate_schemes`.
* `pq_keys_tests`: `candidates_*`, `candidate_keys`, `candidate_accounts`, `candidate_unactivated_signature_type`,
  `candidate_recover_key` (every scheme).
* `pq_block_keys_tests`: `sign_and_check_times` and `candidate_schedule` (one producer per scheme).
* `pq_migration_tests`: `cost_per_candidate_key_type` (RAM and NET of one transfer).
* `pq_finalizer_keys_tests`: every test over all key types, and `policy_21_finalizers` (21 finalizers, as on EOS).
* `tests/pq_finalizer_keys_multinode_test.py` with `PQ_CHECKED=MAYO1,MAYO2`.

## Results

Development branch with all five candidates, on the test server (x86-64, eos-vm-oc), 2026-12-17. FN-DSA-512 from the same run for comparison.

| | FN-DSA-512 | MAYO-1 | MAYO-2 | HAWK-512 | SQIsign | UOV |
|---|---|---|---|---|---|---|
| Sign / check a block | 400 / 33 us | 246 / 123 us | 116 / 68 us | 45 / 67 us | 87 / 11.9 ms | 344 / 507 us |
| One transfer, billed NET (K1 128 B) | 416 B | 488 B | 744 B | 424 B | 176 B | 13,440 B |
| Account RAM after moving from K1 (2,724 B) | 2,722 B | 2,722 B | 2,722 B | 2,722 B | 2,722 B | 2,722 B |
| Empty block, producer key of this type (K1 401 B) | 1,899 B | 2,256 B | 3,503 B | 1,915 B | 619 B | 67,008 B |
| QC extension, 21 finalizers | 14,234 B | 9,992 B | 5,267 B | 11,903 B | 4,448 B | refused |
| Empty block, 4 finalizers, multi-node (BLS only 409 B) | 3,085 B | 2,277 B | 1,377 B | 2,645 B | 1,224 B | not reached |
| head - LIB there (BLS only 2) | 2 | 2 | 2 | 2 | 2 | not reached |

* MAYO-1, MAYO-2, HAWK-512: every test passes; multi-node test 30 of 30. Merged with the other key types (renumbered: builtin
  32, key types 9 to 11), they pass there too (2026-12-18, OC build): candidates multi-node test 30 of 30, unit suite
  240 of 240, integration suite 106 of 106. On the Alcor port (key types 11 to 13 there; build without OC, 2026-12-18)
  the candidates multi-node test passes 30 of 30 and the unit suite 165 of 165, with the same sizes; with OC the unit
  suite passes 249 of 249, and the integration suite passes (see `pq_finalizers_design.md`).
* UOV: a policy of 21 finalizers holds 1.4 MB of public keys; its transaction needs 1,401,187 B of NET and the limit is
  524,288 B. `set_finalizers` with even four keys fails in the unit test and on the multi-node network, and a contract
  cannot recover such a key (`recover_key` test). Dropped.
* SQIsign: every unit test passes and finality goes on with four finalizers on the multi-node network. One check of 20
  failed there, a fault in the test: it asked a node for the policy before that node had switched; the test now waits.
  The cost is time: 11.6 ms to check one signature. With 21 finalizers a node checks 21 votes and 21 signatures of a QC
  per block, about 490 ms of one core every 500 ms (computed, not run in real time), and each transfer signed with it
  costs a node about 11 ms. Dropped for that cost on 2026-12-17; the code that was tested is not published here.
* Run on 2026-12-19: 21 finalizers of eight mixed types on four nodes in real time (`docs/pq_keys.md`).
* Not run: 21 finalizers of one candidate type in real time, nodes on different machines.
