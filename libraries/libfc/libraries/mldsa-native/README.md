# mldsa-native (ML-DSA-44 and ML-DSA-87), for fc

`mldsa/` is mldsa-native's source as shipped in liboqs 0.17.0 for ML-DSA-44
(`src/sig/ml_dsa/mldsa-native_ml-dsa-44_x86_64/mldsa`; the `_ref` copy is the same without `src/native`),
copied unmodified. The ML-DSA-87 directory of that release (`mldsa-native_ml-dsa-87_x86_64`) holds the same files,
byte for byte; the parameter set is chosen at compile time. mldsa-native is a project of the PQ Code Package (https://github.com/pq-code-package/mldsa-native),
licensed Apache-2.0 OR ISC OR MIT (SPDX header in every file). liboqs 0.17.0 release tarball sha256:
`1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7`.

`glue/` is fc's: the build configuration, SHAKE from c-fn-dsa's Keccak, and randomness from BoringSSL.
