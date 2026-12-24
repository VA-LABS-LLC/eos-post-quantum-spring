/*
 * mldsa-native configuration for fc: ML-DSA-44 and ML-DSA-87. Each is built twice (see CMakeLists.txt, which sets
 * MLD_CONFIG_PARAMETER_SET and the namespace): a portable C build (FC_MLDSA44_C, FC_MLDSA87_C) and, on x86-64, an
 * AVX2 build (FC_MLDSA44_AVX2, FC_MLDSA87_AVX2, compiled with -mavx2 and using the native arithmetic backend).
 * elliptic_pq.cpp picks one at run time from the CPU's features; both give the same results (FIPS 204), which
 * test_fc checks.
 */
#ifndef FC_MLDSA_CONFIG_H
#define FC_MLDSA_CONFIG_H

#if !defined(MLD_CONFIG_PARAMETER_SET)
#error "MLD_CONFIG_PARAMETER_SET comes from CMakeLists.txt"
#endif

/* SHAKE comes from c-fn-dsa's Keccak (fc_mldsa_fips202.h); no 4-way batched Keccak */
#define MLD_CONFIG_FIPS202_CUSTOM_HEADER "fc_mldsa_fips202.h"
#define MLD_CONFIG_SERIAL_FIPS202_ONLY

#if defined(FC_MLDSA_AVX2)
#define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLD_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#endif

/* randomness for key generation and hedged signing: BoringSSL's RAND_bytes */
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "sys.h"
int fc_mldsa_randombytes(uint8_t *out, size_t len);
static MLD_INLINE int mld_randombytes(uint8_t *out, size_t len)
{
  return fc_mldsa_randombytes(out, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* FC_MLDSA_CONFIG_H */
