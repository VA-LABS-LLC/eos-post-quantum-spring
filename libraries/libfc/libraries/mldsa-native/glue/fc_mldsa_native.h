/* The builds of mldsa-native's API used by fc: ML-DSA-44 and ML-DSA-87, each as portable C and (x86-64) with AVX2;
   see fc_mldsa_config.h and CMakeLists.txt. Return 0 on success. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define FC_MLDSA_DECLARE(P, PK, SK, SIG)                                                                        \
   int P##_keypair_internal(uint8_t pk[PK], uint8_t sk[SK], const uint8_t seed[32]);                           \
   int P##_signature(uint8_t sig[SIG], const uint8_t* m, size_t mlen, const uint8_t* ctx, size_t ctxlen,       \
                     const uint8_t sk[SK]);                                                                     \
   int P##_verify(const uint8_t sig[SIG], const uint8_t* m, size_t mlen, const uint8_t* ctx, size_t ctxlen,    \
                  const uint8_t pk[PK]);
FC_MLDSA_DECLARE(FC_MLDSA44_C, 1312, 2560, 2420)
FC_MLDSA_DECLARE(FC_MLDSA87_C, 2592, 4896, 4627)
#if defined(FC_MLDSA_HAVE_AVX2)
FC_MLDSA_DECLARE(FC_MLDSA44_AVX2, 1312, 2560, 2420)
FC_MLDSA_DECLARE(FC_MLDSA87_AVX2, 2592, 4896, 4627)
#endif
#undef FC_MLDSA_DECLARE
#ifdef __cplusplus
}
#endif
