/* randomness for mldsa-native, and a layout check of the SHAKE context fc_mldsa_fips202.h shares with c-fn-dsa */
#include <stddef.h>
#include <stdint.h>
#include <openssl/rand.h>
#include "inner.h" /* c-fn-dsa: shake_context and the fndsa_shake_* functions */

/* the same struct as fc_shake_ctx in fc_mldsa_fips202.h (that header is not included here: it declares the
   fndsa_shake_* functions on fc_shake_ctx, which would clash with inner.h's declarations on shake_context) */
typedef struct {
  uint64_t A[25];
  unsigned dptr, rate;
} fc_shake_ctx_copy;
_Static_assert(sizeof(fc_shake_ctx_copy) == sizeof(shake_context), "SHAKE context layout differs from c-fn-dsa");
_Static_assert(offsetof(fc_shake_ctx_copy, A) == offsetof(shake_context, A), "SHAKE context layout differs");
_Static_assert(offsetof(fc_shake_ctx_copy, dptr) == offsetof(shake_context, dptr), "SHAKE context layout differs");
_Static_assert(offsetof(fc_shake_ctx_copy, rate) == offsetof(shake_context, rate), "SHAKE context layout differs");

int fc_mldsa_randombytes(uint8_t *out, size_t len)
{
  return RAND_bytes(out, len) == 1 ? 0 : -1;
}
