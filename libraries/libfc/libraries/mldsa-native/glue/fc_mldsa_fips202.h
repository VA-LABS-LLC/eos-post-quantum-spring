/*
 * SHAKE128/SHAKE256 for mldsa-native, on top of the Keccak in c-fn-dsa (libraries/c-fn-dsa/sha3.c), which fc
 * already links. fc_shake_ctx has the layout of c-fn-dsa's shake_context (checked in fc_mldsa_glue.c).
 */
#ifndef FC_MLDSA_FIPS202_H
#define FC_MLDSA_FIPS202_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

typedef struct {
  uint64_t A[25];
  unsigned dptr, rate;
} fc_shake_ctx;

void fndsa_shake_init(fc_shake_ctx *sc, unsigned size);
void fndsa_shake_inject(fc_shake_ctx *sc, const void *in, size_t len);
void fndsa_shake_flip(fc_shake_ctx *sc);
void fndsa_shake_extract(fc_shake_ctx *sc, void *out, size_t len);

typedef fc_shake_ctx mld_shake128ctx;
typedef fc_shake_ctx mld_shake256ctx;

static inline void mld_shake128_init(mld_shake128ctx *c) { fndsa_shake_init(c, 128); }
static inline void mld_shake128_absorb(mld_shake128ctx *c, const uint8_t *in, size_t len) { fndsa_shake_inject(c, in, len); }
static inline void mld_shake128_finalize(mld_shake128ctx *c) { fndsa_shake_flip(c); }
static inline void mld_shake128_squeeze(uint8_t *out, size_t len, mld_shake128ctx *c) { fndsa_shake_extract(c, out, len); }
static inline void mld_shake128_release(mld_shake128ctx *c) { memset(c, 0, sizeof(*c)); }

static inline void mld_shake256_init(mld_shake256ctx *c) { fndsa_shake_init(c, 256); }
static inline void mld_shake256_absorb(mld_shake256ctx *c, const uint8_t *in, size_t len) { fndsa_shake_inject(c, in, len); }
static inline void mld_shake256_finalize(mld_shake256ctx *c) { fndsa_shake_flip(c); }
static inline void mld_shake256_squeeze(uint8_t *out, size_t len, mld_shake256ctx *c) { fndsa_shake_extract(c, out, len); }
static inline void mld_shake256_release(mld_shake256ctx *c) { memset(c, 0, sizeof(*c)); }

static inline void mld_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
  fc_shake_ctx c;
  fndsa_shake_init(&c, 256);
  fndsa_shake_inject(&c, in, inlen);
  fndsa_shake_flip(&c);
  fndsa_shake_extract(&c, out, outlen);
  memset(&c, 0, sizeof(c));
}

#endif /* FC_MLDSA_FIPS202_H */
