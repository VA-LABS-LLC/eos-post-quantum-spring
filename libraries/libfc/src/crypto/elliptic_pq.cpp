// ML-DSA-65 and SLH-DSA-SHA2-128s on top of the vendored BoringSSL; ML-DSA-44 and ML-DSA-87 from
// mldsa-native.
// Consensus: once PQ_KEYS is active, verify() decides transaction validity, so the BoringSSL commit is
// part of consensus. See docs/pq_keys.md before changing the submodule.
#include <fc/crypto/elliptic_pq.hpp>

#include <openssl/bytestring.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>
#include <openssl/rand.h>
#include <openssl/slhdsa.h>

extern "C" {
#include <fndsa.h>
}
#include <fc_mldsa_native.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace fc { namespace crypto { namespace pq {

namespace {
   const uint8_t* u8(const char* p) { return reinterpret_cast<const uint8_t*>(p); }
   uint8_t*       u8(char* p)       { return reinterpret_cast<uint8_t*>(p); }
   // empty context string (FIPS 204/205 "pure" interface); a valid pointer even when the length is 0
   const uint8_t  no_context[1] = {0};

   static_assert(sizeof(mldsa65::public_key_data)  == MLDSA65_PUBLIC_KEY_BYTES);
   static_assert(sizeof(mldsa65::signature_data)   == MLDSA65_SIGNATURE_BYTES);
   static_assert(sizeof(mldsa65::private_key_data) == MLDSA_SEED_BYTES);
   static_assert(sizeof(slhdsa128s::public_key_data)  == SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES);
   static_assert(sizeof(slhdsa128s::signature_data)   == SLHDSA_SHA2_128S_SIGNATURE_BYTES);
   static_assert(sizeof(slhdsa128s::private_key_data) == SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES);

   // the expanded key structs are large (several KiB); keep them off the stack
   bool parse_mldsa65(const mldsa65::public_key_data& pk, MLDSA65_public_key* out) {
      CBS cbs;
      CBS_init(&cbs, u8(pk.data), sizeof(pk.data));
      return MLDSA65_parse_public_key(out, &cbs) == 1 && CBS_len(&cbs) == 0;
   }
   fc::array<char, 32> sha256_key_id(const char* p, size_t n) {
      const auto h = sha256::hash(p, n);
      fc::array<char, 32> out;
      static_assert(sizeof(out.data) == sizeof(h._hash));
      std::memcpy(out.data, h.data(), sizeof(out.data));
      return out;
   }
} // namespace

// ---------------------------------------------------------------- ML-DSA-65
mldsa65::key_id_data mldsa65::key_id(const public_key_data& pk) {
   return sha256_key_id(pk.data, sizeof(pk.data));
}

bool mldsa65::verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                             const char* ctx, size_t ctx_len, const signature_data& sig) {
   auto pub = std::make_unique<MLDSA65_public_key>();
   if (!parse_mldsa65(pk, pub.get()))
      return false;
   return MLDSA65_verify(pub.get(), u8(sig.data), sizeof(sig.data), u8(msg), msg_len,
                         ctx_len ? u8(ctx) : no_context, ctx_len) == 1;
}

bool mldsa65::verify(const public_key_data& pk, const sha256& digest, const signature_data& sig) {
   return verify_message(pk, digest.data(), digest.data_size(), nullptr, 0, sig);
}

mldsa65::signature_data mldsa65::sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                              const char* ctx, size_t ctx_len) {
   FC_ASSERT(ctx_len <= 255, "context string longer than 255 bytes");
   auto priv = std::make_unique<MLDSA65_private_key>();
   FC_ASSERT(MLDSA65_private_key_from_seed(priv.get(), u8(sk.data), sizeof(sk.data)) == 1, "invalid ML-DSA-65 seed");
   signature_data out;
   FC_ASSERT(MLDSA65_sign(u8(out.data), priv.get(), u8(msg), msg_len, ctx_len ? u8(ctx) : no_context, ctx_len) == 1,
             "ML-DSA-65 signing failed");
   return out;
}

mldsa65::signature_data mldsa65::sign(const private_key_data& sk, const sha256& digest) {
   return sign_message(sk, digest.data(), digest.data_size(), nullptr, 0);
}

mldsa65::public_key_data mldsa65::public_from_private(const private_key_data& sk) {
   auto priv = std::make_unique<MLDSA65_private_key>();
   auto pub  = std::make_unique<MLDSA65_public_key>();
   FC_ASSERT(MLDSA65_private_key_from_seed(priv.get(), u8(sk.data), sizeof(sk.data)) == 1, "invalid ML-DSA-65 seed");
   FC_ASSERT(MLDSA65_public_from_private(pub.get(), priv.get()) == 1);
   CBB cbb;
   FC_ASSERT(CBB_init(&cbb, MLDSA65_PUBLIC_KEY_BYTES) == 1);
   uint8_t* buf = nullptr;
   size_t   len = 0;
   bool ok = MLDSA65_marshal_public_key(&cbb, pub.get()) == 1 && CBB_finish(&cbb, &buf, &len) == 1;
   if (!ok)
      CBB_cleanup(&cbb);
   FC_ASSERT(ok && len == MLDSA65_PUBLIC_KEY_BYTES, "ML-DSA-65 public key encoding failed");
   public_key_data out;
   std::memcpy(out.data, buf, len);
   OPENSSL_free(buf);
   return out;
}

mldsa65::private_key_data mldsa65::generate() {
   auto priv = std::make_unique<MLDSA65_private_key>();
   public_key_data  pk;
   private_key_data seed;
   FC_ASSERT(MLDSA65_generate_key(u8(pk.data), u8(seed.data), priv.get()) == 1, "ML-DSA-65 key generation failed");
   return seed;
}

// ---------------------------------------------------------------- SLH-DSA-SHA2-128s
bool slhdsa128s::verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                const char* ctx, size_t ctx_len, const signature_data& sig) {
   return SLHDSA_SHA2_128S_verify(u8(sig.data), sizeof(sig.data), u8(pk.data), u8(msg), msg_len,
                                  ctx_len ? u8(ctx) : no_context, ctx_len) == 1;
}

bool slhdsa128s::verify(const public_key_data& pk, const sha256& digest, const signature_data& sig) {
   return verify_message(pk, digest.data(), digest.data_size(), nullptr, 0, sig);
}

slhdsa128s::signature_data slhdsa128s::sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                                    const char* ctx, size_t ctx_len) {
   FC_ASSERT(ctx_len <= 255, "context string longer than 255 bytes");
   signature_data out;
   FC_ASSERT(SLHDSA_SHA2_128S_sign(u8(out.data), u8(sk.data), u8(msg), msg_len,
                                   ctx_len ? u8(ctx) : no_context, ctx_len) == 1, "SLH-DSA-SHA2-128s signing failed");
   return out;
}

slhdsa128s::signature_data slhdsa128s::sign(const private_key_data& sk, const sha256& digest) {
   return sign_message(sk, digest.data(), digest.data_size(), nullptr, 0);
}

slhdsa128s::public_key_data slhdsa128s::public_from_private(const private_key_data& sk) {
   public_key_data out;
   SLHDSA_SHA2_128S_public_from_private(u8(out.data), u8(sk.data));
   return out;
}

slhdsa128s::private_key_data slhdsa128s::generate() {
   public_key_data  pk;
   private_key_data sk;
   SLHDSA_SHA2_128S_generate_key(u8(pk.data), u8(sk.data));
   return sk;
}

// ---------------------------------------------------------------- FN-DSA (pre-standard)
// Header bytes (c-fn-dsa): public key 0x00 + logn, signing key 0x50 + logn, signature 0x30 + logn.
// Verification is integer-only; c-fn-dsa picks an AVX2 or a portable path at run time, which must agree
// (the upstream self test checks both against the same known answers).
template<unsigned LOGN>
typename fndsa<LOGN>::key_id_data fndsa<LOGN>::key_id(const public_key_data& pk) {
   return sha256_key_id(pk.data, sizeof(pk.data));
}

template<unsigned LOGN>
bool fndsa<LOGN>::verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                 const char* ctx, size_t ctx_len, const signature_data& sig) {
   static_assert(sizeof(public_key_data) == FNDSA_VRFY_KEY_SIZE(LOGN));
   static_assert(sizeof(signature_data)  == FNDSA_SIGNATURE_SIZE(LOGN));
   if (static_cast<unsigned char>(pk.data[0]) != LOGN)   // this type's degree only
      return false;
   return fndsa_verify(sig.data, sizeof(sig.data), pk.data, sizeof(pk.data), ctx_len ? ctx : nullptr, ctx_len,
                       FNDSA_HASH_ID_RAW, msg, msg_len) == 1;
}

template<unsigned LOGN>
bool fndsa<LOGN>::verify(const public_key_data& pk, const sha256& digest, const signature_data& sig) {
   return verify_message(pk, digest.data(), digest.data_size(), nullptr, 0, sig);
}

namespace {
   template<unsigned LOGN>
   void check_fndsa_private_key(const typename fndsa<LOGN>::private_key_data& sk) {
      using P = fndsa_params<LOGN>;
      static_assert(P::sign_key == FNDSA_SIGN_KEY_SIZE(LOGN));
      FC_ASSERT(static_cast<unsigned char>(sk.data[0]) == 0x50 + LOGN &&
                static_cast<unsigned char>(sk.data[P::sign_key]) == LOGN, "invalid ${a} private key", ("a", P::name));
      // the signing key ends with SHAKE256 of the public key: the two halves must belong together
      uint8_t h[64];
      fndsa_hashed_vrfykey_from_vrfykey(h, sk.data + P::sign_key, P::vrfy_key);
      FC_ASSERT(std::memcmp(h, fndsa_hashed_vrfykey_from_signkey(sk.data, P::sign_key), sizeof(h)) == 0,
                "${a} private key: signing key and public key do not match", ("a", P::name));
   }
}

template<unsigned LOGN>
typename fndsa<LOGN>::signature_data fndsa<LOGN>::sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                                               const char* ctx, size_t ctx_len) {
   FC_ASSERT(ctx_len <= 255, "context string longer than 255 bytes");
   check_fndsa_private_key<LOGN>(sk);
   signature_data out;
   const size_t n = fndsa_sign(sk.data, params::sign_key, ctx_len ? ctx : nullptr, ctx_len, FNDSA_HASH_ID_RAW,
                               msg, msg_len, out.data, sizeof(out.data));
   FC_ASSERT(n == sizeof(out.data), "${a} signing failed", ("a", name));
   return out;
}

template<unsigned LOGN>
typename fndsa<LOGN>::signature_data fndsa<LOGN>::sign(const private_key_data& sk, const sha256& digest) {
   return sign_message(sk, digest.data(), digest.data_size(), nullptr, 0);
}

template<unsigned LOGN>
typename fndsa<LOGN>::public_key_data fndsa<LOGN>::public_from_private(const private_key_data& sk) {
   check_fndsa_private_key<LOGN>(sk);
   public_key_data out;
   std::memcpy(out.data, sk.data + params::sign_key, params::vrfy_key);
   return out;
}

template<unsigned LOGN>
typename fndsa<LOGN>::private_key_data fndsa<LOGN>::generate() {
   private_key_data out;
   FC_ASSERT(fndsa_keygen(LOGN, out.data, out.data + params::sign_key) == 1, "${a} key generation failed", ("a", name));
   return out;
}

template struct fndsa<9>;
template struct fndsa<10>;

// ---------------------------------------------------------------- ML-DSA-44 and ML-DSA-87 (mldsa-native)
// Two builds of the same code for each parameter set (see libraries/mldsa-native): portable C, and on x86-64 an AVX2
// build. The AVX2 builds are compiled with -mavx2 throughout, so they are only called on a CPU that has AVX2, BMI2
// and POPCNT.
namespace {
   struct mldsa_backend {
      const char* name;
      int (*keypair_internal)(uint8_t*, uint8_t*, const uint8_t*);
      int (*signature)(uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
      int (*verify)(const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
   };
   template<unsigned SET> struct mldsa_builds;
   template<> struct mldsa_builds<44> {
      static constexpr size_t sk_bytes = 2560;
      static constexpr mldsa_backend c{"C", FC_MLDSA44_C_keypair_internal, FC_MLDSA44_C_signature, FC_MLDSA44_C_verify};
#if defined(FC_MLDSA_HAVE_AVX2)
      static constexpr mldsa_backend avx2{"AVX2", FC_MLDSA44_AVX2_keypair_internal, FC_MLDSA44_AVX2_signature,
                                          FC_MLDSA44_AVX2_verify};
#endif
   };
   template<> struct mldsa_builds<87> {
      static constexpr size_t sk_bytes = 4896;
      static constexpr mldsa_backend c{"C", FC_MLDSA87_C_keypair_internal, FC_MLDSA87_C_signature, FC_MLDSA87_C_verify};
#if defined(FC_MLDSA_HAVE_AVX2)
      static constexpr mldsa_backend avx2{"AVX2", FC_MLDSA87_AVX2_keypair_internal, FC_MLDSA87_AVX2_signature,
                                          FC_MLDSA87_AVX2_verify};
#endif
   };

   bool mldsa_cpu_has_avx2() {
#if defined(FC_MLDSA_HAVE_AVX2)
      static const bool r = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi2") &&
                            __builtin_cpu_supports("popcnt");
      return r;
#else
      return false;
#endif
   }
   template<unsigned SET>
   const mldsa_backend& mldsa_default() {
#if defined(FC_MLDSA_HAVE_AVX2)
      if (mldsa_cpu_has_avx2())
         return mldsa_builds<SET>::avx2;
#endif
      return mldsa_builds<SET>::c;
   }
   template<unsigned SET>
   const mldsa_backend& mldsa_named(const std::string& n) {
      if (n == mldsa_builds<SET>::c.name)
         return mldsa_builds<SET>::c;
#if defined(FC_MLDSA_HAVE_AVX2)
      if (n == mldsa_builds<SET>::avx2.name) {
         FC_ASSERT(mldsa_cpu_has_avx2(), "this CPU cannot run the AVX2 build of ${a}", ("a", mldsa_native<SET>::name));
         return mldsa_builds<SET>::avx2;
      }
#endif
      FC_THROW("unknown ${a} backend ${n}", ("a", mldsa_native<SET>::name)("n", n));
   }

   template<unsigned SET>
   bool mldsa_verify_with(const mldsa_backend& b, const typename mldsa_native<SET>::public_key_data& pk, const char* msg,
                          size_t msg_len, const char* ctx, size_t ctx_len,
                          const typename mldsa_native<SET>::signature_data& sig) {
      if (ctx_len > 255)
         return false;
      return b.verify(u8(sig.data), u8(msg), msg_len, ctx_len ? u8(ctx) : no_context, ctx_len, u8(pk.data)) == 0;
   }
   // the expanded signing key is rebuilt from the seed for each use and wiped after it
   template<unsigned SET>
   struct mldsa_expanded {
      uint8_t pk[mldsa_native_params<SET>::public_key];
      uint8_t sk[mldsa_builds<SET>::sk_bytes];
      mldsa_expanded(const mldsa_backend& b, const typename mldsa_native<SET>::private_key_data& seed) {
         FC_ASSERT(b.keypair_internal(pk, sk, u8(seed.data)) == 0, "${a} key expansion failed", ("a", mldsa_native<SET>::name));
      }
      ~mldsa_expanded() { OPENSSL_cleanse(sk, sizeof(sk)); }
   };
   template<unsigned SET>
   typename mldsa_native<SET>::signature_data
   mldsa_sign_with(const mldsa_backend& b, const typename mldsa_native<SET>::private_key_data& seed, const char* msg,
                   size_t msg_len, const char* ctx, size_t ctx_len) {
      FC_ASSERT(ctx_len <= 255, "context string longer than 255 bytes");
      auto k = std::make_unique<mldsa_expanded<SET>>(b, seed);
      typename mldsa_native<SET>::signature_data out;
      FC_ASSERT(b.signature(u8(out.data), u8(msg), msg_len, ctx_len ? u8(ctx) : no_context, ctx_len, k->sk) == 0,
                "${a} signing failed", ("a", mldsa_native<SET>::name));
      return out;
   }
   template<unsigned SET>
   typename mldsa_native<SET>::public_key_data
   mldsa_public_with(const mldsa_backend& b, const typename mldsa_native<SET>::private_key_data& seed) {
      auto k = std::make_unique<mldsa_expanded<SET>>(b, seed);
      typename mldsa_native<SET>::public_key_data out;
      std::memcpy(out.data, k->pk, sizeof(out.data));
      return out;
   }
}

template<unsigned SET>
typename mldsa_native<SET>::key_id_data mldsa_native<SET>::key_id(const public_key_data& pk) {
   return sha256_key_id(pk.data, sizeof(pk.data));
}

template<unsigned SET>
bool mldsa_native<SET>::verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                       const char* ctx, size_t ctx_len, const signature_data& sig) {
   return mldsa_verify_with<SET>(mldsa_default<SET>(), pk, msg, msg_len, ctx, ctx_len, sig);
}

template<unsigned SET>
bool mldsa_native<SET>::verify(const public_key_data& pk, const sha256& digest, const signature_data& sig) {
   return verify_message(pk, digest.data(), digest.data_size(), nullptr, 0, sig);
}

template<unsigned SET>
typename mldsa_native<SET>::signature_data
mldsa_native<SET>::sign_message(const private_key_data& sk, const char* msg, size_t msg_len, const char* ctx, size_t ctx_len) {
   return mldsa_sign_with<SET>(mldsa_default<SET>(), sk, msg, msg_len, ctx, ctx_len);
}

template<unsigned SET>
typename mldsa_native<SET>::signature_data mldsa_native<SET>::sign(const private_key_data& sk, const sha256& digest) {
   return sign_message(sk, digest.data(), digest.data_size(), nullptr, 0);
}

template<unsigned SET>
typename mldsa_native<SET>::public_key_data mldsa_native<SET>::public_from_private(const private_key_data& sk) {
   return mldsa_public_with<SET>(mldsa_default<SET>(), sk);
}

template<unsigned SET>
typename mldsa_native<SET>::private_key_data mldsa_native<SET>::generate() {
   private_key_data seed;
   FC_ASSERT(RAND_bytes(u8(seed.data), sizeof(seed.data)) == 1, "${a} key generation failed", ("a", name));
   return seed;
}

template<unsigned SET>
std::vector<std::string> mldsa_native<SET>::backends() {
   std::vector<std::string> r{mldsa_builds<SET>::c.name};
#if defined(FC_MLDSA_HAVE_AVX2)
   if (mldsa_cpu_has_avx2())
      r.push_back(mldsa_builds<SET>::avx2.name);
#endif
   return r;
}

template<unsigned SET>
std::string mldsa_native<SET>::backend_in_use() { return mldsa_default<SET>().name; }

template<unsigned SET>
bool mldsa_native<SET>::verify_message_with(const std::string& backend, const public_key_data& pk, const char* msg,
                                            size_t msg_len, const char* ctx, size_t ctx_len, const signature_data& sig) {
   return mldsa_verify_with<SET>(mldsa_named<SET>(backend), pk, msg, msg_len, ctx, ctx_len, sig);
}

template<unsigned SET>
typename mldsa_native<SET>::signature_data
mldsa_native<SET>::sign_message_with(const std::string& backend, const private_key_data& sk, const char* msg, size_t msg_len,
                                     const char* ctx, size_t ctx_len) {
   return mldsa_sign_with<SET>(mldsa_named<SET>(backend), sk, msg, msg_len, ctx, ctx_len);
}

template<unsigned SET>
typename mldsa_native<SET>::public_key_data
mldsa_native<SET>::public_from_private_with(const std::string& backend, const private_key_data& sk) {
   return mldsa_public_with<SET>(mldsa_named<SET>(backend), sk);
}

template struct mldsa_native<44>;
template struct mldsa_native<87>;

} } } // namespace fc::crypto::pq
