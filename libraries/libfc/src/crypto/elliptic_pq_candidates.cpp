// Candidate post-quantum signature schemes, for measurement only (PQ_CANDIDATES): MAYO-1 and MAYO-2
// through liboqs 0.17.0.
// See libraries/pq-candidates/CMakeLists.txt for the sources and docs/pq_candidates.md for what is measured.
#include <fc/crypto/elliptic_pq.hpp>
#include <fc/exception/exception.hpp>

#include <oqs/oqs.h>

#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

namespace fc { namespace crypto { namespace pq {

namespace {
   const uint8_t* u8(const char* p) { return reinterpret_cast<const uint8_t*>(p); }
   uint8_t*       u8(char* p)       { return reinterpret_cast<uint8_t*>(p); }

   void oqs_once() {
      static std::once_flag f;
      std::call_once(f, [] { OQS_init(); });
   }

   // the bytes actually signed: the message, or (length byte || context || message) when there is a context
   std::vector<uint8_t> framed(const char* msg, size_t msg_len, const char* ctx, size_t ctx_len) {
      std::vector<uint8_t> m;
      if (ctx_len) {
         m.reserve(1 + ctx_len + msg_len);
         m.push_back(static_cast<uint8_t>(ctx_len));
         m.insert(m.end(), u8(ctx), u8(ctx) + ctx_len);
      }
      m.insert(m.end(), u8(msg), u8(msg) + msg_len);
      return m;
   }

   struct oqs_fns {
      OQS_STATUS (*keypair)(uint8_t*, uint8_t*);
      OQS_STATUS (*sign)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*);
      OQS_STATUS (*verify)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
   };
   template<candidate_id Id> oqs_fns oqs_of();
   template<> oqs_fns oqs_of<candidate_id::mayo1>() { return {OQS_SIG_mayo_1_keypair, OQS_SIG_mayo_1_sign, OQS_SIG_mayo_1_verify}; }
   template<> oqs_fns oqs_of<candidate_id::mayo2>() { return {OQS_SIG_mayo_2_keypair, OQS_SIG_mayo_2_sign, OQS_SIG_mayo_2_verify}; }
   static_assert(OQS_SIG_mayo_1_length_public_key == 1456 && OQS_SIG_mayo_1_length_signature == 464 &&
                 OQS_SIG_mayo_1_length_secret_key == 24);
   static_assert(OQS_SIG_mayo_2_length_public_key == 2928 && OQS_SIG_mayo_2_length_signature == 239 &&
                 OQS_SIG_mayo_2_length_secret_key == 24);

   template<candidate_id Id>
   bool do_verify(const typename candidate<Id>::public_key_data& pk, const std::vector<uint8_t>& m,
                  const typename candidate<Id>::signature_data& sig) {
      oqs_once();
      return oqs_of<Id>().verify(m.data(), m.size(), u8(sig.data), sizeof(sig.data), u8(pk.data)) == OQS_SUCCESS;
   }

   template<candidate_id Id>
   typename candidate<Id>::signature_data do_sign(const typename candidate<Id>::private_key_data& sk,
                                                  const std::vector<uint8_t>& m) {
      typename candidate<Id>::signature_data out;
      oqs_once();
      size_t len = sizeof(out.data);
      FC_ASSERT(oqs_of<Id>().sign(u8(out.data), &len, m.data(), m.size(), u8(sk.data)) == OQS_SUCCESS,
                "${a} signing failed", ("a", candidate<Id>::name));
      // MAYO signatures have a fixed length; anything shorter is padded with zeros and
      // would not verify, so refuse it here
      FC_ASSERT(len == sizeof(out.data), "${a} signature has length ${l}", ("a", candidate<Id>::name)("l", len));
      return out;
   }
} // namespace

template<candidate_id Id>
typename candidate<Id>::key_id_data candidate<Id>::key_id(const public_key_data& pk) {
   const auto h = sha256::hash(pk.data, sizeof(pk.data));
   key_id_data out;
   std::memcpy(out.data, h.data(), sizeof(out.data));
   return out;
}

template<candidate_id Id>
bool candidate<Id>::verify_message(const public_key_data& pk, const char* msg, size_t msg_len, const char* ctx,
                                   size_t ctx_len, const signature_data& sig) {
   if (ctx_len > 255)
      return false;
   return do_verify<Id>(pk, framed(msg, msg_len, ctx, ctx_len), sig);
}

template<candidate_id Id>
bool candidate<Id>::verify(const public_key_data& pk, const sha256& digest, const signature_data& sig) {
   return verify_message(pk, digest.data(), digest.data_size(), nullptr, 0, sig);
}

template<candidate_id Id>
typename candidate<Id>::signature_data candidate<Id>::sign_message(const private_key_data& sk, const char* msg,
                                                                   size_t msg_len, const char* ctx, size_t ctx_len) {
   FC_ASSERT(ctx_len <= 255, "context string longer than 255 bytes");
   return do_sign<Id>(sk, framed(msg, msg_len, ctx, ctx_len));
}

template<candidate_id Id>
typename candidate<Id>::signature_data candidate<Id>::sign(const private_key_data& sk, const sha256& digest) {
   return sign_message(sk, digest.data(), digest.data_size(), nullptr, 0);
}

template<candidate_id Id>
typename candidate<Id>::public_key_data candidate<Id>::public_from_private(const private_key_data& sk) {
   public_key_data out;
   std::memcpy(out.data, sk.data + params::sk, params::pk);
   return out;
}

template<candidate_id Id>
typename candidate<Id>::private_key_data candidate<Id>::generate() {
   auto out = std::make_unique<private_key_data>();
   oqs_once();
   FC_ASSERT(oqs_of<Id>().keypair(u8(out->data + params::sk), u8(out->data)) == OQS_SUCCESS,
             "${a} key generation failed", ("a", name));
   return *out;
}

template struct candidate<candidate_id::mayo1>;
template struct candidate<candidate_id::mayo2>;

} } } // namespace fc::crypto::pq
