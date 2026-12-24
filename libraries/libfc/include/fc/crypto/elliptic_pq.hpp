#pragma once
#include <fc/array.hpp>
#include <fc/crypto/common.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/crypto/sha512.hpp>
#include <fc/exception/exception.hpp>
#include <fc/reflect/reflect.hpp>

#include <cstring>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

// Post-quantum key and signature types (prototype).
//
// Both schemes come from the BoringSSL that Spring already bundles
// (libraries/libfc/libraries/boringssl/bssl, 2587c4974dbe, 2024-10-15):
//   ML-DSA-65          FIPS 204   public key 1952 B, signature 3309 B, private key = 32-byte seed
//   SLH-DSA-SHA2-128s  FIPS 205   public key   32 B, signature 7856 B, private key 64 B
// Signing and verification use the FIPS "pure" interface with an empty context string; the
// message is the 32-byte digest the chain signs today.
//
// Antelope does not carry public keys in transactions: it recovers the key from each signature
// and then checks that key against the authority. Neither scheme can recover a key, so a
// signature here carries its full public key, and recover() means "verify against the carried key,
// then return its key id". WebAuthn signatures use the same shape (elliptic_webauthn.hpp).
//
// Behind its own protocol feature (PQ_FNDSA_PRESTANDARD): FN-DSA-512 and FN-DSA-1024 (Falcon) from c-fn-dsa
// (libraries/libfc/libraries/c-fn-dsa), which follows its author's reading of the expected FIPS 206. There is
// no public FIPS 206 draft; keys and signatures made here may not verify under the final standard.
//   FN-DSA-512    public key  897 B, signature  666 B, private key 1345 B signing key + 897 B public key
//   FN-DSA-1024   public key 1793 B, signature 1280 B, private key 2369 B signing key + 1793 B public key
//
// Behind its own protocol feature (PQ_MLDSA44): ML-DSA-44 (FIPS 204) from mldsa-native
// (libraries/libfc/libraries/mldsa-native, as shipped in liboqs 0.17.0), portable C or AVX2 picked at run time.
//   ML-DSA-44     public key 1312 B, signature 2420 B, private key = 32-byte seed
// Behind its own protocol feature (PQ_MLDSA87): ML-DSA-87 (FIPS 204), from the same mldsa-native source.
//   ML-DSA-87     public key 2592 B, signature 4627 B, private key = 32-byte seed
//
// Key id: what an authority stores and what a public_key_type holds. For ML-DSA-65 it is the SHA-256
// of the 1952-byte encoded key (FN-DSA: of the encoded key as well), so chain state holds 32 B per key; the
// full key travels only in signatures. For SLH-DSA-SHA2-128s the 32-byte public key is its own id.

namespace fc { namespace crypto { namespace pq {

   // Fixed-size byte string kept on the heap, so that std::variant<..., pq types> stays as small as it was
   // with K1/R1/WebAuthn only. Inline fc::array members would make every public_key_type ~2 KB and every
   // signature_type ~8 KB, and fc::raw::unpack(vector<T>) resizes to the claimed element count before
   // reading, which turns a tiny message into a multi-GB allocation. Immutable and shared: copies are cheap.
   // The wire format is identical to fc::array<char, N> (N raw bytes, no length prefix).
   template<size_t N>
   class heap_bytes {
      public:
         using array_type = fc::array<char, N>;
         static constexpr size_t size = N;

         heap_bytes() : _p(zero()) {}                          // no allocation for default-constructed values
         heap_bytes(const array_type& a) : _p(std::make_shared<const array_type>(a)) {}
         explicit heap_bytes(std::shared_ptr<const array_type> p) : _p(std::move(p)) { FC_ASSERT(_p); }

         const array_type& get() const  { return *_p; }
         const char*       data() const { return _p->data; }

         bool operator==(const heap_bytes& o) const { return _p == o._p || std::memcmp(data(), o.data(), N) == 0; }
         bool operator!=(const heap_bytes& o) const { return !(*this == o); }
         bool operator<(const heap_bytes& o) const  { return _p != o._p && std::memcmp(data(), o.data(), N) < 0; }

      private:
         static const std::shared_ptr<const array_type>& zero() {
            static const std::shared_ptr<const array_type> z = std::make_shared<const array_type>();
            return z;
         }
         std::shared_ptr<const array_type> _p;
   };

   // fc::raw serialization: identical to fc::array<char, N>. fc::raw falls back to stream operators for
   // non-reflected types, found here by argument-dependent lookup.
   template<typename Stream, size_t N>
   Stream& operator<<(Stream& s, const heap_bytes<N>& v) { s.write(v.data(), N); return s; }
   template<typename Stream, size_t N>
   Stream& operator>>(Stream& s, heap_bytes<N>& v) {
      // one allocation per element actually present; a short stream throws on read
      auto p = std::make_shared<typename heap_bytes<N>::array_type>();
      s.read(p->data, N);
      v = heap_bytes<N>(std::shared_ptr<const typename heap_bytes<N>::array_type>(std::move(p)));
      return s;
   }

   // raw byte access for both storage forms
   template<size_t N> const fc::array<char, N>& raw_bytes(const fc::array<char, N>& a) { return a; }
   template<size_t N> const fc::array<char, N>& raw_bytes(const heap_bytes<N>& h)      { return h.get(); }

   struct mldsa65 {
      static constexpr const char* name = "ML-DSA-65";
      using public_key_data  = fc::array<char, 1952>;
      using signature_data   = fc::array<char, 3309>;
      using private_key_data = fc::array<char, 32>;   // FIPS 204 seed xi
      using key_id_data      = fc::array<char, 32>;   // SHA-256 of public_key_data
      using carried_key_holder = heap_bytes<1952>;    // the full key, inside a signature
      using signature_holder   = heap_bytes<3309>;
      static key_id_data      key_id(const public_key_data& pk);
      static bool             verify(const public_key_data& pk, const sha256& digest, const signature_data& sig);
      // FIPS pure interface on an arbitrary message and context; verify() is this with the 32-byte digest and
      // an empty context. Exposed for the NIST ACVP vector tests.
      static bool             verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                             const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign(const private_key_data& sk, const sha256& digest);
      // signs msg under a context string (FIPS 204/205/206 "pure" interface); sign(digest) is this with no context
      static signature_data   sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                           const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private(const private_key_data& sk);
      static private_key_data generate();
   };

   struct slhdsa128s {
      static constexpr const char* name = "SLH-DSA-SHA2-128s";
      using public_key_data  = fc::array<char, 32>;
      using signature_data   = fc::array<char, 7856>;
      using private_key_data = fc::array<char, 64>;
      using key_id_data      = public_key_data;        // 32 B: the key is its own id
      using carried_key_holder = public_key_data;      // inline
      using signature_holder   = heap_bytes<7856>;
      static key_id_data      key_id(const public_key_data& pk) { return pk; }
      static bool             verify(const public_key_data& pk, const sha256& digest, const signature_data& sig);
      // FIPS pure interface on an arbitrary message and context; verify() is this with the 32-byte digest and
      // an empty context. Exposed for the NIST ACVP vector tests.
      static bool             verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                             const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign(const private_key_data& sk, const sha256& digest);
      // signs msg under a context string (FIPS 204/205/206 "pure" interface); sign(digest) is this with no context
      static signature_data   sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                           const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private(const private_key_data& sk);
      static private_key_data generate();
   };

   // ML-DSA from mldsa-native, by parameter set
   template<unsigned SET> struct mldsa_native_params;
   template<> struct mldsa_native_params<44> {
      static constexpr const char* name = "ML-DSA-44";
      static constexpr size_t public_key = 1312, sig = 2420;
   };
   template<> struct mldsa_native_params<87> {
      static constexpr const char* name = "ML-DSA-87";
      static constexpr size_t public_key = 2592, sig = 4627;
   };

   template<unsigned SET>
   struct mldsa_native {
      using params = mldsa_native_params<SET>;
      static constexpr const char* name = params::name;
      using public_key_data  = fc::array<char, params::public_key>;
      using signature_data   = fc::array<char, params::sig>;
      using private_key_data = fc::array<char, 32>;   // FIPS 204 seed xi
      using key_id_data      = fc::array<char, 32>;   // SHA-256 of public_key_data
      using carried_key_holder = heap_bytes<params::public_key>;
      using signature_holder   = heap_bytes<params::sig>;
      static key_id_data      key_id(const public_key_data& pk);
      static bool             verify(const public_key_data& pk, const sha256& digest, const signature_data& sig);
      static bool             verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                             const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign(const private_key_data& sk, const sha256& digest);
      static signature_data   sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                           const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private(const private_key_data& sk);
      static private_key_data generate();

      // the builds of mldsa-native in this binary ("C", and "AVX2" on x86-64) and the one in use; tests check
      // that they agree
      static std::vector<std::string> backends();
      static std::string              backend_in_use();
      static bool             verify_message_with(const std::string& backend, const public_key_data& pk, const char* msg,
                                                  size_t msg_len, const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign_message_with(const std::string& backend, const private_key_data& sk, const char* msg,
                                                size_t msg_len, const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private_with(const std::string& backend, const private_key_data& sk);
   };
   using mldsa44 = mldsa_native<44>;
   using mldsa87 = mldsa_native<87>;

   // ---- Candidate schemes, for measurement only (PQ_CANDIDATES) ---------------------------------
   // MAYO-1 and MAYO-2 from liboqs 0.17.0. None is a final standard. A private key holds the scheme's secret key followed by its public
   // key (liboqs gives no way to derive the public key). A context string is bound by signing
   // (length byte || context || message) instead of the message; with no context the message is signed as is.
   enum class candidate_id : uint8_t { mayo1, mayo2 };
   template<candidate_id Id> struct candidate_params;
   template<> struct candidate_params<candidate_id::mayo1> {
      static constexpr const char* name = "MAYO-1";   static constexpr size_t pk = 1456,  sig = 464, sk = 24; };
   template<> struct candidate_params<candidate_id::mayo2> {
      static constexpr const char* name = "MAYO-2";   static constexpr size_t pk = 2928,  sig = 239, sk = 24; };

   template<candidate_id Id>
   struct candidate {
      using params = candidate_params<Id>;
      static constexpr const char* name = params::name;
      using public_key_data  = fc::array<char, params::pk>;
      using signature_data   = fc::array<char, params::sig>;
      using private_key_data = fc::array<char, params::sk + params::pk>;
      using key_id_data      = fc::array<char, 32>;   // SHA-256 of public_key_data
      using carried_key_holder = heap_bytes<params::pk>;
      using signature_holder   = heap_bytes<params::sig>;
      static key_id_data      key_id(const public_key_data& pk);
      static bool             verify(const public_key_data& pk, const sha256& digest, const signature_data& sig);
      static bool             verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                             const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign(const private_key_data& sk, const sha256& digest);
      static signature_data   sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                           const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private(const private_key_data& sk);
      static private_key_data generate();
   };
   using mayo1    = candidate<candidate_id::mayo1>;
   using mayo2    = candidate<candidate_id::mayo2>;

   // holds the key id (see above); every 32-byte value is a well-formed id
   // FN-DSA (Falcon), degree 2^LOGN. Pre-standard, see the top of this file.
   template<unsigned LOGN> struct fndsa_params;
   template<> struct fndsa_params<9> {
      static constexpr const char* name = "FN-DSA-512";
      static constexpr size_t sign_key = 1345, vrfy_key = 897, sig = 666;
   };
   template<> struct fndsa_params<10> {
      static constexpr const char* name = "FN-DSA-1024";
      static constexpr size_t sign_key = 2369, vrfy_key = 1793, sig = 1280;
   };

   template<unsigned LOGN>
   struct fndsa {
      using params = fndsa_params<LOGN>;
      static constexpr const char* name = params::name;
      using public_key_data  = fc::array<char, params::vrfy_key>;
      using signature_data   = fc::array<char, params::sig>;
      // c-fn-dsa has no call that derives the public key from the signing key, so a private key here is the
      // encoded signing key followed by the encoded public key (checked against each other when used)
      using private_key_data = fc::array<char, params::sign_key + params::vrfy_key>;
      using key_id_data      = fc::array<char, 32>;   // SHA-256 of public_key_data
      using carried_key_holder = heap_bytes<params::vrfy_key>;
      using signature_holder   = heap_bytes<params::sig>;
      static key_id_data      key_id(const public_key_data& pk);
      static bool             verify(const public_key_data& pk, const sha256& digest, const signature_data& sig);
      // empty or given context, raw message (no pre-hash); verify() is this with the 32-byte digest
      static bool             verify_message(const public_key_data& pk, const char* msg, size_t msg_len,
                                             const char* ctx, size_t ctx_len, const signature_data& sig);
      static signature_data   sign(const private_key_data& sk, const sha256& digest);
      // signs msg under a context string (FIPS 204/205/206 "pure" interface); sign(digest) is this with no context
      static signature_data   sign_message(const private_key_data& sk, const char* msg, size_t msg_len,
                                           const char* ctx, size_t ctx_len);
      static public_key_data  public_from_private(const private_key_data& sk);
      static private_key_data generate();
   };
   using fndsa512  = fndsa<9>;
   using fndsa1024 = fndsa<10>;

   template<typename Alg>
   struct public_key_shim : public crypto::shim<typename Alg::key_id_data> {
      using crypto::shim<typename Alg::key_id_data>::shim;
      using algorithm = Alg;
      bool valid() const { return true; }
   };

   template<typename Alg>
   class signature {
      public:
         using public_key_type = public_key_shim<Alg>;
         using data_type = signature;          // base58 de/serialization packs the whole object
         signature serialize() const { return *this; }

         signature() = default;
         signature(const typename Alg::carried_key_holder& k, const typename Alg::signature_holder& s) : pub(k), sig(s) {}

         // "Recovery": the carried key's id is returned only if the signature verifies under that key.
         public_key_type recover(const sha256& digest, bool /*check_canonical*/) const {
            FC_ASSERT(Alg::verify(raw_bytes(pub), digest, raw_bytes(sig)), "${a} signature does not verify", ("a", Alg::name));
            return public_key_type(Alg::key_id(raw_bytes(pub)));
         }

         bool operator==(const signature& o) const {
            return raw_bytes(pub) == raw_bytes(o.pub) && sig == o.sig;
         }
         bool operator<(const signature& o) const {
            const auto& a = raw_bytes(pub);
            const auto& b = raw_bytes(o.pub);
            int c = std::memcmp(a.data, b.data, sizeof(a.data));
            if (c != 0) return c < 0;
            return std::memcmp(sig.data(), o.sig.data(), Alg::signature_holder::size) < 0;
         }
         // not cryptographic; for containers. The first bytes of the signatures are hash output or random
         // (ML-DSA c~, SLH-DSA R, FN-DSA header byte then nonce); the last bytes of an ML-DSA signature are
         // low-entropy hint counts.
         size_t get_hash() const {
            size_t h;
            std::memcpy(&h, sig.data(), sizeof(size_t));
            return h;
         }

         typename Alg::carried_key_holder pub;   // the full public key
         typename Alg::signature_holder   sig;
   };

   template<typename Alg>
   struct private_key_shim : public crypto::shim<typename Alg::private_key_data> {
      using crypto::shim<typename Alg::private_key_data>::shim;
      using signature_type  = signature<Alg>;
      using public_key_type = public_key_shim<Alg>;

      signature_type sign(const sha256& digest, bool /*require_canonical*/ = true) const {
         return signature_type(Alg::public_from_private(this->_data), Alg::sign(this->_data, digest));
      }
      public_key_type get_public_key() const {
         return public_key_type(Alg::key_id(Alg::public_from_private(this->_data)));
      }
      sha512 generate_shared_secret(const public_key_type&) const {
         FC_ASSERT(false, "${a} keys do not support shared secrets", ("a", Alg::name));
         return sha512();
      }
      static private_key_shim generate() { return private_key_shim(Alg::generate()); }
   };

   using mldsa65_public_key     = public_key_shim<mldsa65>;
   using mldsa65_signature      = signature<mldsa65>;
   using mldsa65_private_key    = private_key_shim<mldsa65>;
   using slhdsa128s_public_key  = public_key_shim<slhdsa128s>;
   using slhdsa128s_signature   = signature<slhdsa128s>;
   using slhdsa128s_private_key = private_key_shim<slhdsa128s>;
   using fndsa512_public_key     = public_key_shim<fndsa512>;
   using fndsa512_signature      = signature<fndsa512>;
   using fndsa512_private_key    = private_key_shim<fndsa512>;
   using fndsa1024_public_key    = public_key_shim<fndsa1024>;
   using fndsa1024_signature     = signature<fndsa1024>;
   using fndsa1024_private_key   = private_key_shim<fndsa1024>;
   using mldsa44_public_key      = public_key_shim<mldsa44>;
   using mldsa44_signature       = signature<mldsa44>;
   using mldsa44_private_key     = private_key_shim<mldsa44>;
   using mldsa87_public_key      = public_key_shim<mldsa87>;
   using mldsa87_signature       = signature<mldsa87>;
   using mldsa87_private_key     = private_key_shim<mldsa87>;
   using mayo1_public_key        = public_key_shim<mayo1>;
   using mayo1_signature         = signature<mayo1>;
   using mayo1_private_key       = private_key_shim<mayo1>;
   using mayo2_public_key        = public_key_shim<mayo2>;
   using mayo2_signature         = signature<mayo2>;
   using mayo2_private_key       = private_key_shim<mayo2>;

   // keep the key and signature variants small (see heap_bytes)
   static_assert(sizeof(mldsa65_public_key)    <= 32);
   static_assert(sizeof(slhdsa128s_public_key) <= 32);
   static_assert(sizeof(mldsa65_signature)     <= 32);
   static_assert(sizeof(slhdsa128s_signature)  <= 48);
   static_assert(sizeof(fndsa512_public_key)   <= 32);
   static_assert(sizeof(fndsa1024_public_key)  <= 32);
   static_assert(sizeof(fndsa512_signature)    <= 32);
   static_assert(sizeof(fndsa1024_signature)   <= 32);
   static_assert(sizeof(mldsa44_public_key)    <= 32);
   static_assert(sizeof(mldsa44_signature)     <= 32);
   static_assert(sizeof(mldsa87_public_key)    <= 32);
   static_assert(sizeof(mldsa87_signature)     <= 32);

} // namespace pq

template<typename Alg>
struct eq_comparator<pq::signature<Alg>> {
   static bool apply(const pq::signature<Alg>& a, const pq::signature<Alg>& b) { return a == b; }
};
template<typename Alg>
struct less_comparator<pq::signature<Alg>> {
   static bool apply(const pq::signature<Alg>& a, const pq::signature<Alg>& b) { return a < b; }
};

} } // namespace fc::crypto

namespace fc {
   template<size_t N>
   void to_variant(const crypto::pq::heap_bytes<N>& h, variant& v) { to_variant(h.get(), v); }
   template<size_t N>
   void from_variant(const variant& v, crypto::pq::heap_bytes<N>& h) {
      fc::array<char, N> a;
      from_variant(v, a);
      h = crypto::pq::heap_bytes<N>(a);
   }
   template<size_t N> struct get_typename<crypto::pq::heap_bytes<N>> {
      static const char* name() {
         static std::string n = "fc::crypto::pq::heap_bytes<" + std::to_string(N) + ">";
         return n.c_str();
      }
   };
}

FC_REFLECT_DERIVED_TEMPLATE((typename Alg), fc::crypto::pq::public_key_shim<Alg>,
                            (fc::crypto::shim<typename Alg::key_id_data>), BOOST_PP_SEQ_NIL)
FC_REFLECT_DERIVED_TEMPLATE((typename Alg), fc::crypto::pq::private_key_shim<Alg>,
                            (fc::crypto::shim<typename Alg::private_key_data>), BOOST_PP_SEQ_NIL)
FC_REFLECT_TEMPLATE((typename Alg), fc::crypto::pq::signature<Alg>, (pub)(sig))
