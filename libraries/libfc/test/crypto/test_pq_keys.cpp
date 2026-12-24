#include <boost/test/unit_test.hpp>

#include <fc/crypto/private_key.hpp>
#include <fc/crypto/public_key.hpp>
#include <fc/crypto/signature.hpp>
#include <fc/io/raw.hpp>

#include <chrono>
#include <cstring>

using namespace fc::crypto;
using namespace fc;

namespace {

template<typename Shim>
struct pq_case {
   static private_key generate() { return private_key::generate<Shim>(); }
};

// sign, recover, string and binary round trips, and the ways a signature must fail
template<typename Shim, typename SigType>
void exercise(const std::string& pub_prefix, const std::string& sig_prefix, const std::string& pvt_prefix,
              size_t sig_bytes) {
   private_key priv = pq_case<Shim>::generate();
   public_key  pub  = priv.get_public_key();
   BOOST_CHECK(pub.valid());

   const sha256 digest = sha256::hash(std::string("pq key test"));
   signature sig = priv.sign(digest);

   // the chain's path: recover the key from (signature, digest)
   BOOST_CHECK(public_key(sig, digest) == pub);

   // strings
   const std::string pub_str = pub.to_string({});
   const std::string sig_str = sig.to_string({});
   const std::string pvt_str = priv.to_string({});
   BOOST_CHECK(pub_str.rfind(pub_prefix, 0) == 0);
   BOOST_CHECK(sig_str.rfind(sig_prefix, 0) == 0);
   BOOST_CHECK(pvt_str.rfind(pvt_prefix, 0) == 0);
   BOOST_CHECK(public_key(pub_str) == pub);
   BOOST_CHECK(signature(sig_str) == sig);
   BOOST_CHECK(private_key(pvt_str).get_public_key() == pub);

   // binary (what goes into transactions and permission objects)
   auto packed_sig = fc::raw::pack(sig);
   auto packed_pub = fc::raw::pack(pub);
   BOOST_CHECK(fc::raw::unpack<signature>(packed_sig) == sig);
   BOOST_CHECK(fc::raw::unpack<public_key>(packed_pub) == pub);
   BOOST_TEST_MESSAGE(pub_prefix << " packed public key " << packed_pub.size() << " B, packed signature "
                      << packed_sig.size() << " B, public key string " << pub_str.size() << " chars");
   BOOST_CHECK(packed_sig.size() > sig_bytes);   // signature carries the public key
   BOOST_CHECK_EQUAL(packed_pub.size(), 1u + 32u);  // what an authority stores: the 32-byte key id
   // the key id is derived from the carried key
   {
      // packed signature: variant index (1 byte), then SigType's own encoding
      const auto typed = fc::raw::unpack<SigType>(std::vector<char>(packed_sig.begin() + 1, packed_sig.end()));
      using alg = typename SigType::public_key_type::algorithm;
      BOOST_CHECK(public_key(typename SigType::public_key_type(alg::key_id(pq::raw_bytes(typed.pub)))) == pub);
   }

   // another digest: verification fails, so no key comes out
   BOOST_CHECK_THROW(public_key(sig, sha256::hash(std::string("other"))), fc::exception);

   // one flipped bit in the signature bytes
   {
      auto bad = packed_sig;
      bad[bad.size() - 10] ^= 0x01;
      auto s = fc::raw::unpack<signature>(bad);
      BOOST_CHECK_THROW(public_key(s, digest), fc::exception);
   }

   // a valid signature presented with someone else's (full) public key
   {
      private_key other = pq_case<Shim>::generate();
      BOOST_CHECK(!(other.get_public_key() == pub));
      auto bad = packed_sig;
      auto other_sig = fc::raw::pack(other.sign(digest));
      // layout: variant index (1 byte), then the carried public key, then the signature bytes
      const size_t key_bytes = packed_sig.size() - 1 - sig_bytes;
      std::copy(other_sig.begin() + 1, other_sig.begin() + 1 + key_bytes, bad.begin() + 1);
      auto s = fc::raw::unpack<signature>(bad);
      BOOST_CHECK_THROW(public_key(s, digest), fc::exception);
   }

   // a second signature of the same digest also recovers the same key
   BOOST_CHECK(public_key(priv.sign(digest), digest) == pub);

   // shared secrets are an elliptic-curve feature only
   BOOST_CHECK_THROW(priv.generate_shared_secret(pub), fc::exception);
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_keys)

BOOST_AUTO_TEST_CASE(mldsa65_keys) try {
   exercise<pq::mldsa65_private_key, pq::mldsa65_signature>("PUB_MLDSA65_", "SIG_MLDSA65_", "PVT_MLDSA65_", 3309);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(slhdsa128s_keys) try {
   exercise<pq::slhdsa128s_private_key, pq::slhdsa128s_signature>("PUB_SLHDSA128S_", "SIG_SLHDSA128S_",
                                                                  "PVT_SLHDSA128S_", 7856);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(fndsa512_keys) try {
   exercise<pq::fndsa512_private_key, pq::fndsa512_signature>("PUB_FNDSA512_", "SIG_FNDSA512_", "PVT_FNDSA512_", 666);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(fndsa1024_keys) try {
   exercise<pq::fndsa1024_private_key, pq::fndsa1024_signature>("PUB_FNDSA1024_", "SIG_FNDSA1024_", "PVT_FNDSA1024_",
                                                                1280);
} FC_LOG_AND_RETHROW();

// FN-DSA private keys are signing key + public key; the halves must match, and the degree must be the type's
BOOST_AUTO_TEST_CASE(fndsa_private_key_checks) try {
   const sha256 d = sha256::hash(std::string("fndsa halves"));
   auto a = pq::fndsa512_private_key::generate();
   auto b = pq::fndsa512_private_key::generate();
   auto mixed = a;
   std::memcpy(mixed._data.data + pq::fndsa512::params::sign_key, b._data.data + pq::fndsa512::params::sign_key,
               pq::fndsa512::params::vrfy_key);
   BOOST_CHECK_THROW(mixed.sign(d), fc::exception);
   BOOST_CHECK_THROW(mixed.get_public_key(), fc::exception);
   // a FN-DSA-512 signature and key do not verify as FN-DSA-1024, whatever the bytes
   auto sig512 = a.sign(d);
   BOOST_CHECK(sig512.recover(d, true)._data == a.get_public_key()._data);
   pq::fndsa1024::public_key_data k{};
   pq::fndsa1024::signature_data  s{};
   std::memcpy(k.data, pq::raw_bytes(sig512.pub).data, pq::fndsa512::params::vrfy_key);
   std::memcpy(s.data, pq::raw_bytes(sig512.sig).data, pq::fndsa512::params::sig);
   BOOST_CHECK(!pq::fndsa1024::verify(k, d, s));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa44_keys) try {
   exercise<pq::mldsa44_private_key, pq::mldsa44_signature>("PUB_MLDSA44_", "SIG_MLDSA44_", "PVT_MLDSA44_", 2420);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa87_keys) try {
   exercise<pq::mldsa87_private_key, pq::mldsa87_signature>("PUB_MLDSA87_", "SIG_MLDSA87_", "PVT_MLDSA87_", 4627);
} FC_LOG_AND_RETHROW();

// the portable C and AVX2 builds of mldsa-native agree: same public key from a seed, and each verifies the
// other's signatures (signing is hedged, so signatures themselves differ from call to call)
template<typename Alg>
void backends_agree() {
   const auto backends = Alg::backends();
   BOOST_TEST_MESSAGE(Alg::name << " backends: " << backends.size() << ", in use " << Alg::backend_in_use());
   BOOST_REQUIRE(!backends.empty());
   const char ctx[] = "ctx";
   for (int round = 0; round < 8; ++round) {
      const auto seed = Alg::generate();
      const std::string msg = "backend check " + std::to_string(round);
      const auto pk = Alg::public_from_private(seed);
      for (const auto& b : backends) {
         BOOST_CHECK(Alg::public_from_private_with(b, seed) == pk);
         const auto sig = Alg::sign_message_with(b, seed, msg.data(), msg.size(), ctx, 3);
         for (const auto& v : backends) {
            BOOST_CHECK(Alg::verify_message_with(v, pk, msg.data(), msg.size(), ctx, 3, sig));
            BOOST_CHECK(!Alg::verify_message_with(v, pk, msg.data(), msg.size(), nullptr, 0, sig));
            BOOST_CHECK(!Alg::verify_message_with(v, pk, msg.data(), msg.size() - 1, ctx, 3, sig));
         }
      }
   }
   // the seed alone fixes the key: two derivations give the same key, two seeds different keys
   const auto s1 = Alg::generate(), s2 = Alg::generate();
   BOOST_CHECK(Alg::public_from_private(s1) == Alg::public_from_private(s1));
   BOOST_CHECK(!(Alg::public_from_private(s1) == Alg::public_from_private(s2)));
}

BOOST_AUTO_TEST_CASE(mldsa44_backends_agree) try { backends_agree<pq::mldsa44>(); } FC_LOG_AND_RETHROW();
BOOST_AUTO_TEST_CASE(mldsa87_backends_agree) try { backends_agree<pq::mldsa87>(); } FC_LOG_AND_RETHROW();

// Time to sign and to verify one 32-byte digest (informational; one core): ML-DSA-44 and ML-DSA-87 through each build
// of mldsa-native, and ML-DSA-65 through BoringSSL, the chain's other ML-DSA implementation
BOOST_AUTO_TEST_CASE(mldsa_times) try {
   using clk = std::chrono::steady_clock;
   const int n = 300;
   const char ctx[] = "";
   auto report = [&](const std::string& label, auto&& sign_one, auto&& verify_one) {
      const auto t0 = clk::now();
      for (int i = 0; i < n; ++i) sign_one(i);
      const auto t1 = clk::now();
      for (int i = 0; i < n; ++i) BOOST_REQUIRE(verify_one(i));
      const auto t2 = clk::now();
      using us = std::chrono::microseconds;
      BOOST_TEST_MESSAGE(label << ": sign " << std::chrono::duration_cast<us>(t1 - t0).count() / n << " us, verify "
                         << std::chrono::duration_cast<us>(t2 - t1).count() / n << " us (mean of " << n << ")");
   };
   std::vector<std::string> msgs;
   for (int i = 0; i < n; ++i) msgs.push_back(sha256::hash(std::to_string(i)).str().substr(0, 32));
   auto each_build = [&]<typename Alg>(Alg) {
      for (const auto& b : Alg::backends()) {
         const auto seed = Alg::generate();
         const auto pk   = Alg::public_from_private_with(b, seed);
         std::vector<typename Alg::signature_data> sigs(n);
         report(std::string(Alg::name) + " mldsa-native " + b,
                [&](int i) { sigs[i] = Alg::sign_message_with(b, seed, msgs[i].data(), 32, ctx, 0); },
                [&](int i) { return Alg::verify_message_with(b, pk, msgs[i].data(), 32, ctx, 0, sigs[i]); });
      }
   };
   each_build(pq::mldsa44{});
   each_build(pq::mldsa87{});
   {
      const auto seed = pq::mldsa65::generate();
      const auto pk   = pq::mldsa65::public_from_private(seed);
      std::vector<pq::mldsa65::signature_data> sigs(n);
      report("ML-DSA-65 BoringSSL",
             [&](int i) { sigs[i] = pq::mldsa65::sign_message(seed, msgs[i].data(), 32, ctx, 0); },
             [&](int i) { return pq::mldsa65::verify_message(pk, msgs[i].data(), 32, ctx, 0, sigs[i]); });
   }
} FC_LOG_AND_RETHROW();

// candidate schemes (PQ_CANDIDATES, measurement only): a signature verifies under its key only, for its message
// and context only; a flipped bit fails; variant positions 11 to 13 on alcor-chain (9 to 11 on Spring); sign and verify times on one core
template<typename Alg, typename Shim>
void candidate_check(uint32_t index, int n) {
   using clk = std::chrono::steady_clock;
   using us  = std::chrono::microseconds;
   const auto k0 = clk::now();
   const auto sk = Alg::generate();
   const auto k1 = clk::now();
   const auto pk = Alg::public_from_private(sk);
   const char ctx[] = "ctx";
   std::vector<std::string> msgs;
   for (int i = 0; i < n; ++i) msgs.push_back(sha256::hash(std::to_string(i)).str().substr(0, 32));
   std::vector<typename Alg::signature_data> sigs(n);
   const auto t0 = clk::now();
   for (int i = 0; i < n; ++i) sigs[i] = Alg::sign_message(sk, msgs[i].data(), 32, nullptr, 0);
   const auto t1 = clk::now();
   for (int i = 0; i < n; ++i) BOOST_REQUIRE(Alg::verify_message(pk, msgs[i].data(), 32, nullptr, 0, sigs[i]));
   const auto t2 = clk::now();
   BOOST_TEST_MESSAGE(Alg::name << ": keygen " << std::chrono::duration_cast<us>(k1 - k0).count() << " us, sign "
                      << std::chrono::duration_cast<us>(t1 - t0).count() / n << " us, verify "
                      << std::chrono::duration_cast<us>(t2 - t1).count() / n << " us (mean of " << n << ")");
   BOOST_CHECK(!Alg::verify_message(pk, msgs[0].data(), 32, ctx, 3, sigs[0]));
   const auto with_ctx = Alg::sign_message(sk, msgs[0].data(), 32, ctx, 3);
   BOOST_CHECK(Alg::verify_message(pk, msgs[0].data(), 32, ctx, 3, with_ctx));
   BOOST_CHECK(!Alg::verify_message(pk, msgs[0].data(), 32, nullptr, 0, with_ctx));
   if (n > 1) BOOST_CHECK(!Alg::verify_message(pk, msgs[1].data(), 32, nullptr, 0, sigs[0]));
   auto bad = sigs[0];
   bad.data[sizeof(bad.data) / 2] ^= 0x01;
   BOOST_CHECK(!Alg::verify_message(pk, msgs[0].data(), 32, nullptr, 0, bad));
   const auto other = Alg::public_from_private(Alg::generate());
   BOOST_CHECK(!Alg::verify_message(other, msgs[0].data(), 32, nullptr, 0, sigs[0]));

   const auto priv = private_key::generate<Shim>();
   const auto pub  = priv.get_public_key();
   BOOST_CHECK_EQUAL(pub.which(), index);
   const auto d   = sha256::hash(std::string("candidate"));
   const auto sig = priv.sign(d);
   BOOST_CHECK_EQUAL(sig.which(), index);
   BOOST_CHECK(public_key(sig, d) == pub);
   BOOST_CHECK(public_key(pub.to_string({})) == pub);
   BOOST_CHECK(private_key(priv.to_string({})).get_public_key() == pub);
   BOOST_CHECK(fc::raw::unpack<signature>(fc::raw::pack(sig)) == sig);
}

BOOST_AUTO_TEST_CASE(candidate_schemes) try {
   candidate_check<pq::mayo1, pq::mayo1_private_key>(11, 100);
   candidate_check<pq::mayo2, pq::mayo2_private_key>(12, 100);
} FC_LOG_AND_RETHROW();

// existing key types keep their variant positions, so every K1/R1/WA/EM/ED encoding is unchanged;
// on alcor-chain EM and ED hold 3 and 4, so the post-quantum types are 5 to 9 (3 to 7 on AntelopeIO Spring)
BOOST_AUTO_TEST_CASE(existing_indices_unchanged) try {
   BOOST_CHECK_EQUAL(private_key::generate<ecc::private_key_shim>().get_public_key().which(), 0u);
   BOOST_CHECK_EQUAL(private_key::generate<r1::private_key_shim>().get_public_key().which(), 1u);
   BOOST_CHECK_EQUAL(private_key::generate<pq::mldsa65_private_key>().get_public_key().which(), 5u);
   BOOST_CHECK_EQUAL(private_key::generate<pq::slhdsa128s_private_key>().get_public_key().which(), 6u);
   BOOST_CHECK_EQUAL(private_key::generate<pq::fndsa512_private_key>().get_public_key().which(), 7u);
   BOOST_CHECK_EQUAL(private_key::generate<em::private_key_shim>().get_public_key().which(), 3u);
   BOOST_CHECK_EQUAL(private_key::generate<ed::private_key_shim>().get_public_key().which(), 4u);
   BOOST_CHECK_EQUAL(private_key::generate<pq::fndsa1024_private_key>().get_public_key().which(), 8u);
   BOOST_CHECK_EQUAL(private_key::generate<pq::mldsa44_private_key>().get_public_key().which(), 9u);
    BOOST_CHECK_EQUAL(private_key::generate<pq::mldsa87_private_key>().get_public_key().which(), 10u);
   // a K1 key still prints in the legacy EOS... form
   auto k1 = private_key::generate<ecc::private_key_shim>().get_public_key().to_string({});
   BOOST_CHECK(k1.rfind("EOS", 0) == 0);
} FC_LOG_AND_RETHROW();

// a PQ signature cannot be mistaken for another scheme's: recovering it yields its own key type
BOOST_AUTO_TEST_CASE(mixed_types) try {
   const sha256 d = sha256::hash(std::string("mixed"));
   auto k1  = private_key::generate<ecc::private_key_shim>();
   auto ml  = private_key::generate<pq::mldsa65_private_key>();
   auto slh = private_key::generate<pq::slhdsa128s_private_key>();
   BOOST_CHECK(public_key(k1.sign(d), d) == k1.get_public_key());
   BOOST_CHECK(public_key(ml.sign(d), d) == ml.get_public_key());
   BOOST_CHECK(public_key(slh.sign(d), d) == slh.get_public_key());
   BOOST_CHECK(!(public_key(ml.sign(d), d) == slh.get_public_key()));
   auto f512  = private_key::generate<pq::fndsa512_private_key>();
   auto f1024 = private_key::generate<pq::fndsa1024_private_key>();
   BOOST_CHECK(public_key(f512.sign(d), d) == f512.get_public_key());
   BOOST_CHECK(public_key(f1024.sign(d), d) == f1024.get_public_key());
   BOOST_CHECK_EQUAL(public_key(f512.sign(d), d).which(), 7u);
   BOOST_CHECK_EQUAL(public_key(f1024.sign(d), d).which(), 8u);
   auto ml44 = private_key::generate<pq::mldsa44_private_key>();
   BOOST_CHECK(public_key(ml44.sign(d), d) == ml44.get_public_key());
   BOOST_CHECK_EQUAL(public_key(ml44.sign(d), d).which(), 9u);
   BOOST_CHECK(!(public_key(ml44.sign(d), d) == ml.get_public_key()));
   auto ml87 = private_key::generate<pq::mldsa87_private_key>();
   BOOST_CHECK(public_key(ml87.sign(d), d) == ml87.get_public_key());
   BOOST_CHECK_EQUAL(public_key(ml87.sign(d), d).which(), 10u);
   BOOST_CHECK(!(public_key(ml87.sign(d), d) == ml44.get_public_key()));
} FC_LOG_AND_RETHROW();

// the post-quantum alternatives live on the heap: key and signature variants keep their pre-PQ size
BOOST_AUTO_TEST_CASE(variant_sizes) try {
   BOOST_CHECK_LE(sizeof(public_key), sizeof(webauthn::public_key) + 8);
   BOOST_CHECK_LE(sizeof(signature), sizeof(webauthn::signature) + 8);
   BOOST_TEST_MESSAGE("sizeof public_key " << sizeof(public_key) << ", signature " << sizeof(signature));
} FC_LOG_AND_RETHROW();

// a vector header claiming 2^20 signatures followed by a few bytes must fail fast, not allocate gigabytes
BOOST_AUTO_TEST_CASE(bogus_signature_count) try {
   std::vector<char> msg = {char(0x80), char(0x80), char(0x40)};   // varuint 2^20
   msg.push_back(3);                                               // one ML-DSA signature index, no data
   for (int i = 0; i < 16; ++i) msg.push_back(0);
   fc::datastream<const char*> ds(msg.data(), msg.size());
   std::vector<signature> sigs;
   BOOST_CHECK_THROW(fc::raw::unpack(ds, sigs), fc::exception);
} FC_LOG_AND_RETHROW();

// copies share the heap bytes; equality and ordering still compare contents
BOOST_AUTO_TEST_CASE(copies_and_ordering) try {
   const sha256 d = sha256::hash(std::string("copies"));
   auto a = private_key::generate<pq::mldsa65_private_key>();
   auto b = private_key::generate<pq::mldsa65_private_key>();
   public_key pa = a.get_public_key(), pa2 = pa, pb = b.get_public_key();
   BOOST_CHECK(pa == pa2);
   BOOST_CHECK(fc::raw::unpack<public_key>(fc::raw::pack(pa)) == pa);
   BOOST_CHECK(!(pa == pb));
   BOOST_CHECK((pa < pb) != (pb < pa));
   signature s1 = a.sign(d), s2 = s1;
   BOOST_CHECK(s1 == s2);
   BOOST_CHECK(!(s1 < s2) && !(s2 < s1));
} FC_LOG_AND_RETHROW();

// string conversion of the largest objects: an API node parses these from JSON
BOOST_AUTO_TEST_CASE(string_conversion_time) try {
   using clk = std::chrono::steady_clock;
   const sha256 d = sha256::hash(std::string("timing"));
   auto ms = [](clk::duration x) { return std::chrono::duration<double, std::milli>(x).count(); };
   auto run = [&](const char* what, auto&& obj) {
      using T = std::decay_t<decltype(obj)>;
      const int n = 20;
      std::string str;
      auto t0 = clk::now();
      for (int i = 0; i < n; ++i) str = obj.to_string({});
      auto t1 = clk::now();
      for (int i = 0; i < n; ++i) BOOST_CHECK(T(str) == obj);
      auto t2 = clk::now();
      BOOST_TEST_MESSAGE(what << ": " << str.size() << " chars, to_string " << ms(t1 - t0) / n
                         << " ms, from_string " << ms(t2 - t1) / n << " ms");
   };
   auto ml  = private_key::generate<pq::mldsa65_private_key>();
   auto slh = private_key::generate<pq::slhdsa128s_private_key>();
   auto k1  = private_key::generate();
   run("K1 signature", k1.sign(d));
   run("ML-DSA-65 public key", ml.get_public_key());
   run("ML-DSA-65 signature", ml.sign(d));
   run("SLH-DSA-SHA2-128s signature", slh.sign(d));
   run("FN-DSA-512 signature", private_key::generate<pq::fndsa512_private_key>().sign(d));
   run("FN-DSA-1024 signature", private_key::generate<pq::fndsa1024_private_key>().sign(d));
} FC_LOG_AND_RETHROW();

// what a node pays per signature: public_key(sig, digest) is the chain's recover/verify path
BOOST_AUTO_TEST_CASE(verify_time) try {
   using clk = std::chrono::steady_clock;
   const sha256 d = sha256::hash(std::string("verify timing"));
   auto run = [&](const char* what, const private_key& k) {
      const signature sig = k.sign(d);
      const public_key want = k.get_public_key();
      const int n = 200;
      for (int i = 0; i < 10; ++i) BOOST_CHECK(public_key(sig, d) == want);   // warm up
      auto t0 = clk::now();
      for (int i = 0; i < n; ++i) BOOST_CHECK(public_key(sig, d) == want);
      auto us = std::chrono::duration<double, std::micro>(clk::now() - t0).count() / n;
      BOOST_TEST_MESSAGE(what << ": " << us << " us per recover/verify");
   };
   run("K1", private_key::generate());
   run("R1", private_key::generate<r1::private_key_shim>());
   run("ML-DSA-65", private_key::generate<pq::mldsa65_private_key>());
   run("SLH-DSA-SHA2-128s", private_key::generate<pq::slhdsa128s_private_key>());
   run("FN-DSA-512", private_key::generate<pq::fndsa512_private_key>());
   run("FN-DSA-1024", private_key::generate<pq::fndsa1024_private_key>());
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
