// Known-answer tests for the post-quantum key types, run through libfc's own wrappers
// (fc::crypto::pq::mldsa65 / mldsa44 / mldsa87 / slhdsa128s), i.e. the code the chain calls.
//
//   - NIST ACVP sigVer, external/pure interface: ML-DSA-65, ML-DSA-44, ML-DSA-87 and SLH-DSA-SHA2-128s
//     (extracted into crypto/vectors/, source and hashes in each file's header)
//   - Wycheproof ML-DSA-65 verify vectors, as shipped in the pinned BoringSSL tree, and newer ones
//     from upstream 3ee9d4fa (crypto/vectors/wycheproof_mldsa65_*)
//   - NIST ACVP keyGen: ML-DSA-65 seed -> public key, SLH-DSA-SHA2-128s private key -> public key,
//     as shipped in the pinned BoringSSL tree
//   - FN-DSA-512/1024: draft FIPS 206 vectors from eosrio/antelope-rust (draft 1, commit
//     52fa1a9e9c61852cb8cc281ec59e3c70d10d32ab, fndsa_verify.json, kept byte for byte as
//     crypto/vectors/host_vectors_fndsa_verify.json), generated with the fn-dsa 0.4.0 Rust crate by the
//     author of c-fn-dsa: a second implementation of the same draft, run against the pinned c-fn-dsa

#include <boost/test/unit_test.hpp>

#include <fc/crypto/elliptic_pq.hpp>
#include <fc/exception/exception.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/io/json.hpp>
#include <fc/variant_object.hpp>

#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

using namespace fc::crypto::pq;

namespace {

struct record {
   std::map<std::string, std::string> fields;   // "key: value" or "key = value"
   std::map<std::string, std::string> instr;    // "[key = value]" lines in force for this record
   bool has(const std::string& k) const { return fields.count(k) > 0; }
   const std::string& at(const std::string& k) const {
      auto it = fields.find(k);
      FC_ASSERT(it != fields.end(), "missing field ${k}", ("k", k));
      return it->second;
   }
};

std::string trim(const std::string& s) {
   const auto b = s.find_first_not_of(" \t\r");
   if (b == std::string::npos) return {};
   const auto e = s.find_last_not_of(" \t\r");
   return s.substr(b, e - b + 1);
}

std::vector<record> read_records(const std::string& path) {
   std::ifstream in(path);
   FC_ASSERT(in.good(), "cannot open ${p}", ("p", path));
   std::vector<record>                records;
   std::map<std::string, std::string> instr;
   record                             cur;
   bool                               instr_block = false;
   auto flush = [&]() {
      if (!cur.fields.empty()) {
         cur.instr = instr;
         records.push_back(std::move(cur));
      }
      cur = record{};
   };
   std::string line;
   while (std::getline(in, line)) {
      line = trim(line);
      if (line.empty()) { flush(); continue; }
      if (line[0] == '#') continue;
      if (line[0] == '[') {
         flush();
         if (!instr_block) instr.clear();
         instr_block = true;
         auto body = line.substr(1, line.size() - 2);
         auto eq   = body.find('=');
         instr[trim(body.substr(0, eq))] = trim(body.substr(eq + 1));
         continue;
      }
      instr_block = false;
      auto sep = line.find_first_of(":=");
      FC_ASSERT(sep != std::string::npos, "bad line in ${p}", ("p", path));
      cur.fields[trim(line.substr(0, sep))] = trim(line.substr(sep + 1));
   }
   flush();
   return records;
}

std::vector<char> unhex(const std::string& h) {
   FC_ASSERT(h.size() % 2 == 0, "odd hex length");
   auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      FC_THROW("bad hex digit");
   };
   std::vector<char> out(h.size() / 2);
   for (size_t i = 0; i < out.size(); ++i)
      out[i] = static_cast<char>((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
   return out;
}

// false when the bytes do not fit the fixed-size type: such input cannot be represented on chain
template<typename Arr>
bool fill(Arr& a, const std::vector<char>& b) {
   if (b.size() != sizeof(a.data)) return false;
   std::memcpy(a.data, b.data(), b.size());
   return true;
}

template<typename Alg>
bool verify_bytes(const std::vector<char>& pk, const std::vector<char>& msg, const std::vector<char>& ctx,
                  const std::vector<char>& sig) {
   typename Alg::public_key_data p;
   typename Alg::signature_data  s;
   if (!fill(p, pk) || !fill(s, sig)) return false;
   return Alg::verify_message(p, msg.data(), msg.size(), ctx.data(), ctx.size(), s);
}

template<typename Alg>
void acvp_sigver(const std::string& file, size_t expected_cases) {
   size_t n = 0, valid = 0;
   for (const auto& r : read_records(std::string(PQ_VECTOR_DIR) + "/" + file)) {
      const auto pk = unhex(r.at("pk")), msg = unhex(r.at("msg")), ctx = unhex(r.at("ctx")), sig = unhex(r.at("sig"));
      const bool want = r.at("pass") == "true";
      const bool got  = verify_bytes<Alg>(pk, msg, ctx, sig);
      BOOST_CHECK_MESSAGE(got == want, file << " tcId " << r.at("tcId") << ": expected " << want << ", got " << got);
      if (want) {
         ++valid;
         // the same valid signature must fail on a changed message and on a changed context
         auto msg2 = msg;
         if (msg2.empty()) msg2.push_back(0); else msg2[0] ^= 1;
         BOOST_CHECK(!verify_bytes<Alg>(pk, msg2, ctx, sig));
         auto ctx2 = ctx;
         if (ctx2.empty()) ctx2.push_back(0); else ctx2[0] ^= 1;
         BOOST_CHECK(!verify_bytes<Alg>(pk, msg, ctx2, sig));
      }
      ++n;
   }
   BOOST_TEST_MESSAGE(file << ": " << n << " cases, " << valid << " valid");
   BOOST_CHECK_EQUAL(n, expected_cases);
   BOOST_CHECK(valid > 0 && valid < n);
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_vectors)

BOOST_AUTO_TEST_CASE(mldsa65_acvp_sigver_pure) try {
   acvp_sigver<mldsa65>("acvp_mldsa65_sigver_pure.txt", 15);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa44_acvp_sigver_pure) try {
   acvp_sigver<mldsa44>("acvp_mldsa44_sigver_pure.txt", 15);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa87_acvp_sigver_pure) try {
   acvp_sigver<mldsa87>("acvp_mldsa87_sigver_pure.txt", 15);
} FC_LOG_AND_RETHROW();

// the same vectors through each build of mldsa-native in this binary (portable C, and AVX2 where the CPU has it)
template<typename Alg>
void acvp_each_backend(const std::string& file) {
   for (const auto& b : Alg::backends()) {
      size_t n = 0;
      for (const auto& r : read_records(std::string(PQ_VECTOR_DIR) + "/" + file)) {
         const auto pk = unhex(r.at("pk")), msg = unhex(r.at("msg")), ctx = unhex(r.at("ctx")), sig = unhex(r.at("sig"));
         typename Alg::public_key_data p;
         typename Alg::signature_data  s;
         const bool fits = fill(p, pk) && fill(s, sig);
         const bool got  = fits && Alg::verify_message_with(b, p, msg.data(), msg.size(), ctx.data(), ctx.size(), s);
         BOOST_CHECK_MESSAGE(got == (r.at("pass") == "true"), b << " tcId " << r.at("tcId"));
         ++n;
      }
      BOOST_TEST_MESSAGE(Alg::name << " " << b << ": " << n << " ACVP cases");
      BOOST_CHECK_EQUAL(n, 15u);
   }
}
BOOST_AUTO_TEST_CASE(mldsa44_acvp_sigver_pure_each_backend) try {
   acvp_each_backend<mldsa44>("acvp_mldsa44_sigver_pure.txt");
} FC_LOG_AND_RETHROW();
BOOST_AUTO_TEST_CASE(mldsa87_acvp_sigver_pure_each_backend) try {
   acvp_each_backend<mldsa87>("acvp_mldsa87_sigver_pure.txt");
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(slhdsa128s_acvp_sigver_pure) try {
   acvp_sigver<slhdsa128s>("acvp_slhdsa128s_sigver_pure.txt", 14);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa65_wycheproof_verify) try {
   const std::string file = std::string(BSSL_VECTOR_DIR) + "/third_party/wycheproof_testvectors/mldsa_65_standard_verify_test.txt";
   std::map<std::string, size_t> by_flags;
   size_t n = 0;
   for (const auto& r : read_records(file)) {
      const auto pk  = unhex(r.instr.at("publicKey"));
      const auto msg = unhex(r.at("msg"));
      const auto ctx = r.has("ctx") ? unhex(r.at("ctx")) : std::vector<char>{};
      const auto sig = unhex(r.at("sig"));
      const bool want = r.at("result") == "valid";
      const bool got  = verify_bytes<mldsa65>(pk, msg, ctx, sig);
      BOOST_CHECK_MESSAGE(got == want, "wycheproof case " << n << " (" << r.at("flags") << "): expected " << want
                                       << ", got " << got);
      ++by_flags[r.at("flags")];
      ++n;
   }
   for (const auto& [f, c] : by_flags) BOOST_TEST_MESSAGE("wycheproof " << f << ": " << c);
   BOOST_CHECK_EQUAL(n, 83u);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa65_nist_keygen) try {
   size_t n = 0;
   for (const auto& r : read_records(std::string(BSSL_VECTOR_DIR) + "/crypto/mldsa/mldsa_nist_keygen_tests.txt")) {
      mldsa65::private_key_data seed;
      BOOST_REQUIRE(fill(seed, unhex(r.at("seed"))));
      const auto want = unhex(r.at("pub"));
      const auto got  = mldsa65::public_from_private(seed);
      BOOST_CHECK_MESSAGE(want.size() == sizeof(got.data) && std::memcmp(got.data, want.data(), want.size()) == 0,
                          "ML-DSA-65 keygen case " << n);
      ++n;
   }
   BOOST_CHECK_EQUAL(n, 25u);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(slhdsa128s_nist_keygen) try {
   size_t n = 0;
   for (const auto& r : read_records(std::string(BSSL_VECTOR_DIR) + "/crypto/slhdsa/slhdsa_keygen.txt")) {
      slhdsa128s::private_key_data priv;
      BOOST_REQUIRE(fill(priv, unhex(r.at("priv"))));
      const auto want = unhex(r.at("pub"));
      const auto got  = slhdsa128s::public_from_private(priv);
      BOOST_CHECK_MESSAGE(want.size() == sizeof(got.data) && std::memcmp(got.data, want.data(), want.size()) == 0,
                          "SLH-DSA-SHA2-128s keygen case " << n);
      ++n;
   }
   BOOST_CHECK_EQUAL(n, 10u);
} FC_LOG_AND_RETHROW();

// Newer Wycheproof ML-DSA-65 verify vectors (210, incl. infinity-norm violations and zero public keys)
// than the copy in the pinned BoringSSL, run against the pinned code
BOOST_AUTO_TEST_CASE(mldsa65_wycheproof_verify_newer) try {
   std::map<std::string, size_t> by_flags;
   size_t n = 0, valid = 0;
   for (const auto& r : read_records(std::string(PQ_VECTOR_DIR) + "/wycheproof_mldsa65_verify_newer.txt")) {
      const auto pk  = unhex(r.instr.at("publicKey"));
      const auto msg = unhex(r.at("msg"));
      const auto ctx = r.has("ctx") ? unhex(r.at("ctx")) : std::vector<char>{};
      const auto sig = unhex(r.at("sig"));
      const auto& res = r.at("result");
      BOOST_REQUIRE(res == "valid" || res == "invalid");
      const bool want = res == "valid";
      const std::string flags = r.has("flags") ? r.at("flags") : "";
      const bool got = verify_bytes<mldsa65>(pk, msg, ctx, sig);
      BOOST_CHECK_MESSAGE(got == want, "newer wycheproof case " << n << " (" << flags << "): expected " << want
                                       << ", got " << got);
      ++by_flags[flags];
      valid += want;
      ++n;
   }
   for (const auto& [f, c] : by_flags) BOOST_TEST_MESSAGE("newer wycheproof " << f << ": " << c);
   BOOST_TEST_MESSAGE("newer wycheproof verify: " << n << " cases, " << valid << " valid");
   BOOST_CHECK_EQUAL(n, 210u);
} FC_LOG_AND_RETHROW();

// valid signatures taken from the newer Wycheproof sign vectors; each must verify, and fail on a changed message
BOOST_AUTO_TEST_CASE(mldsa65_wycheproof_sign_vectors_verify) try {
   size_t n = 0;
   for (const auto& r : read_records(std::string(PQ_VECTOR_DIR) + "/wycheproof_mldsa65_sign_valid.txt")) {
      const auto pk  = unhex(r.instr.at("publicKey"));
      const auto msg = unhex(r.at("msg"));
      const auto ctx = unhex(r.at("ctx"));
      const auto sig = unhex(r.at("sig"));
      BOOST_CHECK_MESSAGE(verify_bytes<mldsa65>(pk, msg, ctx, sig), "sign-vector case " << n);
      auto msg2 = msg;
      if (msg2.empty()) msg2.push_back(0); else msg2[0] ^= 1;
      BOOST_CHECK(!verify_bytes<mldsa65>(pk, msg2, ctx, sig));
      ++n;
   }
   BOOST_CHECK_EQUAL(n, 147u);
} FC_LOG_AND_RETHROW();

// Draft FIPS 206 FN-DSA vectors made with a second implementation (the fn-dsa Rust crate), run through
// the code the chain calls. The file describes a contract host function, env.fndsa_verify(msg, sig, pk);
// this chain verifies FN-DSA only as an account signature, so only the cases about the signature itself
// apply: raw signatures (666 / 1280 B) over a message, both in the same mode as ours (raw message, empty
// context). Not applicable here, and counted: the "wire" cases (key_hint(32) || sig, that chain's
// transaction format), and the "memory" / "cap" cases (wasm linear memory and the host function's
// 64 KiB message cap). The "size" cases stand for input that cannot be represented in our fixed-size
// key and signature types; they must not verify.
namespace {
std::vector<char> host_vector_bytes(const fc::variant& v, const fc::variant_object& blobs) {
   if (v.is_string()) return unhex(v.as_string());
   const auto& o = v.get_object();
   if (o.contains("hex"))  return unhex(o["hex"].as_string());
   if (o.contains("blob")) {
      FC_ASSERT(blobs.contains(o["blob"].as_string().c_str()), "unresolved blob");
      return host_vector_bytes(blobs[o["blob"].as_string()], blobs);
   }
   if (o.contains("repeat")) {
      const auto b = unhex(o["repeat"]["byte"].as_string());
      FC_ASSERT(b.size() == 1);
      return std::vector<char>(o["repeat"]["count"].as_uint64(), b[0]);
   }
   if (o.contains("concat")) {
      std::vector<char> out;
      for (const auto& part : o["concat"].get_array()) {
         const auto b = host_vector_bytes(part, blobs);
         out.insert(out.end(), b.begin(), b.end());
      }
      return out;
   }
   FC_THROW("unknown byte string form");
}

bool has_tag(const fc::variant_object& c, const char* tag) {
   if (!c.contains("tags")) return false;
   for (const auto& t : c["tags"].get_array())
      if (t.as_string() == tag) return true;
   return false;
}
} // namespace

BOOST_AUTO_TEST_CASE(fndsa_host_vectors_draft1) try {
   const std::string path = std::string(PQ_VECTOR_DIR) + "/host_vectors_fndsa_verify.json";
   std::ifstream in(path, std::ios::binary);
   BOOST_REQUIRE(in.good());
   const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
   // the file as published at the pinned commit, unchanged
   BOOST_REQUIRE_EQUAL(fc::sha256::hash(text).str(), "4f3f9167c18c28bdf26be46dc453fc028488cd4701298dcaaabf66212bac381b");

   const auto file  = fc::json::from_string(text).get_object();
   BOOST_REQUIRE_EQUAL(file["schema_version"].as_int64(), 1);
   BOOST_REQUIRE_EQUAL(file["function"].as_string(), "fndsa_verify");
   const auto& blobs = file["blobs"].get_object();

   size_t n = 0, accepted = 0, wire = 0, host_call = 0, by_size = 0;
   for (const auto& cv : file["cases"].get_array()) {
      const auto& c  = cv.get_object();
      const auto  id = c["id"].as_string();
      const auto& expect = c["expect"].get_object();
      if (has_tag(c, "wire")) { ++wire; continue; }
      if (has_tag(c, "memory") || has_tag(c, "cap") || expect.contains("trap")) { ++host_call; continue; }
      const auto& inputs = c["inputs"].get_object();
      const auto msg = host_vector_bytes(inputs["msg"]["data"], blobs);
      const auto sig = host_vector_bytes(inputs["sig"]["data"], blobs);
      const auto pk  = host_vector_bytes(inputs["pk"]["data"], blobs);
      const int64_t want = expect["return"].as_int64();
      BOOST_REQUIRE(want == 0 || want == 1);

      bool got = false;
      if (pk.size() == fndsa512::params::vrfy_key)       got = verify_bytes<fndsa512>(pk, msg, {}, sig);
      else if (pk.size() == fndsa1024::params::vrfy_key) got = verify_bytes<fndsa1024>(pk, msg, {}, sig);
      BOOST_CHECK_MESSAGE(got == (want == 1), "host vector " << id << ": expected " << want << ", got " << got);

      if (want == 1) {
         ++accepted;
         // the same signature must fail on a changed message
         auto msg2 = msg;
         if (msg2.empty()) msg2.push_back(0); else msg2[0] ^= 1;
         if (pk.size() == fndsa512::params::vrfy_key) BOOST_CHECK(!verify_bytes<fndsa512>(pk, msg2, {}, sig));
         else                                          BOOST_CHECK(!verify_bytes<fndsa1024>(pk, msg2, {}, sig));
      }
      by_size += has_tag(c, "size");
      ++n;
   }
   BOOST_TEST_MESSAGE("host vectors fndsa_verify: " << n << " run (" << accepted << " valid, " << by_size
                      << " size), not applicable: " << wire << " wire, " << host_call << " memory/cap");
   BOOST_CHECK_EQUAL(n, 32u);
   BOOST_CHECK_EQUAL(accepted, 9u);
   BOOST_CHECK_EQUAL(by_size, 11u);
   BOOST_CHECK_EQUAL(wire, 4u);
   BOOST_CHECK_EQUAL(host_call, 15u);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
