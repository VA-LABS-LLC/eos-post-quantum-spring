// The fndsa_verify host function (PQ_FNDSA_VERIFY), run against every case of the draft-1 host vector file
// fndsa_verify.json of eosrio/antelope-rust (commit 52fa1a9e9c61852cb8cc281ec59e3c70d10d32ab), kept
// unchanged in libraries/libfc/test/crypto/vectors/host_vectors_fndsa_verify.json. Each case is a real contract
// call: a module with the case's memory, the case's bytes placed at their addresses, then one call of
// fndsa_verify with the case's (pointer, length) pairs. The outcome (a return value, or which kind of abort) is
// compared with the file's.

#include <eosio/chain/config.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/io/json.hpp>
#include <fc/variant_object.hpp>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

namespace {

const std::string host_vector_file =
   (std::filesystem::path(__FILE__).parent_path().parent_path() /
    "libraries/libfc/test/crypto/vectors/host_vectors_fndsa_verify.json").string();
const char* host_vector_sha256 = "4f3f9167c18c28bdf26be46dc453fc028488cd4701298dcaaabf66212bac381b";

fc::variant_object load_host_vectors() {
   std::ifstream in(host_vector_file, std::ios::binary);
   BOOST_REQUIRE_MESSAGE(in.good(), "cannot open " << host_vector_file);
   const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
   BOOST_REQUIRE_EQUAL(fc::sha256::hash(text).str(), host_vector_sha256);
   auto file = fc::json::from_string(text).get_object();
   BOOST_REQUIRE_EQUAL(file["schema_version"].as_int64(), 1);
   BOOST_REQUIRE_EQUAL(file["function"].as_string(), "fndsa_verify");
   BOOST_REQUIRE_EQUAL(file["module"].as_string(), "env");
   BOOST_REQUIRE_EQUAL(file["limits"]["max_message_size"].as_uint64(), config::fndsa_verify_max_message_size);
   return file;
}

std::vector<char> unhex(const std::string& h) {
   FC_ASSERT(h.size() % 2 == 0, "odd hex length");
   std::vector<char> out(h.size() / 2);
   if (!out.empty())
      FC_ASSERT(fc::from_hex(h, out.data(), out.size()) == out.size(), "bad hex");
   return out;
}

std::vector<char> bytes_of(const fc::variant& v, const fc::variant_object& blobs) {
   if (v.is_string()) return unhex(v.as_string());
   const auto& o = v.get_object();
   if (o.contains("hex")) return unhex(o["hex"].as_string());
   if (o.contains("blob")) {
      FC_ASSERT(blobs.contains(o["blob"].as_string().c_str()), "unresolved blob ${b}", ("b", o["blob"].as_string()));
      return bytes_of(blobs[o["blob"].as_string()], blobs);
   }
   if (o.contains("repeat")) {
      const auto b = unhex(o["repeat"]["byte"].as_string());
      FC_ASSERT(b.size() == 1);
      return std::vector<char>(o["repeat"]["count"].as_uint64(), b[0]);
   }
   if (o.contains("concat")) {
      std::vector<char> out;
      for (const auto& part : o["concat"].get_array()) {
         const auto b = bytes_of(part, blobs);
         out.insert(out.end(), b.begin(), b.end());
      }
      return out;
   }
   FC_THROW("unknown byte string form");
}

struct span_arg {
   uint64_t                         ptr = 0;
   uint64_t                         len = 0;
   std::optional<std::vector<char>> data;
   bool                             placed = false;
};

struct call_layout {
   std::optional<uint64_t>                          memory_bytes;   // none: a module without memory
   std::vector<span_arg>                            args;           // msg, sig, pk
   std::vector<std::pair<uint64_t, std::vector<char>>> writes;      // in argument order
   uint64_t                                         scratch = 0;    // where the action data lands first
};

bool overlaps(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
   return a < b + blen && b < a + alen;
}

// lowest address for size bytes inside memory, clear of the given ranges
uint64_t find_gap(uint64_t size, const std::vector<std::pair<uint64_t, uint64_t>>& used, uint64_t memory) {
   std::vector<uint64_t> candidates{0};
   for (const auto& [p, l] : used) candidates.push_back(p + l);
   std::sort(candidates.begin(), candidates.end());
   for (auto c : candidates) {
      if (c + size > memory) continue;
      if (std::none_of(used.begin(), used.end(), [&](const auto& r) { return overlaps(c, size, r.first, r.second); }))
         return c;
   }
   FC_THROW("no room for ${s} bytes in ${m}", ("s", size)("m", memory));
}

call_layout make_layout(const fc::variant_object& file, const fc::variant_object& c, const fc::variant_object& blobs) {
   call_layout l;
   const auto& mem = c.contains("memory") ? c["memory"] : file["memory"];
   if (!(mem.is_string() && mem.as_string() == "none"))
      l.memory_bytes = mem["pages"].as_uint64() * 65536;
   const uint64_t memory = l.memory_bytes.value_or(0);

   const auto& inputs = c["inputs"].get_object();
   for (const auto& a : file["args"].get_array())
      FC_ASSERT(inputs.contains(a["name"].as_string().c_str()), "argument ${a} missing", ("a", a["name"].as_string()));
   for (const char* name : {"msg", "sig", "pk"}) {
      const auto& v = inputs[name].get_object();
      span_arg s;
      if (v.contains("data")) s.data = bytes_of(v["data"], blobs);
      if (v.contains("ptr")) {
         s.ptr = v["ptr"].as_uint64();
         FC_ASSERT(v.contains("len") || s.data, "explicit span without length");
         s.len = v.contains("len") ? v["len"].as_uint64() : s.data->size();
      } else {
         FC_ASSERT(s.data, "placed span without data");
         s.placed = true;
         s.len = s.data->size();
      }
      l.args.push_back(std::move(s));
   }
   // placed spans: anywhere inside memory, clear of every other span of the call
   std::vector<std::pair<uint64_t, uint64_t>> used;
   for (const auto& s : l.args)
      if (!s.placed && s.len) used.emplace_back(s.ptr, s.len);
   for (auto& s : l.args)
      if (s.placed) {
         s.ptr = find_gap(std::max<uint64_t>(s.len, 1), used, memory);
         used.emplace_back(s.ptr, std::max<uint64_t>(s.len, 1));
      }
   // bytes are written in argument order, only where they fit
   for (const auto& s : l.args)
      if (s.data && !s.data->empty() && s.ptr + s.data->size() <= memory)
         l.writes.emplace_back(s.ptr, *s.data);
   uint64_t total = 0;
   std::vector<std::pair<uint64_t, uint64_t>> written;
   for (const auto& [p, b] : l.writes) {
      total += b.size();
      written.emplace_back(p, b.size());
   }
   if (total) l.scratch = find_gap(total, written, memory);
   return l;
}

// the module: copy the action data to the case's addresses, clear the copy, call fndsa_verify once and assert
// that it returned `expected`, with the returned value as the assertion code
std::string make_wast(const call_layout& l, int64_t expected) {
   std::ostringstream w;
   w << "(module\n"
     << " (import \"env\" \"fndsa_verify\" (func $verify (param i32 i32 i32 i32 i32 i32) (result i32)))\n"
     << " (import \"env\" \"eosio_assert_code\" (func $assert_code (param i32 i64)))\n";
   if (l.memory_bytes) {
      w << " (import \"env\" \"read_action_data\" (func $read_action_data (param i32 i32) (result i32)))\n"
        << " (import \"env\" \"memcpy\" (func $memcpy (param i32 i32 i32) (result i32)))\n"
        << " (import \"env\" \"memset\" (func $memset (param i32 i32 i32) (result i32)))\n"
        << " (memory $0 " << *l.memory_bytes / 65536 << ")\n";
   }
   w << " (export \"apply\" (func $apply))\n"
     << " (func $apply (param $receiver i64) (param $account i64) (param $action i64) (local $r i32)\n";
   uint64_t total = 0;
   for (const auto& wr : l.writes) total += wr.second.size();
   if (total) {
      w << "  (drop (call $read_action_data (i32.const " << l.scratch << ") (i32.const " << total << ")))\n";
      uint64_t off = 0;
      for (const auto& [p, b] : l.writes) {
         w << "  (drop (call $memcpy (i32.const " << p << ") (i32.const " << l.scratch + off << ") (i32.const " << b.size()
           << ")))\n";
         off += b.size();
      }
      w << "  (drop (call $memset (i32.const " << l.scratch << ") (i32.const 0) (i32.const " << total << ")))\n";
   }
   w << "  (set_local $r (call $verify";
   for (const auto& s : l.args) w << " (i32.const " << s.ptr << ") (i32.const " << s.len << ")";
   w << "))\n"
     << "  (call $assert_code (i32.eq (get_local $r) (i32.const " << expected << ")) (i64.extend_u/i32 (get_local $r)))\n"
     << " )\n)\n";
   return w.str();
}

std::vector<char> action_data(const call_layout& l) {
   std::vector<char> d;
   for (const auto& wr : l.writes) d.insert(d.end(), wr.second.begin(), wr.second.end());
   return d;
}

std::string expected_outcome(const fc::variant_object& expect) {
   if (expect.contains("return")) return "return " + std::to_string(expect["return"].as_int64());
   FC_ASSERT(expect.contains("trap"));
   return "trap " + expect["trap"].as_string();
}

// runs one call; the outcome in the file's terms: "return n", "trap access_violation", "trap aliasing" or
// "trap other (<exception>)"
template<typename T>
std::string run_call(T& t, account_name acct, const call_layout& l, int64_t expected) {
   signed_transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{acct, config::active_name}}, acct, "verify"_n, action_data(l));
   t.set_transaction_headers(trx);
   trx.sign(base_tester::get_private_key(acct, "active"), t.get_chain_id());
   try {
      t.push_transaction(trx);
      return "return " + std::to_string(expected);
   } catch (const eosio_assert_code_exception& e) {
      return "return " + (e.error_code ? std::to_string(*e.error_code) : std::string("?"));
   } catch (const wasm_execution_error& e) {
      if (e.to_detail_string().find("access violation") != std::string::npos) return "trap access_violation";
      return "trap other (wasm_execution_error: " + e.top_message() + ")";
   } catch (const wasm_exception& e) {
      if (e.to_detail_string().find("alias") != std::string::npos) return "trap aliasing";
      return "trap other (" + std::string(e.name()) + ": " + e.top_message() + ")";
   } catch (const fc::exception& e) {
      return "trap other (" + std::string(e.name()) + ": " + e.top_message() + ")";
   }
}

bool same_outcome(const std::string& got, const std::string& want) {
   if (want == "trap other") return got.rfind("trap other", 0) == 0;
   return got == want;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_fndsa_verify_tests)

// every case of the file, on the execution engine this run uses
BOOST_AUTO_TEST_CASE(host_vectors_draft1) try {
   const auto file  = load_host_vectors();
   const auto& blobs = file["blobs"].get_object();

   validating_tester t;
   BOOST_REQUIRE(t.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_verify));
   const account_name acct = "fnverify"_n;
   t.create_accounts({acct});
   t.produce_block();

   size_t n = 0, matched = 0;
   std::map<std::string, size_t> by_tag;
   std::string current_wast;
   for (const auto& cv : file["cases"].get_array()) {
      const auto& c = cv.get_object();
      const auto id   = c["id"].as_string();
      const auto want = expected_outcome(c["expect"].get_object());
      const int64_t expected = c["expect"].get_object().contains("return") ? c["expect"]["return"].as_int64() : -1;
      const auto l    = make_layout(file, c, blobs);
      const auto wast = make_wast(l, expected);

      std::string got;
      try {
         if (wast != current_wast) {
            t.set_code(acct, wast.c_str());
            t.produce_block();
            current_wast = wast;
         }
         got = run_call(t, acct, l, expected);
      } catch (const fc::exception& e) {
         got = "set_code refused (" + std::string(e.name()) + ": " + e.top_message() + ")";
         current_wast.clear();
      }
      const bool ok = same_outcome(got, want);
      BOOST_CHECK_MESSAGE(ok, id << ": file expects " << want << ", this chain gives " << got);
      BOOST_TEST_MESSAGE((ok ? "same   " : "DIFFERS") << " " << id << ": " << got);
      matched += ok;
      if (c.contains("tags"))
         for (const auto& tag : c["tags"].get_array()) by_tag[tag.as_string()] += ok;
      ++n;
   }
   t.produce_block();
   BOOST_TEST_MESSAGE("fndsa_verify host vectors: " << matched << " of " << n << " give the file's outcome");
   BOOST_CHECK_EQUAL(n, 51u);
   BOOST_CHECK_EQUAL(matched, n);
} FC_LOG_AND_RETHROW()

// a contract importing fndsa_verify is refused until PQ_FNDSA_VERIFY is active
BOOST_AUTO_TEST_CASE(needs_feature) try {
   const auto file  = load_host_vectors();
   const auto& blobs = file["blobs"].get_object();
   const fc::variant_object* valid = nullptr;
   for (const auto& cv : file["cases"].get_array())
      if (cv["id"].as_string() == "512/msg-32-bytes") valid = &cv.get_object();
   BOOST_REQUIRE(valid);

   tester t(setup_policy::preactivate_feature_and_new_bios);
   const account_name acct = "fnverify"_n;
   t.create_accounts({acct});
   t.produce_block();
   BOOST_REQUIRE(!t.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_verify));
   const auto l    = make_layout(file, *valid, blobs);
   const auto wast = make_wast(l, 1);
   BOOST_CHECK_EXCEPTION(t.set_code(acct, wast.c_str()), fc::exception, [](const fc::exception& e) {
      return e.to_detail_string().find("fndsa_verify") != std::string::npos;
   });

   t.preactivate_builtin_protocol_features({builtin_protocol_feature_t::pq_fndsa_verify});
   t.produce_block();
   BOOST_REQUIRE(t.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_verify));
   BOOST_REQUIRE(t.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
   t.set_code(acct, wast.c_str());
   t.produce_block();
   BOOST_CHECK_EQUAL(run_call(t, acct, l, 1), "return 1");
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
