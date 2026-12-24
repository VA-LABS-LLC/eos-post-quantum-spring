// Chain-level tests for PQ_BLOCK_SIGNING_KEYS: post-quantum keys as block signing (producer) keys.
//
// A privileged contract hands a producer schedule to set_proposed_producers_ex. Once the schedule is active, the
// tester signs each block of a producer with the private keys of the producer's block signing authority; in the
// validating testers a second controller checks every block, producer signature included. Finalizer keys
// (Savanna) stay BLS throughout.

#include <eosio/chain/block_state_legacy.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/producer_schedule.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/chain/protocol_state_object.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/elliptic_pq.hpp>

#include <boost/test/unit_test.hpp>

#include <snapshot_suites.hpp>
#include <snapshot_tester.hpp>

#include <algorithm>
#include <chrono>
#include <map>
#include <set>

using namespace eosio::chain;
using namespace eosio::testing;

namespace {

namespace pq = fc::crypto::pq;

// apply() requires the receiver's authority and hands the action data, a packed vector<producer_authority>
// (format 1), to set_proposed_producers_ex
const char* set_producers_wast = R"=====(
(module
 (import "env" "require_auth" (func $require_auth (param i64)))
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "set_proposed_producers_ex" (func $set_proposed_producers_ex (param i64 i32 i32) (result i64)))
 (memory $0 1)
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (local $3 i32)
   (call $require_auth (get_local $0))
   (set_local $3 (call $action_data_size))
   (drop (call $read_action_data (i32.const 16) (get_local $3)))
   (drop (call $set_proposed_producers_ex (i64.const 1) (i32.const 16) (get_local $3)))
 )
)
)=====";

// the same with set_proposed_producers: the action data is a packed vector<legacy::producer_key> (format 0, one key
// per producer); the only way to propose a schedule before WTMSIG_BLOCK_SIGNATURES whitelists the _ex function
const char* set_producers_format0_wast = R"=====(
(module
 (import "env" "require_auth" (func $require_auth (param i64)))
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "set_proposed_producers" (func $set_proposed_producers (param i32 i32) (result i64)))
 (memory $0 1)
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (local $3 i32)
   (call $require_auth (get_local $0))
   (set_local $3 (call $action_data_size))
   (drop (call $read_action_data (i32.const 16) (get_local $3)))
   (drop (call $set_proposed_producers (i32.const 16) (get_local $3)))
 )
)
)=====";

const std::vector<name> producer_names = {"alice"_n, "bob"_n, "carol"_n, "dave"_n, "erin"_n};

template<typename Shim>
private_key_type new_key() { return private_key_type::generate<Shim>(); }

// the variant index of the signatures a key makes
size_t sig_type(const private_key_type& k) { return k.sign(fc::sha256::hash(std::string("type"))).which(); }

producer_authority producer_with(name n, const std::vector<public_key_type>& keys, uint32_t threshold = 1) {
   block_signing_authority_v0 a;
   a.threshold = threshold;
   for( const auto& k : keys ) a.keys.push_back(key_weight{k, 1});
   return producer_authority{n, a};
}

template<typename T>
void setup(T& c) {
   c.create_accounts({"alice"_n, "bob"_n, "carol"_n, "dave"_n, "erin"_n, "frank"_n, "grace"_n, "prodsetter"_n,
                      "candmayoa"_n, "candmayob"_n});
   c.produce_block();
   c.set_code("prodsetter"_n, set_producers_wast);
   c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                 fc::mutable_variant_object()("account", "prodsetter"_n)("is_priv", 1));
   c.produce_block();
}

template<typename T>
transaction_trace_ptr push_setprods(T& c, name contract, bytes data) {
   signed_transaction trx;
   action act;
   act.account       = contract;
   act.name          = "setprods"_n;
   act.authorization = vector<permission_level>{{contract, config::active_name}};
   act.data          = std::move(data);
   trx.actions.push_back(std::move(act));
   c.set_transaction_headers(trx);
   trx.sign(c.get_private_key(contract, "active"), c.get_chain_id());
   return c.push_transaction(trx);
}

template<typename T>
transaction_trace_ptr propose(T& c, const std::vector<producer_authority>& prods) {
   return push_setprods(c, "prodsetter"_n, fc::raw::pack(prods));
}

template<typename T>
transaction_trace_ptr propose_format0(T& c, const std::vector<legacy::producer_key>& prods) {
   return push_setprods(c, "prodsetold"_n, fc::raw::pack(prods));
}

// produces blocks until the block being built is produced under prods. Under legacy consensus the block that makes
// a schedule active is still produced under the previous schedule (its header state already holds the new one), so
// active_producers() == prods alone is not enough there.
template<typename T>
void produce_until_active(T& c, const std::vector<producer_authority>& prods) {
   auto next_block_under_prods = [&] {
      if( !c.control->is_building_block() || c.control->active_producers().producers != prods ) return false;
      const auto p = std::find_if(prods.begin(), prods.end(), [&](const producer_authority& pa) {
         return pa.producer_name == c.control->pending_block_producer();
      });
      return p != prods.end() && p->authority == c.control->pending_block_signing_authority();
   };
   for( int i = 0; i < 1000 && !next_block_under_prods(); ++i )
      c.produce_block();
   BOOST_REQUIRE(next_block_under_prods());
}

std::vector<signature_type> additional_sigs(const signed_block_ptr& b) {
   if( !b->contains_extension(additional_block_signatures_extension::extension_id()) ) return {};
   return b->extract_extension<additional_block_signatures_extension>().signatures;
}

// the variant indices of all of a block's producer signatures
std::multiset<size_t> sig_types(const signed_block_ptr& b) {
   std::multiset<size_t> r{b->producer_signature.which()};
   for( const auto& s : additional_sigs(b) ) r.insert(s.which());
   return r;
}

// the digest a producer signs for b, the block main has just produced (as with_signatures in pq_keys_tests.cpp)
template<typename T>
digest_type block_sig_digest(T& main, const signed_block_ptr& b) {
   if( const auto legacy = main.control->head_block_state_legacy() ) {
      BOOST_REQUIRE(legacy->id() == b->calculate_id());
      auto header_bmroot = digest_type::hash(std::make_pair(b->digest(), legacy->blockroot_merkle.get_root()));
      return digest_type::hash(std::make_pair(header_bmroot, legacy->pending_schedule.schedule_hash));
   }
   return b->calculate_id();
}

// b with its producer signatures replaced: the last of sigs becomes the producer signature, the others the
// additional signatures. The block id does not cover them, so it stays the same.
signed_block_ptr with_block_signatures(const signed_block_ptr& b, std::vector<signature_type> sigs) {
   auto copy_b = b->clone();
   copy_b->producer_signature = sigs.back();
   sigs.pop_back();
   auto& exts = copy_b->block_extensions;
   exts.erase(std::remove_if(exts.begin(), exts.end(),
                             [](const auto& e) { return e.first == additional_block_signatures_extension::extension_id(); }),
              exts.end());
   if( !sigs.empty() )
      emplace_extension(exts, additional_block_signatures_extension::extension_id(), fc::raw::pack(sigs));
   auto r = signed_block::create_signed_block(std::move(copy_b));
   BOOST_REQUIRE(r->calculate_id() == b->calculate_id());
   return r;
}

signature_type flipped(const signature_type& s) {
   auto packed = fc::raw::pack(s);
   packed[packed.size() - 10] ^= 0x01;
   return fc::raw::unpack<signature_type>(packed);
}

template<typename A, typename B>
void sync(A& from, B& to) {
   for( uint32_t n = to.control->head().block_num() + 1; n <= from.control->head().block_num(); ++n )
      to.push_block(from.control->fetch_block_by_number(n));
}

// v must refuse bad, for the reason why (a part of the message, the same under legacy consensus and Savanna), and
// stay where it was
template<typename T>
void refused(T& v, const signed_block_ptr& bad, const std::string& what, const std::string& why) {
   const auto before = v.control->head().id();
   try {
      v.push_block(bad);
      BOOST_ERROR("a block " << what << " was accepted");
   } catch( const fc::exception& e ) {
      BOOST_CHECK_MESSAGE(e.to_detail_string().find(why) != std::string::npos,
                          "a block " << what << " was refused for another reason than \"" << why << "\": " << e.name()
                          << ": " << e.top_message().substr(0, 200));
      BOOST_TEST_MESSAGE("block " << what << ": refused, " << e.name() << ": " << e.top_message().substr(0, 120));
   }
   BOOST_CHECK(v.control->head().id() == before);
}

template<typename T>
const char* mode_of(T& c) { return c.control->head_block_state_legacy() ? "legacy" : "Savanna"; }

} // namespace

BOOST_AUTO_TEST_SUITE(pq_block_keys_tests)

BOOST_AUTO_TEST_CASE(feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_block_signing_keys);
   BOOST_REQUIRE(d);
   BOOST_TEST_MESSAGE("PQ_BLOCK_SIGNING_KEYS feature digest " << d->str());
   // feature digest: what the activate action takes
   BOOST_CHECK_EQUAL(d->str(), "a2fd0dafeaa787f0f23187f70d7c9e55f20924a01e62f4d2652c543061bb99e8");
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   // description digest: SHA-256 of the specification text in protocol_feature_manager.cpp
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "e94a863634dbb7f88ac1f0b77c7b48ee89c14842b38cd5c5c07c339f34554e01");
   const auto& pqk = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_keys);
   BOOST_REQUIRE(pqk);
   BOOST_CHECK_EQUAL(pf.dependencies.size(), 1u);
   BOOST_CHECK(pf.dependencies.count(*pqk) == 1);
} FC_LOG_AND_RETHROW() }

// PQ_KEYS active, PQ_BLOCK_SIGNING_KEYS not: post-quantum producer keys are refused. With it, every active key type
// is accepted, and FN-DSA only once PQ_FNDSA_PRESTANDARD is active. The check is in set_proposed_producers_common,
// the same under legacy consensus and Savanna; this chain stays on legacy consensus (nothing switches it to Savanna
// here), and mixed_schedule runs post-quantum schedules under both.
BOOST_AUTO_TEST_CASE(needs_feature) { try {
   legacy_tester c(setup_policy::preactivate_feature_and_new_bios);
   std::vector<builtin_protocol_feature_t> builtins;
   for( const auto& f : builtin_protocol_feature_codenames )
      if( f.first != builtin_protocol_feature_t::pq_block_signing_keys &&
          f.first != builtin_protocol_feature_t::pq_fndsa_prestandard && f.first != builtin_protocol_feature_t::pq_fndsa_verify &&
          f.first != builtin_protocol_feature_t::pq_mldsa44 && f.first != builtin_protocol_feature_t::pq_mldsa87 &&
          f.first != builtin_protocol_feature_t::pq_candidates &&
          f.first < builtin_protocol_feature_t::disable_classic_keys_stage_1 )
         builtins.push_back(f.first);
   std::sort(builtins.begin(), builtins.end());
   c.preactivate_builtin_protocol_features(builtins);
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_keys));
   BOOST_REQUIRE(!c.control->is_builtin_activated(builtin_protocol_feature_t::pq_block_signing_keys));
   setup(c);

   // the tester signs the blocks of whichever of these schedules becomes active
   const auto k1 = c.get_public_key("alice"_n, "active");
   public_key_type mldsa, slhdsa, fndsa;
   for( auto [priv, pub] : {std::pair{new_key<pq::mldsa65_private_key>(), &mldsa},
                            std::pair{new_key<pq::slhdsa128s_private_key>(), &slhdsa},
                            std::pair{new_key<pq::fndsa512_private_key>(), &fndsa}} ) {
      *pub = priv.get_public_key();
      c.block_signing_private_keys.emplace(*pub, priv);
   }
   const std::string refused_msg = "post-quantum keys cannot be used as block signing keys";

   BOOST_CHECK_EXCEPTION(propose(c, {producer_with("alice"_n, {mldsa})}), wasm_execution_error,
                         fc_exception_message_is(refused_msg));
   BOOST_CHECK_EXCEPTION(propose(c, {producer_with("alice"_n, {slhdsa})}), wasm_execution_error,
                         fc_exception_message_is(refused_msg));
   BOOST_CHECK_EXCEPTION(propose(c, {producer_with("alice"_n, {k1, mldsa}, 2)}), wasm_execution_error,
                         fc_exception_message_is(refused_msg));
   BOOST_CHECK_THROW(propose(c, {producer_with("alice"_n, {fndsa})}), unactivated_key_type);
   propose(c, {producer_with("alice"_n, {k1})});   // control: a K1 key is accepted
   c.produce_block();

   c.preactivate_builtin_protocol_features({builtin_protocol_feature_t::pq_block_signing_keys});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_block_signing_keys));

   BOOST_CHECK_THROW(propose(c, {producer_with("alice"_n, {fndsa})}), unactivated_key_type);   // FN-DSA not active yet
   propose(c, {producer_with("alice"_n, {mldsa})});
   c.produce_block();
   propose(c, {producer_with("alice"_n, {k1, slhdsa}, 2)});
   c.produce_block();

   c.preactivate_builtin_protocol_features({builtin_protocol_feature_t::pq_fndsa_prestandard});
   c.produce_block();
   propose(c, {producer_with("alice"_n, {fndsa})});
   c.produce_block();
} FC_LOG_AND_RETHROW() }

// A chain does not start from a genesis whose initial key is post-quantum: that key signs the first blocks, before
// any protocol feature is active. Spring refuses it when it creates eosio's permissions (an unactivated key type);
// alcor-chain checks the genesis key before that.
BOOST_AUTO_TEST_CASE(genesis_key) { try {
   auto start = [](const public_key_type& key) {
      fc::temp_directory tempdir;
      auto [cfg, genesis] = tester::default_config(tempdir);
      genesis.initial_key = key;
      tester c(cfg, genesis);
   };
   auto refused = [](const fc::exception& e) {
      const auto s = e.to_detail_string();
      BOOST_TEST_MESSAGE("refused: " << e.name() << ": " << e.top_message().substr(0, 120));
      return s.find("Unactivated key type used when creating permission") != std::string::npos ||
             s.find("is an EM, ED or post-quantum key") != std::string::npos;
   };
   BOOST_CHECK_EXCEPTION(start(new_key<pq::mldsa65_private_key>().get_public_key()), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(start(new_key<pq::slhdsa128s_private_key>().get_public_key()), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(start(new_key<pq::fndsa512_private_key>().get_public_key()), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(start(new_key<pq::fndsa1024_private_key>().get_public_key()), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(start(new_key<pq::mldsa44_private_key>().get_public_key()), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(start(new_key<pq::mldsa87_private_key>().get_public_key()), fc::exception, refused);
   // control: a K1 genesis key starts
   BOOST_CHECK_NO_THROW(start(private_key_type::generate().get_public_key()));
} FC_LOG_AND_RETHROW() }

// Time to make and to check one block signature, per key type (informational; this machine, one core)
BOOST_AUTO_TEST_CASE(sign_and_check_times) { try {
   auto measure = [](const std::string& label, const private_key_type& priv, int n) {
      const auto pub = priv.get_public_key();
      std::vector<digest_type> digests;
      for( int i = 0; i < n; ++i ) digests.push_back(digest_type::hash("block " + std::to_string(i)));
      std::vector<signature_type> sigs;
      const auto t0 = std::chrono::steady_clock::now();
      for( const auto& d : digests ) sigs.push_back(priv.sign(d));
      const auto t1 = std::chrono::steady_clock::now();
      for( int i = 0; i < n; ++i ) BOOST_REQUIRE(public_key_type(sigs[i], digests[i], true) == pub);
      const auto t2 = std::chrono::steady_clock::now();
      using us = std::chrono::microseconds;
      BOOST_TEST_MESSAGE(label << ": block signature " << fc::raw::pack_size(sigs[0]) << " B, sign "
                         << std::chrono::duration_cast<us>(t1 - t0).count() / n << " us, check "
                         << std::chrono::duration_cast<us>(t2 - t1).count() / n << " us (mean of " << n << ")");
   };
   measure("K1               ", private_key_type::generate(), 200);
   measure("ML-DSA-65        ", new_key<pq::mldsa65_private_key>(), 200);
   measure("SLH-DSA-SHA2-128s", new_key<pq::slhdsa128s_private_key>(), 10);
   measure("FN-DSA-512       ", new_key<pq::fndsa512_private_key>(), 200);
   measure("FN-DSA-1024      ", new_key<pq::fndsa1024_private_key>(), 200);
   measure("ML-DSA-44        ", new_key<pq::mldsa44_private_key>(), 200);
   measure("ML-DSA-87        ", new_key<pq::mldsa87_private_key>(), 200);
   // candidates, measurement only (PQ_CANDIDATES)
   measure("MAYO-1           ", new_key<pq::mayo1_private_key>(), 200);
   measure("MAYO-2           ", new_key<pq::mayo2_private_key>(), 200);
} FC_LOG_AND_RETHROW() }

// Seven producers, each with another kind of block signing authority, under legacy consensus and Savanna; every
// block checked by the validating node. Then the schedule goes back to K1 keys.
BOOST_AUTO_TEST_CASE_TEMPLATE(mixed_schedule, T, validating_testers) { try {
   T c;
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_block_signing_keys));
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
   setup(c);

   struct case_t { std::string label; std::vector<private_key_type> keys; uint32_t threshold; };
   const auto dave_k1 = c.get_private_key("dave"_n, "active");
   const std::map<name, case_t> cases = {
      {"alice"_n, {"FN-DSA-512", {new_key<pq::fndsa512_private_key>()}, 1}},
      {"bob"_n,   {"FN-DSA-1024", {new_key<pq::fndsa1024_private_key>()}, 1}},
      {"carol"_n, {"ML-DSA-65", {new_key<pq::mldsa65_private_key>()}, 1}},
      {"dave"_n,  {"K1 and FN-DSA-512, both required", {dave_k1, new_key<pq::fndsa512_private_key>()}, 2}},
      {"erin"_n,  {"SLH-DSA-SHA2-128s", {new_key<pq::slhdsa128s_private_key>()}, 1}},
      {"frank"_n, {"ML-DSA-44", {new_key<pq::mldsa44_private_key>()}, 1}},
      {"grace"_n, {"ML-DSA-87", {new_key<pq::mldsa87_private_key>()}, 1}},
   };
   std::vector<producer_authority> sched;
   std::map<name, std::multiset<size_t>> want;
   for( const auto& [n, k] : cases ) {
      std::vector<public_key_type> pubs;
      for( const auto& priv : k.keys ) {
         pubs.push_back(priv.get_public_key());
         c.block_signing_private_keys.emplace(priv.get_public_key(), priv);
         want[n].insert(sig_type(priv));
      }
      sched.push_back(producer_with(n, pubs, k.threshold));
   }
   propose(c, sched);
   produce_until_active(c, sched);
   const uint32_t first = c.control->head().block_num() + 1;
   BOOST_TEST_MESSAGE(mode_of(c) << ": post-quantum schedule active from block " << first);

   std::map<name, size_t> blocks, bytes;
   for( size_t i = 0; i < 2 * config::producer_repetitions * sched.size(); ++i ) {
      auto b = c.produce_block();
      BOOST_REQUIRE(want.count(b->producer));
      BOOST_CHECK_MESSAGE(sig_types(b) == want[b->producer],
                          b->producer.to_string() << " block " << b->block_num() << ": unexpected signature types");
      ++blocks[b->producer];
      bytes[b->producer] += fc::raw::pack_size(*b);
   }
   for( const auto& [n, k] : cases ) {
      BOOST_CHECK_GE(blocks[n], size_t(config::producer_repetitions));
      BOOST_TEST_MESSAGE("  " << n.to_string() << " (" << k.label << "): " << blocks[n] << " blocks, "
                         << bytes[n] / std::max<size_t>(blocks[n], 1) << " B per empty block");
   }
   BOOST_CHECK_GT(c.control->fork_db_root().block_num(), first);
   BOOST_TEST_MESSAGE("  last irreversible block " << c.control->fork_db_root().block_num());

   // back to K1 keys, no feature change needed
   std::vector<producer_authority> k1_sched;
   for( const auto& n : producer_names ) k1_sched.push_back(producer_with(n, {c.get_public_key(n, "active")}));
   propose(c, k1_sched);
   produce_until_active(c, k1_sched);
   size_t k1_bytes = 0;
   for( size_t i = 0; i < config::producer_repetitions * k1_sched.size(); ++i ) {
      auto b = c.produce_block();
      BOOST_CHECK(sig_types(b) == std::multiset<size_t>{0});
      k1_bytes += fc::raw::pack_size(*b);
   }
   BOOST_TEST_MESSAGE("  back to K1: " << k1_bytes / (config::producer_repetitions * k1_sched.size()) << " B per empty block");
   BOOST_REQUIRE_EQUAL(c.validate(), true);
} FC_LOG_AND_RETHROW() }

// The candidate schemes as block signing keys (PQ_CANDIDATES, measurement only; the default setup activates it):
// three producers, one per scheme, every block checked by the validating node; bytes per empty block.
BOOST_AUTO_TEST_CASE_TEMPLATE(candidate_schedule, T, validating_testers) { try {
   T c;
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_candidates));
   setup(c);
   const std::map<name, std::pair<std::string, private_key_type>> cases = {
      {"candmayoa"_n, {"MAYO-1", new_key<pq::mayo1_private_key>()}},
      {"candmayob"_n, {"MAYO-2", new_key<pq::mayo2_private_key>()}},
   };
   std::vector<producer_authority> sched;
   for( const auto& [n, k] : cases ) {
      c.block_signing_private_keys.emplace(k.second.get_public_key(), k.second);
      sched.push_back(producer_with(n, {k.second.get_public_key()}, 1));
   }
   propose(c, sched);
   produce_until_active(c, sched);
   const uint32_t first = c.control->head().block_num() + 1;
   std::map<name, size_t> blocks, bytes;
   std::map<name, int64_t> us;
   for( size_t i = 0; i < 2 * config::producer_repetitions * sched.size(); ++i ) {
      const auto t0 = std::chrono::steady_clock::now();
      auto b = c.produce_block();
      us[b->producer] += std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
      BOOST_REQUIRE(cases.count(b->producer));
      BOOST_CHECK(sig_types(b) == std::multiset<size_t>{sig_type(cases.at(b->producer).second)});
      ++blocks[b->producer];
      bytes[b->producer] += fc::raw::pack_size(*b);
   }
   for( const auto& [n, k] : cases ) {
      BOOST_CHECK_GE(blocks[n], size_t(config::producer_repetitions));
      const auto nb = std::max<size_t>(blocks[n], 1);
      BOOST_TEST_MESSAGE(mode_of(c) << ": " << k.first << ": " << blocks[n] << " blocks, " << bytes[n] / nb
                         << " B per empty block, " << us[n] / nb << " us to produce and validate one");
   }
   BOOST_CHECK_GT(c.control->fork_db_root().block_num(), first);
   BOOST_REQUIRE_EQUAL(c.validate(), true);
} FC_LOG_AND_RETHROW() }

// Blocks whose producer signatures do not hold reach a node that checks them: each is refused, for the expected
// reason, and the node stays where it was. The genuine block is accepted afterwards (dave's with his two signatures
// the other way round, so that a post-quantum signature is also checked in the additional signatures extension).
BOOST_AUTO_TEST_CASE_TEMPLATE(forged_block_signatures, T, testers) { try {
   T main;
   setup(main);
   const auto alice_fn = new_key<pq::fndsa512_private_key>();
   const auto dave_k1  = main.get_private_key("dave"_n, "active");
   const auto dave_fn  = new_key<pq::fndsa512_private_key>();
   const auto stranger = new_key<pq::fndsa512_private_key>();
   for( const auto& k : {alice_fn, dave_fn} ) main.block_signing_private_keys.emplace(k.get_public_key(), k);
   const std::vector<producer_authority> sched = {
      producer_with("alice"_n, {alice_fn.get_public_key()}),
      producer_with("dave"_n, {dave_k1.get_public_key(), dave_fn.get_public_key()}, 2),
   };
   propose(main, sched);
   produce_until_active(main, sched);

   T v(setup_policy::none);
   sync(main, v);
   bool did_alice = false, did_dave = false;
   for( int i = 0; i < 4 * config::producer_repetitions && !(did_alice && did_dave); ++i ) {
      auto b = main.produce_block();
      const auto d = block_sig_digest(main, b);
      if( b->producer == "alice"_n && !did_alice ) {
         BOOST_REQUIRE(public_key_type(b->producer_signature, d, true) == alice_fn.get_public_key());
         refused(v, with_block_signatures(b, {stranger.sign(d)}),
                 "by alice signed with an FN-DSA-512 key not in her authority", "block signed by unexpected key");
         refused(v, with_block_signatures(b, {flipped(b->producer_signature)}),
                 "by alice with one bit of her signature flipped", "signature does not verify");
         refused(v, with_block_signatures(b, {main.get_private_key("alice"_n, "active").sign(d)}),
                 "by alice signed with her account's K1 key", "block signed by unexpected key");
         refused(v, with_block_signatures(b, {alice_fn.sign(d), alice_fn.sign(d)}), "by alice signed twice with her key",
                 "number of block signatures (2) exceeds number of keys");
         did_alice = true;
      }
      if( b->producer == "dave"_n && !did_dave ) {
         BOOST_REQUIRE_EQUAL(additional_sigs(b).size(), 1u);
         const std::string unsatisfied = "do not satisfy the block signing authority";
         refused(v, with_block_signatures(b, {dave_k1.sign(d)}), "by dave with only his K1 signature (both required)",
                 unsatisfied);
         refused(v, with_block_signatures(b, {dave_fn.sign(d)}), "by dave with only his FN-DSA-512 signature", unsatisfied);
         refused(v, with_block_signatures(b, {dave_k1.sign(d), flipped(dave_fn.sign(d))}),
                 "by dave with a flipped bit in his FN-DSA-512 signature", "signature does not verify");
         // as many signatures as his authority has keys, but both from one key. FN-DSA signatures are randomized: the
         // two differ in bytes and only the key ids they yield are equal. K1 signatures are the same bytes, one as
         // the producer signature and one in the extension.
         refused(v, with_block_signatures(b, {dave_fn.sign(d), dave_fn.sign(d)}),
                 "by dave signed twice with his FN-DSA-512 key", "block signed by same key twice");
         refused(v, with_block_signatures(b, {dave_k1.sign(d), dave_k1.sign(d)}),
                 "by dave signed twice with his K1 key", "block signed by same key twice");
         // accepted the other way round from how the tester signs: his FN-DSA-512 signature in the additional block
         // signatures extension, his K1 signature as the producer signature
         const auto swapped = with_block_signatures(b, {dave_fn.sign(d), dave_k1.sign(d)});
         BOOST_REQUIRE_EQUAL(swapped->producer_signature.which(), sig_type(dave_k1));
         BOOST_REQUIRE_EQUAL(additional_sigs(swapped).size(), 1u);
         BOOST_REQUIRE_EQUAL(additional_sigs(swapped)[0].which(), sig_type(dave_fn));
         v.push_block(swapped);
         BOOST_REQUIRE(v.control->head().id() == b->calculate_id());
         did_dave = true;
         continue;
      }
      v.push_block(b);
      BOOST_REQUIRE(v.control->head().id() == b->calculate_id());
   }
   BOOST_CHECK(did_alice && did_dave);
   BOOST_TEST_MESSAGE(mode_of(main) << ": forged producer signatures refused");
} FC_LOG_AND_RETHROW() }

// A snapshot taken while a post-quantum schedule is active and another is proposed: a node started from it checks
// the blocks that follow, across the change to the second schedule.
BOOST_AUTO_TEST_CASE_TEMPLATE(snapshot_with_pq_schedule, T, testers) { try {
   T c;
   setup(c);
   const std::vector<private_key_type> first  = {new_key<pq::fndsa512_private_key>(), new_key<pq::fndsa512_private_key>()};
   const std::vector<private_key_type> second = {new_key<pq::mldsa65_private_key>(), new_key<pq::mldsa65_private_key>()};
   for( const auto& ks : {first, second} )
      for( const auto& k : ks ) c.block_signing_private_keys.emplace(k.get_public_key(), k);
   const std::vector<producer_authority> s1 = {producer_with("alice"_n, {first[0].get_public_key()}),
                                               producer_with("bob"_n, {first[1].get_public_key()})};
   const std::vector<producer_authority> s2 = {producer_with("alice"_n, {second[0].get_public_key()}),
                                               producer_with("bob"_n, {second[1].get_public_key()})};
   propose(c, s1);
   produce_until_active(c, s1);
   c.produce_blocks(config::producer_repetitions);
   propose(c, s2);
   c.produce_block();
   c.control->abort_block();
   const uint32_t snap_block = c.control->head().block_num();

   auto writer = buffered_snapshot_suite::get_writer();
   c.control->write_snapshot(writer);
   auto snapshot = buffered_snapshot_suite::finalize(writer);
   snapshotted_tester s(c.get_config(), buffered_snapshot_suite::get_reader(snapshot), 1);

   produce_until_active(c, s2);
   c.produce_blocks(4 * config::producer_repetitions);   // two rounds of the two producers
   sync(c, s);
   BOOST_CHECK(s.control->head().id() == c.control->head().id());
   BOOST_CHECK(s.control->active_producers().producers == s2);
   BOOST_CHECK_EQUAL(c.control->head().block()->producer_signature.which(), sig_type(second[0]));
   BOOST_TEST_MESSAGE(mode_of(c) << ": node started from a snapshot at block " << snap_block << " checked the blocks up to "
                      << c.control->head().block_num());
} FC_LOG_AND_RETHROW() }

// A legacy chain on which WTMSIG_BLOCK_SIGNATURES is not active (PQ_BLOCK_SIGNING_KEYS does not depend on it):
// schedules are proposed with set_proposed_producers (format 0, one key per producer) and a new schedule travels in
// the header's new_producers field (legacy format) instead of the producer schedule change extension. Post-quantum
// keys are refused there too until PQ_BLOCK_SIGNING_KEYS is active, and work after it; the validating node checks
// every block.
BOOST_AUTO_TEST_CASE(format0_before_wtmsig) { try {
   legacy_validating_tester c({}, nullptr, setup_policy::preactivate_feature_and_new_bios);
   std::vector<builtin_protocol_feature_t> builtins;
   for( const auto& f : builtin_protocol_feature_codenames )
      if( f.first != builtin_protocol_feature_t::wtmsig_block_signatures && f.first != builtin_protocol_feature_t::savanna &&
          f.first != builtin_protocol_feature_t::pq_block_signing_keys &&
          f.first < builtin_protocol_feature_t::disable_classic_keys_stage_1 )
         builtins.push_back(f.first);
   std::sort(builtins.begin(), builtins.end());
   c.preactivate_builtin_protocol_features(builtins);
   c.produce_block();
   BOOST_REQUIRE(!c.control->is_builtin_activated(builtin_protocol_feature_t::wtmsig_block_signatures));
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
   BOOST_REQUIRE(!c.control->is_builtin_activated(builtin_protocol_feature_t::pq_block_signing_keys));

   c.create_accounts({"alice"_n, "bob"_n, "prodsetold"_n});
   c.produce_block();
   c.set_code("prodsetold"_n, set_producers_format0_wast);
   c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                 fc::mutable_variant_object()("account", "prodsetold"_n)("is_priv", 1));
   c.produce_block();

   const auto alice_ml = new_key<pq::mldsa65_private_key>();
   const auto bob_fn   = new_key<pq::fndsa512_private_key>();
   for( const auto& k : {alice_ml, bob_fn} ) c.block_signing_private_keys.emplace(k.get_public_key(), k);
   const std::vector<legacy::producer_key> pq_prods = {{"alice"_n, alice_ml.get_public_key()},
                                                       {"bob"_n, bob_fn.get_public_key()}};
   BOOST_CHECK_EXCEPTION(propose_format0(c, pq_prods), wasm_execution_error,
                         fc_exception_message_is("post-quantum keys cannot be used as block signing keys"));

   c.preactivate_builtin_protocol_features({builtin_protocol_feature_t::pq_block_signing_keys});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_block_signing_keys));
   BOOST_REQUIRE(!c.control->is_builtin_activated(builtin_protocol_feature_t::wtmsig_block_signatures));

   propose_format0(c, pq_prods);
   bool in_header = false;
   for( int i = 0; i < 1000 && !in_header; ++i ) {
      auto b = c.produce_block();
      BOOST_REQUIRE(!b->contains_header_extension(producer_schedule_change_extension::extension_id()));
      if( b->new_producers ) {
         BOOST_CHECK(b->new_producers->producers == pq_prods);
         in_header = true;
      }
   }
   BOOST_REQUIRE(in_header);

   const std::vector<producer_authority> sched = {producer_with("alice"_n, {alice_ml.get_public_key()}),
                                                  producer_with("bob"_n, {bob_fn.get_public_key()})};
   produce_until_active(c, sched);
   const std::map<name, std::multiset<size_t>> want = {{"alice"_n, {sig_type(alice_ml)}}, {"bob"_n, {sig_type(bob_fn)}}};
   std::map<name, size_t> blocks;
   for( size_t i = 0; i < 2 * config::producer_repetitions * sched.size(); ++i ) {
      auto b = c.produce_block();
      BOOST_REQUIRE(want.count(b->producer));
      BOOST_CHECK_MESSAGE(sig_types(b) == want.at(b->producer),
                          b->producer.to_string() << " block " << b->block_num() << ": unexpected signature types");
      ++blocks[b->producer];
   }
   for( const auto& [n, types] : want )
      BOOST_CHECK_GE(blocks[n], size_t(config::producer_repetitions));
   BOOST_REQUIRE_EQUAL(c.validate(), true);
   BOOST_TEST_MESSAGE("format 0 before WTMSIG: ML-DSA-65 and FN-DSA-512 producers, " << blocks["alice"_n] << " and "
                      << blocks["bob"_n] << " blocks, checked by the validating node");
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
