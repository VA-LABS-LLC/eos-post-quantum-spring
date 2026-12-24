// Chain-level tests for the PQ_KEYS prototype feature (ML-DSA-65 and SLH-DSA-SHA2-128s).
// Modelled on the WEBAUTHN_KEY activation tests in protocol_feature_tests.cpp.

#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/permission_object.hpp>
#include <eosio/chain/producer_schedule.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/chain/protocol_state_object.hpp>
#include <eosio/chain/resource_limits.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/elliptic_pq.hpp>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>

using namespace eosio::chain;
using namespace eosio::testing;

namespace {

namespace pq = fc::crypto::pq;

// Everything except PQ_KEYS and the features that depend on it (PQ_FNDSA_PRESTANDARD, PQ_FNDSA_VERIFY,
// PQ_BLOCK_SIGNING_KEYS) active (WEBAUTHN_KEY, PQ_KEYS's dependency, included).
template<typename T>
void activate_all_but_pq(T& c) {
   std::vector<builtin_protocol_feature_t> builtins;
   for( const auto& f : builtin_protocol_feature_codenames )
      if( f.first != builtin_protocol_feature_t::pq_keys && f.first != builtin_protocol_feature_t::pq_fndsa_prestandard &&
          f.first != builtin_protocol_feature_t::pq_fndsa_verify && f.first != builtin_protocol_feature_t::pq_block_signing_keys &&
          f.first != builtin_protocol_feature_t::pq_finalizer_keys && f.first != builtin_protocol_feature_t::pq_mldsa44 &&
          f.first != builtin_protocol_feature_t::pq_mldsa87 &&
          f.first != builtin_protocol_feature_t::pq_candidates &&
          f.first < builtin_protocol_feature_t::disable_classic_keys_stage_1 )
         builtins.push_back(f.first);
   std::sort(builtins.begin(), builtins.end());
   c.preactivate_builtin_protocol_features(builtins);
   c.produce_block();
   BOOST_REQUIRE(!c.control->is_builtin_activated(builtin_protocol_feature_t::pq_keys));
}

template<typename T>
void activate_pq(T& c) {
   const auto& d = c.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::pq_keys);
   BOOST_REQUIRE(d);
   c.preactivate_protocol_features({*d});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_keys));
}

template<typename T>
void activate_fndsa(T& c) {
   const auto& d = c.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::pq_fndsa_prestandard);
   BOOST_REQUIRE(d);
   c.preactivate_protocol_features({*d});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
}

// the feature that enables a key type: PQ_KEYS, or PQ_FNDSA_PRESTANDARD (whose dependency PQ_KEYS is then active)
template<typename Shim> struct enabler {
   template<typename T> static void activate(T& c) { activate_pq(c); }
   template<typename T> static void prepare(T&) {}
};
template<> struct enabler<fc::crypto::pq::fndsa512_private_key> {
   template<typename T> static void activate(T& c) { activate_fndsa(c); }
   template<typename T> static void prepare(T& c) { activate_pq(c); }
};
template<> struct enabler<fc::crypto::pq::fndsa1024_private_key> : enabler<fc::crypto::pq::fndsa512_private_key> {};

template<typename T>
void activate_mldsa44(T& c) {
   const auto& d = c.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::pq_mldsa44);
   BOOST_REQUIRE(d);
   c.preactivate_protocol_features({*d});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_mldsa44));
}
// ML-DSA-44 needs PQ_MLDSA44, which depends on PQ_FNDSA_PRESTANDARD (and so on PQ_KEYS)
template<> struct enabler<fc::crypto::pq::mldsa44_private_key> {
   template<typename T> static void activate(T& c) { activate_mldsa44(c); }
   template<typename T> static void prepare(T& c) { activate_pq(c); activate_fndsa(c); }
};

template<typename T>
void activate_mldsa87(T& c) {
   const auto& d = c.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::pq_mldsa87);
   BOOST_REQUIRE(d);
   c.preactivate_protocol_features({*d});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_mldsa87));
}
// ML-DSA-87 needs PQ_MLDSA87, which depends on PQ_MLDSA44 (and so on PQ_FNDSA_PRESTANDARD and PQ_KEYS)
template<> struct enabler<fc::crypto::pq::mldsa87_private_key> {
   template<typename T> static void activate(T& c) { activate_mldsa87(c); }
   template<typename T> static void prepare(T& c) { activate_pq(c); activate_fndsa(c); activate_mldsa44(c); }
};
// candidates, measurement only: PQ_CANDIDATES, which depends on PQ_MLDSA87
template<typename T>
void activate_candidates(T& c) {
   const auto& d = c.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::pq_candidates);
   BOOST_REQUIRE(d);
   c.preactivate_protocol_features({*d});
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_candidates));
}
template<typename Shim> struct candidate_enabler {
   template<typename T> static void activate(T& c) { activate_candidates(c); }
   template<typename T> static void prepare(T& c) { activate_pq(c); activate_fndsa(c); activate_mldsa44(c); activate_mldsa87(c); }
};
template<> struct enabler<pq::mayo1_private_key>    : candidate_enabler<pq::mayo1_private_key> {};
template<> struct enabler<pq::mayo2_private_key>    : candidate_enabler<pq::mayo2_private_key> {};

// push_transaction takes a non-const reference
template<typename T>
transaction_trace_ptr push(T& c, signed_transaction trx) { return c.push_transaction(trx); }

template<typename Shim>
private_key_type new_key() { return private_key_type::generate<Shim>(); }

authority auth_of(std::vector<public_key_type> keys, uint32_t threshold = 1) {
   std::sort(keys.begin(), keys.end());
   authority a;
   a.threshold = threshold;
   for( auto& k : keys ) a.keys.push_back(key_weight{k, 1});
   return a;
}

template<typename T>
signed_transaction newaccount_trx(T& c, name acct, const authority& a) {
   signed_transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{config::system_account_name, config::active_name}},
                            newaccount{.creator = config::system_account_name, .name = acct, .owner = a, .active = a});
   c.set_transaction_headers(trx);
   trx.sign(c.get_private_key(config::system_account_name, "active"), c.get_chain_id());
   return trx;
}

// a native action authorised by acct@active: add a child permission under active
template<typename T>
signed_transaction child_perm_trx(T& c, name acct, name perm, const vector<private_key_type>& signers) {
   signed_transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{acct, config::active_name}},
                            updateauth{.account = acct, .permission = perm, .parent = config::active_name,
                                       .auth = authority(c.get_public_key(acct, "child"))});
   c.set_transaction_headers(trx);
   for( const auto& k : signers ) trx.sign(k, c.get_chain_id());
   return trx;
}

std::string wast_escape(const char* p, size_t n) {
   std::string out;
   out.reserve(n * 3);
   char buf[4];
   for( size_t i = 0; i < n; ++i ) {
      std::snprintf(buf, sizeof(buf), "\\%02x", static_cast<unsigned char>(p[i]));
      out += buf;
   }
   return out;
}
std::string wast_escape(const std::vector<char>& v) { return wast_escape(v.data(), v.size()); }

// apply() hands a packed vector<producer_authority> (format 1) to set_proposed_producers_ex
std::string set_producers_wast(const std::vector<char>& packed) {
   return std::string(R"=====(
(module
 (import "env" "set_proposed_producers_ex" (func $set_proposed_producers_ex (param i64 i32 i32) (result i64)))
 (memory $0 1)
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (drop (call $set_proposed_producers_ex (i64.const 1) (i32.const 16) (i32.const )=====")
      + std::to_string(packed.size()) + R"=====()))
 )
 (data (i32.const 16) ")=====" + wast_escape(packed) + R"=====(")
)
)=====";
}

// apply() runs recover_key (asserting the returned size) and then assert_recover_key on fixed data
std::string recover_wast(const fc::sha256& digest, const std::vector<char>& packed_sig,
                         const std::vector<char>& packed_pub) {
   return std::string(R"=====(
(module
 (import "env" "recover_key" (func $recover_key (param i32 i32 i32 i32 i32) (result i32)))
 (import "env" "assert_recover_key" (func $assert_recover_key (param i32 i32 i32 i32 i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (memory $0 1)
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (call $eosio_assert
      (i32.eq
         (call $recover_key (i32.const 16) (i32.const 64) (i32.const )=====")
      + std::to_string(packed_sig.size()) + R"=====() (i32.const 16384) (i32.const 4096))
         (i32.const )=====" + std::to_string(packed_pub.size()) + R"=====())
      (i32.const 8))
   (call $assert_recover_key (i32.const 16) (i32.const 64) (i32.const )====="
      + std::to_string(packed_sig.size()) + R"=====() (i32.const 8192) (i32.const )====="
      + std::to_string(packed_pub.size()) + R"=====())
 )
 (data (i32.const 8) "size\00")
 (data (i32.const 16) ")=====" + wast_escape(digest.data(), digest.data_size()) + R"=====(")
 (data (i32.const 64) ")=====" + wast_escape(packed_sig) + R"=====(")
 (data (i32.const 8192) ")=====" + wast_escape(packed_pub) + R"=====(")
)
)=====";
}

template<typename T>
signed_transaction call_trx(T& c, name contract) {
   signed_transaction trx;
   action act;
   act.account       = contract;
   act.name          = ""_n;
   act.authorization = vector<permission_level>{{contract, config::active_name}};
   trx.actions.push_back(act);
   c.set_transaction_headers(trx);
   trx.sign(c.get_private_key(contract, "active"), c.get_chain_id());
   return trx;
}

// --- per-algorithm bodies -------------------------------------------------------------------

template<typename Shim, typename T>
void account_lifecycle(T& c, name acct) {
   const auto pq_priv = new_key<Shim>();
   const auto pq_pub  = pq_priv.get_public_key();

   // creation with a PQ key is refused until PQ_KEYS is active
   auto create = newaccount_trx(c, acct, authority(pq_pub));
   BOOST_CHECK_THROW(push(c, create), unactivated_key_type);
   BOOST_CHECK_THROW(c.set_authority("billy"_n, config::active_name, authority(pq_pub)), unactivated_key_type);

   enabler<Shim>::activate(c);

   push(c, create);
   c.produce_block();

   // chain state holds a 32-byte key id, not the full key: the account costs no more RAM than the same
   // account created with a K1 key
   push(c, newaccount_trx(c, "k1twin"_n, authority(private_key_type::generate().get_public_key())));
   c.produce_block();
   {
      const auto& rlm    = c.control->get_resource_limits_manager();
      const auto  pq_ram = rlm.get_account_ram_usage(acct);
      const auto  k1_ram = rlm.get_account_ram_usage("k1twin"_n);
      BOOST_TEST_MESSAGE(acct << " RAM " << pq_ram << " B, same account with a K1 key " << k1_ram << " B");
      BOOST_CHECK_LE(pq_ram, k1_ram);
   }

   // the account signs with its PQ key
   push(c, child_perm_trx(c, acct, "first"_n, {pq_priv}));
   c.produce_block();

   // another key of the same algorithm does not satisfy it
   BOOST_CHECK_THROW(push(c, child_perm_trx(c, acct, "second"_n, {new_key<Shim>()})),
                     unsatisfied_authorization);

   // a valid signature for a different transaction does not carry over
   {
      auto trx  = child_perm_trx(c, acct, "third"_n, {pq_priv});
      auto copy = child_perm_trx(c, acct, "fourth"_n, {});
      copy.signatures = trx.signatures;
      BOOST_CHECK_THROW(push(c, copy), fc::exception);
   }

   // one flipped bit in the signature bytes
   {
      auto trx    = child_perm_trx(c, acct, "fifth"_n, {pq_priv});
      auto packed = fc::raw::pack(trx.signatures[0]);
      packed[packed.size() - 10] ^= 0x01;
      trx.signatures[0] = fc::raw::unpack<signature_type>(packed);
      BOOST_CHECK_THROW(push(c, trx), fc::exception);
   }

   // a K1 account moves to a PQ key, then signs with it; the old K1 key no longer works
   c.set_authority("billy"_n, config::active_name, authority(pq_pub));
   c.produce_block();
   push(c, child_perm_trx(c, "billy"_n, "pqchild"_n, {pq_priv}));
   BOOST_CHECK_THROW(push(c, child_perm_trx(c, "billy"_n, "k1child"_n,
                                                       {c.get_private_key("billy"_n, "active")})),
                     unsatisfied_authorization);

   // 2-of-2: K1 plus PQ; either alone is short
   const auto k1_priv = c.get_private_key("carol"_n, "active");
   c.set_authority("carol"_n, config::active_name, auth_of({k1_priv.get_public_key(), pq_pub}, 2));
   c.produce_block();
   BOOST_CHECK_THROW(push(c, child_perm_trx(c, "carol"_n, "onlypq"_n, {pq_priv})), unsatisfied_authorization);
   BOOST_CHECK_THROW(push(c, child_perm_trx(c, "carol"_n, "onlyk1"_n, {k1_priv})), unsatisfied_authorization);
   push(c, child_perm_trx(c, "carol"_n, "both"_n, {k1_priv, pq_priv}));
   c.produce_block();
}

template<typename Shim, typename T>
void unactivated_signature(T& c) {
   // a K1-authorised transaction that also carries a PQ signature
   auto trx = child_perm_trx(c, "billy"_n, "extra"_n, {c.get_private_key("billy"_n, "active"), new_key<Shim>()});
   BOOST_CHECK_THROW(push(c, trx), unactivated_signature_type);
}

template<typename Shim, typename T>
void producer_keys(T& c) {
   auto schedule_with = [](const public_key_type& k) {
      std::vector<producer_authority> prods{{"alice"_n, block_signing_authority_v0{1, {{k, 1}}}}};
      return fc::raw::pack(prods);
   };
   const auto pq_pub = new_key<Shim>().get_public_key();

   c.set_code("prodsetter"_n, set_producers_wast(schedule_with(pq_pub)).c_str());
   c.produce_block();
   BOOST_CHECK_THROW(push(c, call_trx(c, "prodsetter"_n)), unactivated_key_type);

   enabler<Shim>::activate(c);

   // still refused once PQ_KEYS is active: block signing with PQ keys needs PQ_BLOCK_SIGNING_KEYS (pq_block_keys_tests)
   BOOST_CHECK_EXCEPTION(push(c, call_trx(c, "prodsetter"_n)), wasm_execution_error,
                         fc_exception_message_is("post-quantum keys cannot be used as block signing keys"));

   // control: the same contract and producer with a K1 key is accepted
   c.set_code("prodsetter"_n, set_producers_wast(schedule_with(c.get_public_key("alice"_n, "active"))).c_str());
   c.produce_block();
   push(c, call_trx(c, "prodsetter"_n));
}

template<typename Shim, typename T>
void recover_in_contract(T& c, size_t expected_pub_size) {
   const auto priv   = new_key<Shim>();
   const auto digest = fc::sha256::hash(std::string("pq recover_key"));
   const auto sig    = fc::raw::pack(priv.sign(digest));
   const auto pub    = fc::raw::pack(priv.get_public_key());
   BOOST_REQUIRE_EQUAL(pub.size(), expected_pub_size);

   c.set_code("recoverer"_n, recover_wast(digest, sig, pub).c_str());
   c.produce_block();
   BOOST_CHECK_THROW(push(c, call_trx(c, "recoverer"_n)), unactivated_signature_type);

   enabler<Shim>::activate(c);
   push(c, call_trx(c, "recoverer"_n));
   c.produce_block();

   // assert_recover_key with someone else's key fails
   const auto other = fc::raw::pack(new_key<Shim>().get_public_key());
   c.set_code("recoverer"_n, recover_wast(digest, sig, other).c_str());
   c.produce_block();
   BOOST_CHECK_THROW(push(c, call_trx(c, "recoverer"_n)), fc::exception);
}

// --- a producer puts a transaction with a broken signature into a block ---------------------

template<typename T>
void sync(T& from, T& to) {
   for( uint32_t n = to.control->head().block_num() + 1; n <= from.control->head().block_num(); ++n )
      to.push_block(from.control->fetch_block_by_number(n));
}

// b, the block main has just produced, with the signatures of its last transaction replaced; transaction merkle root
// and producer signature redone the way block_tests.cpp does it, so only the transaction's signature is wrong
template<typename T>
signed_block_ptr with_signatures(T& main, const signed_block_ptr& b, const vector<signature_type>& sigs) {
   auto copy_b    = b->clone();
   auto signed_tx = std::get<packed_transaction>(copy_b->transactions.back().trx).get_signed_transaction();
   signed_tx.signatures = sigs;
   copy_b->transactions.back().trx = packed_transaction(signed_tx);

   deque<digest_type> trx_digests;
   for( const auto& a : copy_b->transactions ) trx_digests.emplace_back(a.digest());
   const auto producer_key = main.get_private_key(config::system_account_name, "active");
   if( const auto legacy = main.control->head_block_state_legacy() ) {
      copy_b->transaction_mroot = calculate_merkle_legacy(std::move(trx_digests));
      auto header_bmroot = digest_type::hash(std::make_pair(copy_b->digest(), legacy->blockroot_merkle.get_root()));
      auto sig_digest    = digest_type::hash(std::make_pair(header_bmroot, legacy->pending_schedule.schedule_hash));
      copy_b->producer_signature = producer_key.sign(sig_digest);
   } else {
      copy_b->transaction_mroot  = calculate_merkle(std::move(trx_digests));
      copy_b->producer_signature = producer_key.sign(copy_b->calculate_id());
   }
   return signed_block::create_signed_block(std::move(copy_b));
}

// acct signs a transaction, main puts it in a block. Three altered copies of that block go to the validating node v,
// which must refuse each and stay where it was; the unaltered block is accepted afterwards.
template<typename T>
void bad_signature_blocks(T& main, T& v, const std::string& label, name acct, const private_key_type& priv,
                          const private_key_type& other) {
   sync(main, v);
   auto trx = child_perm_trx(main, acct, "blk"_n, {priv});
   push(main, trx);
   auto b = main.produce_block();
   BOOST_REQUIRE(!b->transactions.empty());
   const auto before = v.control->head().id();
   BOOST_REQUIRE(before == b->previous);

   auto refused = [&](const char* what, const vector<signature_type>& sigs) {
      auto bad = with_signatures(main, b, sigs);
      BOOST_REQUIRE(bad->calculate_id() != b->calculate_id());
      try {
         v.push_block(bad);
         BOOST_ERROR(label << ": a block with " << what << " was accepted");
      } catch( const fc::exception& e ) {
         BOOST_TEST_MESSAGE(label << ": block with " << what << " refused, " << e.name());
      }
      BOOST_CHECK(v.control->head().id() == before);
   };

   auto packed = fc::raw::pack(trx.signatures[0]);
   packed[packed.size() - 10] ^= 0x01;
   refused("one flipped bit in the signature", {fc::raw::unpack<signature_type>(packed)});
   refused("a signature by a key the account does not have",
           {other.sign(trx.sig_digest(main.get_chain_id(), trx.context_free_data))});
   refused("no signature", {});

   v.push_block(b);
   BOOST_CHECK(v.control->head().id() == b->calculate_id());
}

template<typename T>
void base_setup(T& c) {
   activate_all_but_pq(c);
   c.create_accounts({"billy"_n, "carol"_n, "alice"_n, "prodsetter"_n, "recoverer"_n});
   c.produce_block();
   c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                 fc::mutable_variant_object()("account", "prodsetter"_n)("is_priv", 1));
   c.produce_block();
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_keys_tests)

BOOST_AUTO_TEST_CASE(feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_keys);
   BOOST_REQUIRE(d);
   // feature digest: what the activate action takes
   BOOST_CHECK_EQUAL(d->str(), "7fed0dab89f29a4aa20b0447aa154a0636cc990bc5dfc08bda2bab13b04a2688");
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   // description digest: SHA-256 of the specification text in protocol_feature_manager.cpp
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "50955983ce3b0e4322fc62ca355d207ab757b960667c0ad1860a03254ff585f3");
   const auto& wa = pfm.get_builtin_digest(builtin_protocol_feature_t::webauthn_key);
   BOOST_REQUIRE(wa);
   BOOST_CHECK(pf.dependencies.count(*wa) == 1);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(activation_sets_key_type_count, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 3u);
   activate_pq(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 7u); // 5 ML-DSA-65, 6 SLH-DSA; 3 and 4 are EM and ED
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa65_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   account_lifecycle<pq::mldsa65_private_key>(c, "mldsaacct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(slhdsa128s_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   account_lifecycle<pq::slhdsa128s_private_key>(c, "slhdsaacct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(unactivated_signature_types, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   unactivated_signature<pq::mldsa65_private_key>(c);
   unactivated_signature<pq::slhdsa128s_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa65_not_a_producer_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   producer_keys<pq::mldsa65_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(slhdsa128s_not_a_producer_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   producer_keys<pq::slhdsa128s_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa65_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   recover_in_contract<pq::mldsa65_private_key>(c, 1 + 32);   // the key id
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(slhdsa128s_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   recover_in_contract<pq::slhdsa128s_private_key>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

// --- FN-DSA (Falcon): behind PQ_FNDSA_PRESTANDARD, which depends on PQ_KEYS ------------------

BOOST_AUTO_TEST_CASE(fndsa_feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_fndsa_prestandard);
   BOOST_REQUIRE(d);
   BOOST_TEST_MESSAGE("PQ_FNDSA_PRESTANDARD feature digest " << d->str());
   BOOST_CHECK_EQUAL(d->str(), "b85c8619c13edc487463b8e1a53dd8d3c01492856b60366ebb1c7a48dfc46ce5");
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "c956319e7095e87ad9b9c8ae858590c8f9778da5c1cdb3484b420dc001e68866");
   const auto& pq = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_keys);
   BOOST_REQUIRE(pq);
   BOOST_CHECK(pf.dependencies.count(*pq) == 1);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa_activation_sets_key_type_count, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   activate_pq(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 7u);
   activate_fndsa(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 9u);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa512_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::fndsa512_private_key>::prepare(c);
   account_lifecycle<pq::fndsa512_private_key>(c, "fndsa512acct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa1024_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::fndsa1024_private_key>::prepare(c);
   account_lifecycle<pq::fndsa1024_private_key>(c, "fndsabigacct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa_unactivated_signature_types, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   activate_pq(c);   // PQ_KEYS alone does not enable FN-DSA
   unactivated_signature<pq::fndsa512_private_key>(c);
   unactivated_signature<pq::fndsa1024_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa_not_a_producer_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::fndsa512_private_key>::prepare(c);
   producer_keys<pq::fndsa512_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa512_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::fndsa512_private_key>::prepare(c);
   recover_in_contract<pq::fndsa512_private_key>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa1024_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::fndsa1024_private_key>::prepare(c);
   recover_in_contract<pq::fndsa1024_private_key>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

// --- ML-DSA-44 (PQ_MLDSA44) ---------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(mldsa44_feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_mldsa44);
   BOOST_REQUIRE(d);
   BOOST_TEST_MESSAGE("PQ_MLDSA44 feature digest " << d->str());
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "1bdb721571c7d673f4b0f8c2f93777f6a65bf9a442f0d4830b1089a6ea3a4540");
   const auto& fn = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_fndsa_prestandard);
   BOOST_REQUIRE(fn);
   BOOST_CHECK(pf.dependencies.count(*fn) == 1);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa44_activation_sets_key_type_count, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   activate_pq(c);
   activate_fndsa(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 9u);
   activate_mldsa44(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 10u);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa44_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::mldsa44_private_key>::prepare(c);
   account_lifecycle<pq::mldsa44_private_key>(c, "mldsa44acct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa44_unactivated_signature_type, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   activate_pq(c);
   activate_fndsa(c);   // PQ_KEYS and PQ_FNDSA_PRESTANDARD do not enable ML-DSA-44
   unactivated_signature<pq::mldsa44_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa44_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::mldsa44_private_key>::prepare(c);
   recover_in_contract<pq::mldsa44_private_key>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

// --- ML-DSA-87 (PQ_MLDSA87) ---------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(mldsa87_feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_mldsa87);
   BOOST_REQUIRE(d);
   BOOST_TEST_MESSAGE("PQ_MLDSA87 feature digest " << d->str());
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "4bce35ba5e92ccd7c90754b8a3c1ef84bfaaf0cb4445af01513308e1389d881c");
   const auto& dep = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_mldsa44);
   BOOST_REQUIRE(dep);
   BOOST_CHECK(pf.dependencies.count(*dep) == 1);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa87_activation_sets_key_type_count, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   activate_pq(c);
   activate_fndsa(c);
   activate_mldsa44(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 10u);
   activate_mldsa87(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 11u);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa87_accounts, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::mldsa87_private_key>::prepare(c);
   account_lifecycle<pq::mldsa87_private_key>(c, "mldsa87acct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa87_unactivated_signature_type, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   activate_pq(c);
   activate_fndsa(c);
   activate_mldsa44(c);   // PQ_KEYS, PQ_FNDSA_PRESTANDARD and PQ_MLDSA44 do not enable ML-DSA-87
   unactivated_signature<pq::mldsa87_private_key>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(mldsa87_recover_key, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<pq::mldsa87_private_key>::prepare(c);
   recover_in_contract<pq::mldsa87_private_key>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

// A producer that includes a transaction whose signature does not hold: every key type, legacy and Savanna.
// The default setup activates every builtin feature, the two PQ features included.
BOOST_AUTO_TEST_CASE_TEMPLATE(bad_signature_in_block, T, testers) { try {
   T main;
   BOOST_REQUIRE(main.control->is_builtin_activated(builtin_protocol_feature_t::pq_keys));
   BOOST_REQUIRE(main.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
   BOOST_TEST_MESSAGE((main.control->head_block_state_legacy() ? "legacy consensus" : "Savanna"));

   struct key_case { std::string label; name acct; private_key_type priv; private_key_type other; };
   std::vector<key_case> cases;
   cases.push_back({"K1", "blkkone"_n, private_key_type::generate(), private_key_type::generate()});
   cases.push_back({"ML-DSA-65", "blkmldsa"_n, new_key<pq::mldsa65_private_key>(), new_key<pq::mldsa65_private_key>()});
   cases.push_back({"SLH-DSA-SHA2-128s", "blkslh"_n, new_key<pq::slhdsa128s_private_key>(), new_key<pq::slhdsa128s_private_key>()});
   cases.push_back({"FN-DSA-512", "blkfnsmall"_n, new_key<pq::fndsa512_private_key>(), new_key<pq::fndsa512_private_key>()});
   cases.push_back({"FN-DSA-1024", "blkfnbig"_n, new_key<pq::fndsa1024_private_key>(), new_key<pq::fndsa1024_private_key>()});
   cases.push_back({"ML-DSA-44", "blkmlsmall"_n, new_key<pq::mldsa44_private_key>(), new_key<pq::mldsa44_private_key>()});
   cases.push_back({"ML-DSA-87", "blkmlbig"_n, new_key<pq::mldsa87_private_key>(), new_key<pq::mldsa87_private_key>()});
   for( const auto& k : cases ) {
      push(main, newaccount_trx(main, k.acct, authority(k.priv.get_public_key())));
      main.produce_block();
   }

   T v(setup_policy::none);
   for( const auto& k : cases ) bad_signature_blocks(main, v, k.label, k.acct, k.priv, k.other);
} FC_LOG_AND_RETHROW() }

// --- owner and active under different FN-DSA keys -------------------------------------------

template<typename T>
signed_transaction updateauth_trx(T& c, name acct, name declared, name perm, name parent, const authority& a,
                                  const vector<private_key_type>& signers) {
   signed_transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{acct, declared}},
                            updateauth{.account = acct, .permission = perm, .parent = parent, .auth = a});
   c.set_transaction_headers(trx);
   for( const auto& k : signers ) trx.sign(k, c.get_chain_id());
   return trx;
}

// An account whose owner is an FN-DSA-1024 key and whose active is an FN-DSA-512 key: each key does the work of
// its own permission and no more, and the owner key replaces the active key and itself.
BOOST_AUTO_TEST_CASE_TEMPLATE(fndsa1024_owner_fndsa512_active, T, testers) { try {
   T c;
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));

   const name acct        = "splitkeys"_n;
   const auto owner_priv  = new_key<pq::fndsa1024_private_key>();
   const auto active_priv = new_key<pq::fndsa512_private_key>();
   const authority owner_auth(owner_priv.get_public_key());
   const authority active_auth(active_priv.get_public_key());
   const authority child(private_key_type::generate().get_public_key());
   const auto stored = [&](name perm) {
      return c.control->get_authorization_manager().get_permission({acct, perm}).auth.to_authority();
   };

   {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{config::system_account_name, config::active_name}},
                               newaccount{.creator = config::system_account_name, .name = acct,
                                          .owner = owner_auth, .active = active_auth});
      c.set_transaction_headers(trx);
      trx.sign(c.get_private_key(config::system_account_name, "active"), c.get_chain_id());
      push(c, trx);
      c.produce_block();
   }
   BOOST_CHECK(stored(config::owner_name) == owner_auth);
   BOOST_CHECK(stored(config::active_name) == active_auth);

   // the active key does active's work
   push(c, updateauth_trx(c, acct, config::active_name, "daily"_n, config::active_name, child, {active_priv}));
   c.produce_block();

   // the active key is not the owner: it cannot replace the owner key, whichever permission it declares
   BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::owner_name, config::owner_name, name(), active_auth,
                                            {active_priv})),
                     unsatisfied_authorization);
   BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::active_name, config::owner_name, name(), active_auth,
                                            {active_priv})),
                     irrelevant_auth_exception);
   BOOST_CHECK(stored(config::owner_name) == owner_auth);

   // the owner key does not sign as active
   BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::active_name, "second"_n, config::active_name, child,
                                            {owner_priv})),
                     unsatisfied_authorization);

   // the owner key, declared as owner, replaces the active key; the old active key is out
   const auto new_active = new_key<pq::fndsa512_private_key>();
   const authority new_active_auth(new_active.get_public_key());
   push(c, updateauth_trx(c, acct, config::owner_name, config::active_name, config::owner_name, new_active_auth,
                          {owner_priv}));
   c.produce_block();
   BOOST_CHECK(stored(config::active_name) == new_active_auth);
   BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::active_name, "third"_n, config::active_name, child,
                                            {active_priv})),
                     unsatisfied_authorization);
   push(c, updateauth_trx(c, acct, config::active_name, "fourth"_n, config::active_name, child, {new_active}));
   c.produce_block();

   // the owner key replaces itself with another FN-DSA-1024 key; the old owner key is out
   const auto new_owner = new_key<pq::fndsa1024_private_key>();
   const authority new_owner_auth(new_owner.get_public_key());
   push(c, updateauth_trx(c, acct, config::owner_name, config::owner_name, name(), new_owner_auth, {owner_priv}));
   c.produce_block();
   BOOST_CHECK(stored(config::owner_name) == new_owner_auth);
   BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::owner_name, config::active_name, config::owner_name,
                                            active_auth, {owner_priv})),
                     unsatisfied_authorization);
   push(c, updateauth_trx(c, acct, config::owner_name, "fifth"_n, config::active_name, child, {new_owner}));
   c.produce_block();
   BOOST_CHECK(stored(config::active_name) == new_active_auth);
} FC_LOG_AND_RETHROW() }

// An account set up as discussed for EOS: owner needs two keys of different families (SLH-DSA-SHA2-128s, hashes
// only, and ML-DSA-65, lattices), both signing; active is one ML-DSA-44 key. Active does active's work; one owner
// key alone does nothing as owner; both together replace the active key.
BOOST_AUTO_TEST_CASE_TEMPLATE(two_family_owner_mldsa44_active, T, testers) { try {
   T c;
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_mldsa44));
   const name acct = "twofamily"_n;
   const auto owner_slh = new_key<pq::slhdsa128s_private_key>();
   const auto owner_ml  = new_key<pq::mldsa65_private_key>();
   const auto active    = new_key<pq::mldsa44_private_key>();
   const authority owner_auth = auth_of({owner_slh.get_public_key(), owner_ml.get_public_key()}, 2);
   const authority active_auth(active.get_public_key());
   const authority child(private_key_type::generate().get_public_key());
   const auto stored = [&](name perm) {
      return c.control->get_authorization_manager().get_permission({acct, perm}).auth.to_authority();
   };
   {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{config::system_account_name, config::active_name}},
                               newaccount{.creator = config::system_account_name, .name = acct,
                                          .owner = owner_auth, .active = active_auth});
      c.set_transaction_headers(trx);
      trx.sign(c.get_private_key(config::system_account_name, "active"), c.get_chain_id());
      push(c, trx);
      c.produce_block();
   }
   BOOST_CHECK(stored(config::owner_name) == owner_auth);
   push(c, updateauth_trx(c, acct, config::active_name, "daily"_n, config::active_name, child, {active}));
   c.produce_block();
   const auto new_active = new_key<pq::mldsa44_private_key>();
   const authority new_active_auth(new_active.get_public_key());
   for( const auto& one : {owner_slh, owner_ml} )
      BOOST_CHECK_THROW(push(c, updateauth_trx(c, acct, config::owner_name, config::active_name, config::owner_name,
                                               new_active_auth, {one})),
                        unsatisfied_authorization);
   push(c, updateauth_trx(c, acct, config::owner_name, config::active_name, config::owner_name, new_active_auth,
                          {owner_slh, owner_ml}));
   c.produce_block();
   BOOST_CHECK(stored(config::active_name) == new_active_auth);
} FC_LOG_AND_RETHROW() }

// ---- candidate schemes, measurement only (PQ_CANDIDATES) -----------------------------

using candidate_shims = boost::mpl::list<pq::mayo1_private_key, pq::mayo2_private_key>;

BOOST_AUTO_TEST_CASE(candidates_feature_spec) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& d   = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_candidates);
   BOOST_REQUIRE(d);
   BOOST_TEST_MESSAGE("PQ_CANDIDATES feature digest " << d->str());
   const auto& pf = pfm.get_protocol_feature_set().get_protocol_feature(*d);
   BOOST_CHECK_EQUAL(pf.description_digest.str(), "a4a0fa45bda2404209436bf771c4eafc46b9a32a8495d51b4de0cf8610646420");
   const auto& ml = pfm.get_builtin_digest(builtin_protocol_feature_t::pq_mldsa87);
   BOOST_REQUIRE(ml);
   BOOST_CHECK(pf.dependencies.count(*ml) == 1);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(candidates_activation_sets_key_type_count, T, testers) { try {
   T c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   activate_pq(c);
   activate_fndsa(c);
   activate_mldsa44(c);
   activate_mldsa87(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 11u);
   activate_candidates(c);
   BOOST_CHECK_EQUAL(c.control->db().template get<protocol_state_object>().num_supported_key_types, 13u);
} FC_LOG_AND_RETHROW() }

// sizes, one signature, its time, and the text forms; key and signature round trips
BOOST_AUTO_TEST_CASE_TEMPLATE(candidate_keys, Shim, candidate_shims) { try {
   using Alg = typename Shim::signature_type::public_key_type::algorithm;
   const auto t0   = std::chrono::steady_clock::now();
   const auto priv = new_key<Shim>();
   const auto t1   = std::chrono::steady_clock::now();
   const auto pub  = priv.get_public_key();
   const auto d    = fc::sha256::hash(std::string("candidate"));
   const auto sig  = priv.sign(d);
   const auto t2   = std::chrono::steady_clock::now();
   BOOST_CHECK(public_key_type(sig, d) == pub);
   const auto t3   = std::chrono::steady_clock::now();
   const auto us = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::microseconds>(b - a).count(); };
   BOOST_TEST_MESSAGE(Alg::name << ": signature " << fc::raw::pack_size(sig) << " B packed, public key in state "
                      << fc::raw::pack_size(pub) << " B, private key " << fc::raw::pack_size(priv) << " B; keygen "
                      << us(t0, t1) << " us, sign " << us(t1, t2) << " us, recover " << us(t2, t3) << " us");
   BOOST_CHECK_EQUAL(fc::raw::pack_size(sig), 1 + Alg::params::pk + Alg::params::sig);
   BOOST_CHECK(public_key_type(pub.to_string({})) == pub);
   BOOST_CHECK(signature_type(sig.to_string({})) == sig);
   BOOST_CHECK(private_key_type(priv.to_string({})).get_public_key() == pub);
   // another digest, or another key's signature, does not give this key
   BOOST_CHECK_THROW(public_key_type(sig, fc::sha256::hash(std::string("other"))), fc::exception);
   BOOST_CHECK(public_key_type(new_key<Shim>().sign(d), d) != pub);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(candidate_accounts, Shim, candidate_shims) { try {
   tester c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<Shim>::prepare(c);
   account_lifecycle<Shim>(c, "candacct"_n);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(candidate_unactivated_signature_type, Shim, candidate_shims) { try {
   tester c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<Shim>::prepare(c);   // PQ_MLDSA87 and before do not enable the candidates
   unactivated_signature<Shim>(c);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE(candidate_recover_key, Shim, candidate_shims) { try {
   tester c(setup_policy::preactivate_feature_and_new_bios);
   base_setup(c);
   enabler<Shim>::prepare(c);
   recover_in_contract<Shim>(c, 1 + 32);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
