// Chain-level tests for PQ_FINALIZER_KEYS (prototype of option A in docs/pq_finalizers_design.md): a finalizer policy
// that names a post-quantum key next to each BLS key, and votes and QCs that carry one post-quantum signature per
// vote in addition to the BLS signature.
//
// A privileged contract hands its action data to set_finalizers format 1. Four finalizers, all on the producing node,
// vote; in the validating testers a second controller checks every block, its QC included. Each test that runs a
// chain runs once per key type: FN-DSA-512, FN-DSA-1024, ML-DSA-65, ML-DSA-44 and ML-DSA-87. SLH-DSA-SHA2-128s is refused as a
// finalizer key: about 1.3 s a signature, and finality stopped on a network with 0.5 s blocks.

#include <eosio/chain/block.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/finalizer_policy.hpp>
#include <eosio/chain/pq_finalizer_key.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/chain/qc.hpp>
#include <eosio/chain/vote_message.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/elliptic_pq.hpp>

#include <boost/mpl/list.hpp>
#include <boost/test/unit_test.hpp>

#include <numeric>

#include <snapshot_suites.hpp>
#include <snapshot_tester.hpp>

#include <chrono>
#include <cstring>

using namespace eosio::chain;
using namespace eosio::testing;

namespace {

namespace pq = fc::crypto::pq;

// apply() requires the receiver's authority and hands the action data to set_finalizers format 1
const char* set_finalizers_v1_wast = R"=====(
(module
 (import "env" "require_auth" (func $require_auth (param i64)))
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "set_finalizers" (func $set_finalizers (param i64 i32 i32)))
 (memory $0 4)
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (local $3 i32)
   (call $require_auth (get_local $0))
   (set_local $3 (call $action_data_size))
   (drop (call $read_action_data (i32.const 16) (get_local $3)))
   (call $set_finalizers (i64.const 1) (i32.const 16) (get_local $3))
 )
)
)=====";

template<typename Shim, typename Alg, pq_fin_key_type Type>
struct key_kind {
   using shim = Shim;
   using alg  = Alg;
   static constexpr pq_fin_key_type type = Type;
};
using fn512  = key_kind<pq::fndsa512_private_key,   pq::fndsa512,   pq_fin_key_type::fndsa512>;
using fn1024 = key_kind<pq::fndsa1024_private_key,  pq::fndsa1024,  pq_fin_key_type::fndsa1024>;
using ml65   = key_kind<pq::mldsa65_private_key,    pq::mldsa65,    pq_fin_key_type::mldsa65>;
using ml44   = key_kind<pq::mldsa44_private_key,    pq::mldsa44,    pq_fin_key_type::mldsa44>;
using ml87   = key_kind<pq::mldsa87_private_key,    pq::mldsa87,    pq_fin_key_type::mldsa87>;
// candidates, measurement only (PQ_CANDIDATES)
using mayo1k  = key_kind<pq::mayo1_private_key,    pq::mayo1,    pq_fin_key_type::mayo1>;
using mayo2k  = key_kind<pq::mayo2_private_key,    pq::mayo2,    pq_fin_key_type::mayo2>;
using key_kinds = boost::mpl::list<fn512, fn1024, ml65, ml44, ml87, mayo1k, mayo2k>;

template<typename K>
std::string new_pq_private_key() {
   return private_key_type::generate<typename K::shim>().to_string({});
}

template<typename T>
void append(bytes& out, const T& v) {
   const auto p = fc::raw::pack(v);
   out.insert(out.end(), p.begin(), p.end());
}

// set_finalizers format 1: {threshold, [{description, weight, bls public key, {pq key type, pq key}}]}
bytes policy_v1(const std::vector<bls_public_key>& bls, const std::vector<pq_fin_public_key>& pqk, uint64_t threshold) {
   BOOST_REQUIRE_EQUAL(bls.size(), pqk.size());
   bytes out;
   append(out, threshold);
   append(out, fc::unsigned_int(static_cast<uint32_t>(bls.size())));
   for( size_t i = 0; i < bls.size(); ++i ) {
      append(out, std::string("finalizer ") + std::to_string(i));
      append(out, uint64_t{1});
      const auto& a = bls[i].affine_non_montgomery_le();
      append(out, std::vector<uint8_t>(a.begin(), a.end()));
      append(out, pqk[i].type);
      append(out, std::vector<uint8_t>(pqk[i].data.begin(), pqk[i].data.end()));
   }
   return out;
}

template<typename T>
transaction_trace_ptr push_setfin(T& c, bytes data) {
   signed_transaction trx;
   action act;
   act.account       = "finsetter"_n;
   act.name          = "setfin"_n;
   act.authorization = vector<permission_level>{{"finsetter"_n, config::active_name}};
   act.data          = std::move(data);
   trx.actions.push_back(std::move(act));
   c.set_transaction_headers(trx);
   trx.sign(c.get_private_key("finsetter"_n, "active"), c.get_chain_id());
   return c.push_transaction(trx);
}

template<typename T>
void setup_setter(T& c) {
   c.create_accounts({"finsetter"_n});
   c.produce_block();
   c.set_code("finsetter"_n, set_finalizers_v1_wast);
   c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                 fc::mutable_variant_object()("account", "finsetter"_n)("is_priv", 1));
   c.produce_block();
}

quorum_certificate_extension qc_ext(const qc_t& qc) {
   quorum_certificate_extension e;
   e.qc = qc;
   return e;
}

std::optional<qc_t> qc_of(const signed_block_ptr& b) {
   if( !b->contains_extension(quorum_certificate_extension::extension_id()) ) return {};
   return b->extract_extension<quorum_certificate_extension>().qc;
}

// A chain in Savanna with four BLS finalizers on the producing node (threshold 3), and a privileged contract that
// proposes format 1 policies.
// (N finalizers instead of four for the 21-finalizer measurement of the candidate schemes.)
template<typename Tester, size_t N = 4>
struct pq_chain {
   Tester                           c;
   finalizer_keys<Tester>           fin_keys;
   std::vector<std::string>         pq_privs;   // by finalizer
   std::vector<pq_fin_public_key>   pq_pubs;    // by finalizer
   static constexpr size_t          num_finalizers = N;

   template<typename... A>
   explicit pq_chain(A&&... a) : c(std::forward<A>(a)...), fin_keys(c, num_finalizers, num_finalizers) {
      fin_keys.set_node_finalizers(0, num_finalizers);
      fin_keys.set_finalizer_policy(0);
      fin_keys.transition_to_savanna();
      setup_setter(c);
   }

   template<typename K>
   void make_pq_keys() {
      pq_privs.clear();
      pq_pubs.clear();
      for( size_t i = 0; i < num_finalizers; ++i ) {
         pq_privs.push_back(new_pq_private_key<K>());
         pq_pubs.push_back(pq_fin_private_key{pq_privs.back()}.get_public_key());
         BOOST_REQUIRE(pq_pubs.back().type == static_cast<uint8_t>(K::type));
      }
   }

   // gives the node the post-quantum keys of the finalizers in which
   void configure_pq_keys(const std::vector<size_t>& which) {
      std::multimap<std::string, std::string> m;
      for( auto i : which ) m.emplace(fin_keys.pubkeys.at(i).to_string(), pq_privs.at(i));
      c.control->set_node_finalizer_pq_keys(m);
   }

   transaction_trace_ptr propose_pq_policy() {
      return push_setfin(c, policy_v1({fin_keys.pubkeys.begin(), fin_keys.pubkeys.begin() + num_finalizers}, pq_pubs,
                                      num_finalizers * 2 / 3 + 1));
   }

   uint32_t lib() const { return c.lib_block->block_num(); }

   bool pq_active() const {
      const auto p = c.control->head_active_finalizer_policy();
      return p && p->requires_pq();
   }

   void produce_until_pq_active() {
      for( int i = 0; i < 60 && !pq_active(); ++i ) c.produce_block();
      BOOST_REQUIRE(pq_active());
      BOOST_REQUIRE(c.control->head_active_finalizer_policy()->pq_keys == pq_pubs);
   }

   // produces n blocks; LIB must advance by at least n - 3
   std::vector<signed_block_ptr> produce_and_check_lib(uint32_t n) {
      const auto before = lib();
      std::vector<signed_block_ptr> r;
      for( uint32_t i = 0; i < n; ++i ) r.push_back(c.produce_block());
      BOOST_CHECK_GE(lib(), before + n - 3);
      return r;
   }
};

template<typename A, typename B>
void sync(A& from, B& to) {
   for( uint32_t n = to.control->head().block_num() + 1; n <= from.control->head().block_num(); ++n )
      to.push_block(from.control->fetch_block_by_number(n));
}

// v must refuse bad, for the reason why (a part of the message), and stay where it was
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

// b with its QC changed by f. The block id does not cover block extensions, so it stays the same.
template<typename F>
signed_block_ptr with_qc(const signed_block_ptr& b, F&& f) {
   auto copy_b = b->clone();
   auto qc = qc_of(b);
   BOOST_REQUIRE(qc);
   f(*qc);
   auto& exts = copy_b->block_extensions;
   exts.erase(std::remove_if(exts.begin(), exts.end(),
                             [](const auto& e) { return e.first == quorum_certificate_extension::extension_id(); }),
              exts.end());
   emplace_extension(exts, quorum_certificate_extension::extension_id(), fc::raw::pack(qc_ext(*qc)));
   auto r = signed_block::create_signed_block(std::move(copy_b));
   BOOST_REQUIRE(r->calculate_id() == b->calculate_id());
   return r;
}

template<typename T>
void activate_all_except(T& c, const std::set<builtin_protocol_feature_t>& skip) {
   std::vector<builtin_protocol_feature_t> builtins;
   for( const auto& f : builtin_protocol_feature_codenames )
      if( !skip.contains(f.first) && f.first < builtin_protocol_feature_t::disable_classic_keys_stage_1 ) builtins.push_back(f.first);
   std::sort(builtins.begin(), builtins.end());
   c.preactivate_builtin_protocol_features(builtins);
   c.produce_block();
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_finalizer_keys_tests)

// A policy, vote or QC without post-quantum keys or signatures keeps the bytes it had before the feature (they are
// hashed into the finality digest and sent between nodes); with them, they round-trip.
BOOST_AUTO_TEST_CASE(old_bytes_unchanged) { try {
   std::vector<bls_public_key> bls;
   std::vector<bls_private_key> bls_priv;
   for( const auto n : {"fina"_n, "finb"_n, "finc"_n} ) {
      auto [priv, pub, pop] = get_bls_key(n);
      bls.push_back(pub);
      bls_priv.push_back(priv);
   }

   finalizer_policy p{.generation = 7, .threshold = 3};
   for( size_t i = 0; i < bls.size(); ++i )
      p.finalizers.push_back(finalizer_authority{.description = "f" + std::to_string(i), .weight = 1, .public_key = bls[i]});
   bytes old_p;
   append(old_p, p.generation);
   append(old_p, p.threshold);
   append(old_p, p.finalizers);
   BOOST_CHECK(fc::raw::pack(p) == old_p);
   BOOST_CHECK(fc::raw::unpack<finalizer_policy>(old_p).pq_keys.empty());

   const auto d = fc::sha256::hash(std::string("block"));
   vote_message v{.block_id = d, .strong = true, .finalizer_key = bls[0], .sig = bls_priv[0].sign(d.to_uint8_span())};
   bytes old_v;
   append(old_v, v.block_id);
   append(old_v, v.strong);
   append(old_v, v.finalizer_key);
   append(old_v, v.sig);
   BOOST_CHECK(fc::raw::pack(v) == old_v);

   qc_sig_t q;
   q.strong_votes = vote_bitset_t(3);
   q.strong_votes->set(0);
   q.strong_votes->set(2);
   q.sig = bls_aggregate_signature(v.sig);
   bytes old_q;
   append(old_q, q.strong_votes);
   append(old_q, q.weak_votes);
   append(old_q, q.sig);
   BOOST_CHECK(fc::raw::pack(q) == old_q);

   // with post-quantum keys and signatures
   std::vector<std::string> privs;
   for( int i = 0; i < 3; ++i ) {
      privs.push_back(new_pq_private_key<fn512>());
      p.pq_keys.push_back(pq_fin_private_key{privs.back()}.get_public_key());
   }
   const auto packed_p = fc::raw::pack(p);
   BOOST_CHECK(packed_p != old_p);
   const auto p2 = fc::raw::unpack<finalizer_policy>(packed_p);
   BOOST_CHECK_EQUAL(p2.generation, 7u);
   BOOST_CHECK(p2.pq_keys == p.pq_keys);
   BOOST_CHECK(fc::raw::pack(p2) == packed_p);

   const auto diff = finalizer_policy{}.create_diff(p);
   const auto diff2 = fc::raw::unpack<finalizer_policy_diff>(fc::raw::pack(diff));
   BOOST_CHECK(finalizer_policy{}.apply_diff(diff2).pq_keys == p.pq_keys);

   v.pq_sig = pq_fin_private_key{privs[0]}.sign(d.to_uint8_span());
   const auto v2 = fc::raw::unpack<vote_message>(fc::raw::pack(v));
   BOOST_CHECK(v2 == v);
   BOOST_TEST_MESSAGE("vote: " << old_v.size() << " bytes, with an FN-DSA-512 signature " << fc::raw::pack_size(v));

   q.pq_sigs = {*v.pq_sig, *v.pq_sig};
   const auto q2 = fc::raw::unpack<qc_sig_t>(fc::raw::pack(q));
   BOOST_CHECK(q2.pq_sigs == q.pq_sigs);
   BOOST_CHECK(q2.strong_votes == q.strong_votes);

   // the variant forms
   BOOST_CHECK(fc::variant(p).as<finalizer_policy>().pq_keys == p.pq_keys);
   BOOST_CHECK(!fc::variant(finalizer_policy{}).get_object().contains("pq_keys"));
   BOOST_CHECK(fc::variant(v).as<vote_message>() == v);
   BOOST_CHECK(fc::variant(q).as<qc_sig_t>().pq_sigs == q.pq_sigs);

   // a generation that would collide with the marker is refused
   finalizer_policy big = p;
   big.generation = finalizer_policy_pq_marker;
   BOOST_CHECK_THROW(fc::raw::pack(big), fc::exception);
} FC_LOG_AND_RETHROW() }

// The vote context string: a post-quantum vote signature does not verify as a signature with the empty context (the
// one account signatures and fndsa_verify use), and a key's text form round-trips.
BOOST_AUTO_TEST_CASE_TEMPLATE(context_string, K, key_kinds) { try {
   using Alg = typename K::alg;
   const pq_fin_private_key priv{new_pq_private_key<K>()};
   const auto pub = priv.get_public_key();
   BOOST_CHECK(pub.valid());
   BOOST_CHECK(pq_fin_public_key::from_string(pub.to_string()) == pub);

   const auto d = fc::sha256::hash(std::string("finality digest"));
   const auto sig = priv.sign(d.to_uint8_span());
   BOOST_CHECK_EQUAL(sig.data.size(), pq_fin_signature_size(pub.type));
   BOOST_CHECK(pq_fin_verify(pub, d.to_uint8_span(), sig));

   typename Alg::public_key_data pk;
   std::memcpy(pk.data, pub.data.data(), sizeof(pk.data));
   typename Alg::signature_data s;
   std::memcpy(s.data, sig.data.data(), sizeof(s.data));
   BOOST_CHECK(!Alg::verify_message(pk, d.data(), d.data_size(), nullptr, 0, s));
   BOOST_CHECK(Alg::verify_message(pk, d.data(), d.data_size(), pq_vote_context.data(), pq_vote_context.size(), s));

   const auto other = fc::sha256::hash(std::string("another digest"));
   BOOST_CHECK(!pq_fin_verify(pub, other.to_uint8_span(), sig));
   auto bad = sig;
   bad.data[bad.data.size() / 2] ^= 0x01;
   BOOST_CHECK(!pq_fin_verify(pub, d.to_uint8_span(), bad));
   bad = sig;
   bad.data.pop_back();
   BOOST_CHECK(!pq_fin_verify(pub, d.to_uint8_span(), bad));
} FC_LOG_AND_RETHROW() }

// set_finalizers format 1 needs PQ_FINALIZER_KEYS, FN-DSA keys need PQ_FNDSA_PRESTANDARD, ML-DSA-44 keys PQ_MLDSA44,
// ML-DSA-87 keys PQ_MLDSA87.
BOOST_AUTO_TEST_CASE(needs_feature) { try {
   using bpf = builtin_protocol_feature_t;
   tester c(setup_policy::preactivate_feature_and_new_bios);
   activate_all_except(c, {bpf::pq_finalizer_keys, bpf::pq_fndsa_prestandard, bpf::pq_fndsa_verify, bpf::pq_mldsa44,
                          bpf::pq_mldsa87, bpf::pq_candidates});
   setup_setter(c);
   // new finalizers for every policy: a finalizer keeps its post-quantum key as long as a policy in use names it
   auto bls = [n = uint64_t{0}]() mutable {
      std::vector<bls_public_key> r;
      for( int i = 0; i < 3; ++i ) r.push_back(std::get<1>(get_bls_key(account_name(++n))));
      return r;
   };
   auto keys_of = [](auto kind) {
      std::vector<pq_fin_public_key> r;
      for( int i = 0; i < 3; ++i ) r.push_back(pq_fin_private_key{new_pq_private_key<decltype(kind)>()}.get_public_key());
      return r;
   };
   BOOST_CHECK_EXCEPTION(push_setfin(c, policy_v1(bls(), keys_of(ml65{}), 2)), fc::exception,
                         fc_exception_message_contains("needs PQ_FINALIZER_KEYS"));
   c.preactivate_builtin_protocol_features({bpf::pq_finalizer_keys});
   c.produce_block();
   BOOST_CHECK_EXCEPTION(push_setfin(c, policy_v1(bls(), keys_of(fn512{}), 2)), fc::exception,
                         fc_exception_message_contains("FN-DSA finalizer keys need PQ_FNDSA_PRESTANDARD"));
   push_setfin(c, policy_v1(bls(), keys_of(ml65{}), 2));
   // That policy starts the switch to Savanna. Let the switch finish before the next activation.
   for( int i = 0; i < 20 && !c.control->head_active_finalizer_policy(); ++i ) c.produce_block();
   BOOST_REQUIRE(c.control->head_active_finalizer_policy());
   c.preactivate_builtin_protocol_features({bpf::pq_fndsa_prestandard});
   c.produce_block();
   push_setfin(c, policy_v1(bls(), keys_of(fn512{}), 2));
   BOOST_CHECK_EXCEPTION(push_setfin(c, policy_v1(bls(), keys_of(ml44{}), 2)), fc::exception,
                         fc_exception_message_contains("ML-DSA-44 finalizer keys need PQ_MLDSA44"));
   c.preactivate_builtin_protocol_features({bpf::pq_mldsa44});
   c.produce_block();
   push_setfin(c, policy_v1(bls(), keys_of(ml44{}), 2));
   BOOST_CHECK_EXCEPTION(push_setfin(c, policy_v1(bls(), keys_of(ml87{}), 2)), fc::exception,
                         fc_exception_message_contains("ML-DSA-87 finalizer keys need PQ_MLDSA87"));
   c.preactivate_builtin_protocol_features({bpf::pq_mldsa87});
   c.produce_block();
   push_setfin(c, policy_v1(bls(), keys_of(ml87{}), 2));
} FC_LOG_AND_RETHROW() }

// Malformed format 1 policies are refused.
BOOST_AUTO_TEST_CASE(bad_policies) { try {
   pq_chain<tester> n(setup_policy::full_except_do_not_transition_to_savanna);
   n.make_pq_keys<fn512>();
   const std::vector<bls_public_key> bls{n.fin_keys.pubkeys.begin(), n.fin_keys.pubkeys.begin() + 4};

   auto keys = n.pq_pubs;
   keys[1].type = 9;   // 6 to 8 are the candidates (PQ_CANDIDATES)
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("Unknown post-quantum finalizer key type"));
   // SLH-DSA-SHA2-128s had type 3 in the first prototype; it is refused in the policy and as a node's key
   keys = n.pq_pubs;
   keys[1].type = 3;
   keys[1].data.assign(32, 1);
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("Unknown post-quantum finalizer key type"));
   const std::string slh_key = private_key_type::generate<pq::slhdsa128s_private_key>().to_string({});
   BOOST_CHECK_EXCEPTION(pq_fin_private_key{slh_key}.type(), fc::exception,
                         fc_exception_message_contains("a post-quantum finalizer key must be"));
   keys = n.pq_pubs;
   keys[1].data.pop_back();
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("Invalid FNDSA512 finalizer key length"));
   keys = n.pq_pubs;
   keys[1].type = static_cast<uint8_t>(pq_fin_key_type::mldsa65);
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("Invalid MLDSA65 finalizer key length"));
   keys = n.pq_pubs;
   keys[3] = keys[0];
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("Duplicate post-quantum finalizer key"));
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, n.pq_pubs, 2)), fc::exception,
                         fc_exception_message_contains("must be greater than half"));

   // once a policy names a key for a BLS key, later policies keep it while that policy is active or pending
   n.configure_pq_keys({0, 1, 2, 3});
   n.propose_pq_policy();
   n.produce_until_pq_active();
   keys = n.pq_pubs;
   keys[2] = pq_fin_private_key{new_pq_private_key<fn512>()}.get_public_key();
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("must keep its post-quantum key"));
   keys[2] = pq_fin_private_key{new_pq_private_key<ml65>()}.get_public_key();
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("must keep its post-quantum key"));
   n.propose_pq_policy(); // the same keys again
   n.produce_and_check_lib(6);
} FC_LOG_AND_RETHROW() }

// The same for a policy that is only proposed so far. Two policies proposed in consecutive blocks become active and
// pending together; with another post-quantum key for a finalizer in the second, none of its votes would count in both
// and finality would stop.
BOOST_AUTO_TEST_CASE(proposed_policy_keeps_keys) { try {
   pq_chain<tester> n(setup_policy::full_except_do_not_transition_to_savanna);
   n.make_pq_keys<fn512>();
   const std::vector<bls_public_key> bls{n.fin_keys.pubkeys.begin(), n.fin_keys.pubkeys.begin() + 4};
   n.configure_pq_keys({0, 1, 2, 3});
   n.propose_pq_policy();
   n.c.produce_block();
   BOOST_REQUIRE_EQUAL(n.c.control->head_proposed_finalizer_policies().size(), 1u);
   BOOST_REQUIRE(!n.c.control->head_pending_finalizer_policy());
   BOOST_REQUIRE(!n.pq_active());

   auto keys = n.pq_pubs;
   keys[1] = pq_fin_private_key{new_pq_private_key<fn512>()}.get_public_key();
   BOOST_CHECK_EXCEPTION(push_setfin(n.c, policy_v1(bls, keys, 3)), fc::exception,
                         fc_exception_message_contains("must keep its post-quantum key"));

   push_setfin(n.c, policy_v1(bls, n.pq_pubs, 4)); // the same keys, another threshold
   n.c.produce_block();
   BOOST_CHECK_EQUAL(n.c.control->head_proposed_finalizer_policies().size(), 2u);
   n.produce_until_pq_active();
   n.produce_and_check_lib(12);
   BOOST_CHECK_EQUAL(n.c.control->head_active_finalizer_policy()->threshold, 4u);
   BOOST_CHECK(n.c.control->head_proposed_finalizer_policies().empty());
} FC_LOG_AND_RETHROW() }

// 21 finalizers, as on EOS, one node signing all their votes and a validating node checking every QC: the policy fits
// in one transaction and one block header extension; the QC size, the block size and the time. (A policy of 21 UOV
// keys, 1.4 MB, was refused here on 2026-12-17: over the transaction limit.)
using kinds_21 = boost::mpl::list<fn512, fn1024, ml65, ml44, ml87, mayo1k, mayo2k>;
BOOST_AUTO_TEST_CASE_TEMPLATE(policy_21_finalizers, K, kinds_21) { try {
   pq_chain<validating_tester, 21> n(flat_set<account_name>{}, nullptr, setup_policy::full_except_do_not_transition_to_savanna);
   n.template make_pq_keys<K>();
   std::vector<size_t> all(21);
   std::iota(all.begin(), all.end(), 0);
   n.configure_pq_keys(all);
   const auto name = pq_fin_key_type_name(static_cast<uint8_t>(K::type));
   const auto policy_bytes = fc::raw::pack_size(n.pq_pubs);
   n.propose_pq_policy();
   const auto t0 = std::chrono::steady_clock::now();
   n.produce_until_pq_active();
   const auto blocks = n.produce_and_check_lib(12);
   const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
   const auto& last = blocks.back();
   BOOST_REQUIRE(qc_of(last));
   BOOST_CHECK_GE(qc_of(last)->active_policy_sig.pq_sigs.size(), 15u);
   BOOST_TEST_MESSAGE(name << ", 21 finalizers: policy " << policy_bytes << " B of post-quantum keys; QC extension "
                      << fc::raw::pack_size(qc_ext(*qc_of(last))) << " bytes, block " << fc::raw::pack_size(*last)
                      << " bytes, " << ms << " ms for the switch and 12 blocks");
   BOOST_REQUIRE(n.c.validate());
} FC_LOG_AND_RETHROW() }

// A post-quantum policy goes from proposed to pending to active, finality keeps going, every QC for it carries one
// post-quantum signature per vote, and a validating node checks them.
BOOST_AUTO_TEST_CASE_TEMPLATE(policy_runs, K, key_kinds) { try {
   pq_chain<validating_tester> n(flat_set<account_name>{}, nullptr, setup_policy::full_except_do_not_transition_to_savanna);
   n.template make_pq_keys<K>();
   n.configure_pq_keys({0, 1, 2, 3});
   const auto t0 = std::chrono::steady_clock::now();
   n.propose_pq_policy();
   n.produce_until_pq_active();
   const auto blocks = n.produce_and_check_lib(12);
   const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

   size_t with_pq = 0;
   for( const auto& b : blocks ) {
      const auto qc = qc_of(b);
      if( !qc ) continue;
      const auto& s = qc->active_policy_sig;
      if( s.pq_sigs.empty() ) continue;
      ++with_pq;
      BOOST_CHECK_EQUAL(s.pq_sigs.size(), s.num_votes());
      BOOST_CHECK_GE(s.num_votes(), 3u);
      for( const auto& sig : s.pq_sigs ) BOOST_CHECK_EQUAL(sig.data.size(), pq_fin_signature_size(static_cast<uint8_t>(K::type)));
   }
   BOOST_CHECK_GE(with_pq, 6u);
   const auto& last = blocks.back();
   BOOST_TEST_MESSAGE(pq_fin_key_type_name(static_cast<uint8_t>(K::type))
                      << ": QC extension " << fc::raw::pack_size(qc_ext(*qc_of(last)))
                      << " bytes, block " << fc::raw::pack_size(*last) << " bytes, " << ms << " ms for the switch and 12 blocks");
   BOOST_REQUIRE(n.c.validate());
} FC_LOG_AND_RETHROW() }

// Votes without the post-quantum signature a pending or active policy needs do not count: with keys on only two of
// the four finalizers (threshold 3) finality stops, and it goes on once the others have theirs.
BOOST_AUTO_TEST_CASE(missing_pq_keys_stall) { try {
   pq_chain<tester> n(setup_policy::full_except_do_not_transition_to_savanna);
   n.make_pq_keys<fn512>();
   n.configure_pq_keys({0, 1});
   n.c.do_check_for_votes(false); // the tester otherwise requires every local finalizer's vote on every block
   n.propose_pq_policy();
   for( int i = 0; i < 12; ++i ) n.c.produce_block();
   const auto stalled = n.lib();
   for( int i = 0; i < 8; ++i ) n.c.produce_block();
   BOOST_CHECK_EQUAL(n.lib(), stalled);
   BOOST_CHECK(!n.pq_active());

   n.configure_pq_keys({0, 1, 2, 3});
   n.produce_until_pq_active();
   n.produce_and_check_lib(8);
   BOOST_CHECK_GT(n.lib(), stalled);
} FC_LOG_AND_RETHROW() }

// A validating node refuses a block whose QC has a bad post-quantum signature, signatures in the wrong order, too few
// or none, and accepts the block as produced.
BOOST_AUTO_TEST_CASE(bad_qc_refused) { try {
   pq_chain<tester> n(setup_policy::full_except_do_not_transition_to_savanna);
   n.make_pq_keys<fn512>();
   n.configure_pq_keys({0, 1, 2, 3});
   n.propose_pq_policy();
   n.produce_until_pq_active();
   n.produce_and_check_lib(4);

   tester v(setup_policy::none);
   sync(n.c, v);
   const auto b = n.c.produce_block();
   const auto qc = qc_of(b);
   BOOST_REQUIRE(qc);
   BOOST_REQUIRE_GE(qc->active_policy_sig.pq_sigs.size(), 3u);

   refused(v, with_qc(b, [](qc_t& q) { q.active_policy_sig.pq_sigs[1].data[100] ^= 0x01; }),
           "with one bit of a post-quantum QC signature flipped", "does not verify");
   refused(v, with_qc(b, [](qc_t& q) { std::swap(q.active_policy_sig.pq_sigs[0], q.active_policy_sig.pq_sigs[1]); }),
           "with two post-quantum QC signatures swapped", "does not verify");
   refused(v, with_qc(b, [](qc_t& q) { q.active_policy_sig.pq_sigs.pop_back(); }),
           "with a post-quantum QC signature missing", "post-quantum signatures for");
   refused(v, with_qc(b, [](qc_t& q) { q.active_policy_sig.pq_sigs.clear(); }),
           "with no post-quantum QC signatures", "post-quantum signatures for");
   refused(v, with_qc(b, [](qc_t& q) { q.active_policy_sig.pq_sigs.push_back(q.active_policy_sig.pq_sigs[0]); }),
           "with an extra post-quantum QC signature", "post-quantum signatures for");
   v.push_block(b);
   BOOST_CHECK(v.control->head().id() == b->calculate_id());
} FC_LOG_AND_RETHROW() }

// The post-quantum keys of the active policy survive a snapshot, and a node restarted from its state goes on voting
// (the post-quantum vote signatures are not in the fork database; the aggregation starts again).
BOOST_AUTO_TEST_CASE(snapshot_and_restart) { try {
   pq_chain<tester> n(setup_policy::full_except_do_not_transition_to_savanna);
   n.make_pq_keys<ml65>();
   n.configure_pq_keys({0, 1, 2, 3});
   n.propose_pq_policy();
   n.produce_until_pq_active();
   n.produce_and_check_lib(4);

   n.c.control->abort_block();
   auto writer = buffered_snapshot_suite::get_writer();
   n.c.control->write_snapshot(writer);
   auto snapshot = buffered_snapshot_suite::finalize(writer);
   snapshotted_tester s(n.c.get_config(), buffered_snapshot_suite::get_reader(snapshot), 1);
   BOOST_REQUIRE(s.control->head_active_finalizer_policy());
   BOOST_CHECK(s.control->head_active_finalizer_policy()->pq_keys == n.pq_pubs);

   n.c.close();
   n.c.open();
   n.fin_keys.set_node_finalizers();
   n.configure_pq_keys({0, 1, 2, 3});
   BOOST_CHECK(n.pq_active());
   n.produce_and_check_lib(8);

   sync(n.c, s);
   BOOST_CHECK(s.control->head().id() == n.c.control->head().id());
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
