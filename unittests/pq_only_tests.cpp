// DISABLE_CLASSIC_KEYS_STAGE_1 and _STAGE_2: retiring the keys a quantum computer can break (K1, R1, WebAuthn).
//
// Stage 1 keeps classic keys out of new authorities; stage 2 stops their signatures. Stage 2 can be activated only when
// the chain can go on without classic keys: these tests take a Savanna chain that starts with K1 block keys, BLS finality
// and K1 accounts, move it step by step, and try to activate stage 2 too early after each step. A second node checks
// every block.

#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/finalizer_policy.hpp>
#include <eosio/chain/permission_object.hpp>
#include <eosio/chain/pq_finalizer_key.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/elliptic_pq.hpp>

#include <boost/test/unit_test.hpp>

#include <snapshot_suites.hpp>
#include <snapshot_tester.hpp>

#include <algorithm>
#include <map>

using namespace eosio::chain;
using namespace eosio::testing;

namespace {

namespace pq = fc::crypto::pq;
using bpf    = builtin_protocol_feature_t;

constexpr auto stage_1 = bpf::disable_classic_keys_stage_1;
constexpr auto stage_2 = bpf::disable_classic_keys_stage_2;

// A contract that hands the rest of its action data, after the first byte, to a host function chosen by that byte:
// 0 and 1 set_finalizers format 0 and 1, 2 set_proposed_producers_ex format 1, 3 send_inline,
// 4 check_permission_authorization (account, permission, keys), which must return true
const char* host_wast = R"=====(
(module
 (import "env" "require_auth" (func $require_auth (param i64)))
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "set_finalizers" (func $set_finalizers (param i64 i32 i32)))
 (import "env" "set_proposed_producers_ex" (func $set_proposed_producers_ex (param i64 i32 i32) (result i64)))
 (import "env" "send_inline" (func $send_inline (param i32 i32)))
 (import "env" "check_permission_authorization" (func $check_permission_authorization (param i64 i64 i32 i32 i32 i32 i64) (result i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (memory $0 4)
 (data (i32.const 0) "not satisfied\00")
 (export "apply" (func $apply))
 (func $apply (param $0 i64) (param $1 i64) (param $2 i64)
   (local $n i32)
   (local $op i32)
   (call $require_auth (get_local $0))
   (set_local $n (i32.sub (call $action_data_size) (i32.const 1)))
   (drop (call $read_action_data (i32.const 31) (i32.add (get_local $n) (i32.const 1))))
   (set_local $op (i32.load8_u (i32.const 31)))
   (if (i32.lt_u (get_local $op) (i32.const 2))
     (then (call $set_finalizers (i64.extend_u/i32 (get_local $op)) (i32.const 32) (get_local $n))))
   (if (i32.eq (get_local $op) (i32.const 2))
     (then (drop (call $set_proposed_producers_ex (i64.const 1) (i32.const 32) (get_local $n)))))
   (if (i32.eq (get_local $op) (i32.const 3))
     (then (call $send_inline (i32.const 32) (get_local $n))))
   (if (i32.eq (get_local $op) (i32.const 4))
     (then (call $eosio_assert
       (call $check_permission_authorization (i64.load (i32.const 32)) (i64.load (i32.const 40))
         (i32.const 48) (i32.sub (get_local $n) (i32.const 16)) (i32.const 0) (i32.const 0) (i64.const 0))
       (i32.const 0))))
 )
)
)=====";

template<typename Shim>
private_key_type new_key() { return private_key_type::generate<Shim>(); }

template<typename T>
void append(bytes& out, const T& v) {
   const auto p = fc::raw::pack(v);
   out.insert(out.end(), p.begin(), p.end());
}

template<typename T>
transaction_trace_ptr push(T& c, std::vector<action> acts, const std::vector<private_key_type>& signers) {
   static uint32_t n = 0;
   signed_transaction trx;
   trx.actions = std::move(acts);
   c.set_transaction_headers(trx, 30 + ++n % 1000); // no two alike
   for( const auto& k : signers ) trx.sign(k, c.get_chain_id());
   return c.push_transaction(trx);
}

action host(char op, const bytes& data) {
   action a;
   a.account       = "chainer"_n;
   a.name          = "host"_n;
   a.authorization = {{"chainer"_n, config::active_name}};
   a.data          = {op};
   a.data.insert(a.data.end(), data.begin(), data.end());
   return a;
}

// does nothing but need the account's active permission
template<typename T>
action ping(T& c, name who) {
   return c.get_action(config::system_account_name, "reqauth"_n, {{who, config::active_name}}, fc::mutable_variant_object()("from", who));
}

action updateauth_act(name acct, name perm, const authority& a) {
   return action({{acct, config::owner_name}},
                 updateauth{.account = acct, .permission = perm, .parent = perm == config::owner_name ? name() : config::owner_name, .auth = a});
}

action newaccount_act(name acct, const authority& a) {
   return action({{config::system_account_name, config::active_name}},
                 newaccount{.creator = config::system_account_name, .name = acct, .owner = a, .active = a});
}

authority any_of(std::vector<public_key_type> keys) {
   std::sort(keys.begin(), keys.end());
   authority a;
   a.threshold = 1;
   for( const auto& k : keys ) a.keys.push_back({k, 1});
   return a;
}

producer_authority producer_with(name n, const std::vector<public_key_type>& keys) {
   block_signing_authority_v0 a;
   a.threshold = 1;
   for( const auto& k : keys ) a.keys.push_back({k, 1});
   return {n, a};
}

template<typename T>
void move_account(T& c, name acct, const private_key_type& to) {
   const auto a = authority(to.get_public_key());
   const bool genesis = acct == config::system_account_name; // has one key for both permissions
   push(c, {updateauth_act(acct, config::active_name, a), updateauth_act(acct, config::owner_name, a)},
        {c.get_private_key(acct, genesis ? "active" : "owner")});
}

template<typename T>
digest_type digest_of(T& c, bpf f) { return *c.control->get_protocol_feature_manager().get_builtin_digest(f); }

template<typename T>
action activate_act(T& c, bpf f) {
   return c.get_action(config::system_account_name, "activate"_n, {{config::system_account_name, config::active_name}},
                       fc::mutable_variant_object()("feature_digest", digest_of(c, f)));
}

const std::vector<name> accounts = {"alice"_n, "bob"_n, "carol"_n, "dave"_n, "erin"_n, "frozen"_n, "chainer"_n};

// A Savanna chain with four finalizers on the producing node; everything classic
struct old_chain {
   static constexpr size_t              num_finalizers = 4;
   validating_tester                    c{flat_set<account_name>{}, nullptr, setup_policy::full_except_do_not_transition_to_savanna};
   finalizer_keys<validating_tester>    fin_keys{c, num_finalizers, num_finalizers};
   std::map<name, private_key_type>     account_keys; // post-quantum
   std::vector<private_key_type>        eosio_signers;
   std::vector<std::string>             pq_privs;
   std::vector<pq_fin_public_key>       pq_pubs;

   old_chain() {
      fin_keys.set_node_finalizers(0, num_finalizers);
      fin_keys.set_finalizer_policy(0);
      fin_keys.transition_to_savanna();
      c.create_accounts(accounts);
      c.produce_block();
      c.set_code("chainer"_n, host_wast);
      c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                    fc::mutable_variant_object()("account", "chainer"_n)("is_priv", 1));
      c.produce_block();
      eosio_signers = {c.get_private_key(config::system_account_name, "active")};
      for( const auto& a : accounts ) account_keys.emplace(a, new_key<pq::fndsa512_private_key>());
      for( size_t i = 0; i < num_finalizers; ++i ) {
         pq_privs.push_back(new_key<pq::mldsa44_private_key>().to_string({}));
         pq_pubs.push_back(pq_fin_private_key{pq_privs.back()}.get_public_key());
      }
   }

   transaction_trace_ptr run_host(char op, const bytes& data) { return push(c, {host(op, data)}, {account_keys.at("chainer"_n)}); }
   transaction_trace_ptr activate(bpf f) { return push(c, {activate_act(c, f)}, eosio_signers); }

   bytes policy(bool with_pq) const {
      bytes out;
      append(out, uint64_t{3});
      append(out, fc::unsigned_int(num_finalizers));
      for( size_t i = 0; i < num_finalizers; ++i ) {
         append(out, std::string("finalizer ") + std::to_string(i));
         append(out, uint64_t{1});
         const auto& a = fin_keys.pubkeys.at(i).affine_non_montgomery_le();
         append(out, std::vector<uint8_t>(a.begin(), a.end()));
         if( with_pq ) {
            append(out, pq_pubs[i].type);
            append(out, std::vector<uint8_t>(pq_pubs[i].data.begin(), pq_pubs[i].data.end()));
         }
      }
      return out;
   }

   private_key_type new_block_key() {
      const auto k = new_key<pq::fndsa512_private_key>();
      c.block_signing_private_keys.emplace(k.get_public_key(), k);
      return k;
   }

   void produce_until_active(const std::vector<producer_authority>& prods) {
      for( int i = 0; i < 1000 && c.control->active_producers().producers != prods; ++i ) c.produce_block();
      BOOST_REQUIRE(c.control->active_producers().producers == prods);
      c.produce_block();
   }

   void pq_producers() {
      const std::vector<producer_authority> prods = {producer_with("alice"_n, {new_block_key().get_public_key()}),
                                                     producer_with("bob"_n, {new_block_key().get_public_key()})};
      run_host(2, fc::raw::pack(prods));
      produce_until_active(prods);
   }

   void pq_finality() {
      std::multimap<std::string, std::string> m;
      for( size_t i = 0; i < num_finalizers; ++i ) m.emplace(fin_keys.pubkeys.at(i).to_string(), pq_privs.at(i));
      c.control->set_node_finalizer_pq_keys(m);
      run_host(1, policy(true));
      auto active = [&] { return c.control->head_active_finalizer_policy()->requires_pq(); };
      for( int i = 0; i < 60 && !active(); ++i ) c.produce_block();
      BOOST_REQUIRE(active());
   }

   // as on EOS, the system account is run by the producers' accounts: two of alice, bob and carol
   void producers_run_eosio() {
      authority a;
      a.threshold = 2;
      for( const auto& n : {"alice"_n, "bob"_n, "carol"_n} ) a.accounts.push_back({{n, config::active_name}, 1});
      push(c, {updateauth_act(config::system_account_name, config::active_name, a)}, {c.get_private_key(config::system_account_name, "active")});
   }

   void check_lib_moves(uint32_t n = 12) {
      const auto before = c.lib_block->block_num();
      for( uint32_t i = 0; i < n; ++i ) c.produce_block();
      BOOST_CHECK_GE(c.lib_block->block_num(), before + n - 3);
   }
};

auto says(const std::string& s) {
   return [s](const fc::exception& e) {
      const bool ok = e.to_detail_string().find(s) != std::string::npos;
      if( !ok ) BOOST_TEST_MESSAGE("expected \"" << s << "\", got " << e.to_detail_string().substr(0, 600));
      return ok;
   };
}

// everything moved and stage 2 active, except the accounts frozen (K1 only) and dave (1 of K1 and FN-DSA-512)
struct pq_only_chain : old_chain {
   pq_only_chain() {
      for( const auto& n : {"alice"_n, "bob"_n, "carol"_n, "erin"_n, "chainer"_n} ) move_account(c, n, account_keys.at(n));
      push(c, {updateauth_act("dave"_n, config::active_name,
                              any_of({c.get_public_key("dave"_n, "active"), account_keys.at("dave"_n).get_public_key()}))},
           {c.get_private_key("dave"_n, "owner")});
      c.produce_block();
      pq_producers();
      pq_finality();
      producers_run_eosio();
      eosio_signers = {account_keys.at("alice"_n), account_keys.at("bob"_n)};
      activate(stage_1);
      c.produce_block();
      activate(stage_2);
      c.produce_block();
      BOOST_REQUIRE(c.control->is_builtin_activated(stage_2));
   }
};

} // namespace

BOOST_AUTO_TEST_SUITE(pq_only_tests)

BOOST_AUTO_TEST_CASE(feature_specs) { try {
   tester c(setup_policy::none);
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto& pfs = pfm.get_protocol_feature_set();
   auto deps = [&](bpf f) { return pfs.get_protocol_feature(digest_of(c, f)).dependencies; };
   BOOST_TEST_MESSAGE("DISABLE_CLASSIC_KEYS_STAGE_1 feature digest " << digest_of(c, stage_1).str());
   BOOST_TEST_MESSAGE("DISABLE_CLASSIC_KEYS_STAGE_2 feature digest " << digest_of(c, stage_2).str());
   BOOST_CHECK(deps(stage_1) == (flat_set<digest_type>{digest_of(c, bpf::pq_keys)}));
   BOOST_CHECK(deps(stage_2) == (flat_set<digest_type>{digest_of(c, stage_1), digest_of(c, bpf::pq_block_signing_keys),
                                                       digest_of(c, bpf::pq_finalizer_keys)}));
   // a test chain with "all features" keeps its K1 keys
   tester all;
   BOOST_CHECK(all.control->is_builtin_activated(bpf::pq_finalizer_keys));
   BOOST_CHECK(!all.control->is_builtin_activated(stage_1));
} FC_LOG_AND_RETHROW() }

// Stage 1: no classic key in a new authority, also not next to a post-quantum key; accounts that have one go on as before
// and can move at any time.
BOOST_AUTO_TEST_CASE_TEMPLATE(stage_1_new_authorities, T, validating_testers) { try {
   T c;
   c.create_accounts({"old"_n, "other"_n});
   c.produce_block();
   const auto eosio_key = c.get_private_key(config::system_account_name, "active");
   const auto old_owner = c.get_private_key("old"_n, "owner"), old_active = c.get_private_key("old"_n, "active");
   const auto k1 = new_key<fc::ecc::private_key_shim>().get_public_key(), r1 = new_key<fc::crypto::r1::private_key_shim>().get_public_key();
   const auto fndsa = new_key<pq::fndsa512_private_key>();

   push(c, {newaccount_act("before"_n, authority(k1))}, {eosio_key});
   c.preactivate_builtin_protocol_features({stage_1});
   push(c, {newaccount_act("sameblock"_n, authority(k1))}, {eosio_key}); // active from the next block on
   c.produce_block();

   BOOST_CHECK_EXCEPTION(push(c, {newaccount_act("newk"_n, authority(k1))}, {eosio_key}), disabled_key_type, says("only post-quantum keys"));
   BOOST_CHECK_EXCEPTION(push(c, {newaccount_act("newr"_n, authority(r1))}, {eosio_key}), disabled_key_type, says("only post-quantum keys"));
   for( const auto& a : {authority(k1), authority(r1), any_of({k1, fndsa.get_public_key()})} )
      BOOST_CHECK_EXCEPTION(push(c, {updateauth_act("old"_n, config::active_name, a)}, {old_owner}), disabled_key_type,
                            says("only post-quantum keys"));
   // an authority without keys
   authority by_other;
   by_other.threshold = 1;
   by_other.accounts.push_back({{"other"_n, config::active_name}, 1});
   push(c, {updateauth_act("old"_n, "team"_n, by_other)}, {old_owner});
   push(c, {newaccount_act("newpq"_n, authority(fndsa.get_public_key()))}, {eosio_key});
   push(c, {ping(c, "newpq"_n)}, {fndsa});

   push(c, {ping(c, "old"_n)}, {old_active});
   c.produce_block();
   push(c, {updateauth_act("old"_n, config::active_name, authority(fndsa.get_public_key()))}, {old_owner});
   push(c, {ping(c, "old"_n)}, {fndsa});
   BOOST_CHECK_THROW(push(c, {ping(c, "old"_n)}, {old_active}), unsatisfied_authorization);
   c.produce_block();
   BOOST_REQUIRE_EQUAL(c.validate(), true);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE(stage_2_needs_savanna) { try {
   legacy_tester c;
   c.preactivate_builtin_protocol_features({stage_1});
   c.produce_block();
   BOOST_CHECK_EXCEPTION(push(c, {activate_act(c, stage_2)}, {c.get_private_key(config::system_account_name, "active")}),
                         protocol_feature_exception, says("needs Savanna consensus"));
} FC_LOG_AND_RETHROW() }

// Stage 2 is refused until block keys, finality and the system account are all post-quantum, and nobody can bring a
// classic key back between the pre-activation and the activation.
BOOST_AUTO_TEST_CASE(stage_2_refused_until_ready) { try {
   old_chain n;
   auto& c = n.c;
   auto too_early = [&](const std::string& why) {
      BOOST_CHECK_EXCEPTION(n.activate(stage_2), protocol_feature_exception, says(why));
      c.produce_block();
      BOOST_REQUIRE(!c.control->is_builtin_activated(stage_2));
   };
   too_early("not all dependencies");
   n.activate(stage_1);
   c.produce_block();

   move_account(c, "chainer"_n, n.account_keys.at("chainer"_n));
   too_early("producer eosio in the active schedule");

   // one of bob's two keys is K1; the blocks in between have the old or the new schedule in every stage
   const auto k1 = c.get_public_key("bob"_n, "active");
   const auto alice = producer_with("alice"_n, {n.new_block_key().get_public_key()});
   const std::vector<producer_authority> mixed = {alice, producer_with("bob"_n, {k1, n.new_block_key().get_public_key()})};
   n.run_host(2, fc::raw::pack(mixed));
   n.produce_until_active(mixed);
   too_early("producer bob in the active schedule");

   const std::vector<producer_authority> all_pq = {alice, producer_with("bob"_n, {n.new_block_key().get_public_key()})};
   n.run_host(2, fc::raw::pack(all_pq));
   c.produce_block();
   for( int i = 0; i < 1000 && c.control->active_producers().producers != all_pq; ++i ) {
      BOOST_CHECK_EXCEPTION(n.activate(stage_2), protocol_feature_exception, says("needs post-quantum block signing keys: producer bob"));
      c.produce_block();
   }
   c.produce_block();
   too_early("the active finalizer policy names none");

   n.pq_finality();
   too_early("\"actor\":\"eosio\"");

   // two of alice, bob and carol: one with a post-quantum key is not enough, two are
   n.producers_run_eosio();
   n.eosio_signers = {c.get_private_key("alice"_n, "active"), c.get_private_key("bob"_n, "active")};
   too_early("\"actor\":\"eosio\"");
   move_account(c, "alice"_n, n.account_keys.at("alice"_n));
   n.eosio_signers[0] = n.account_keys.at("alice"_n);
   too_early("\"actor\":\"eosio\"");
   move_account(c, "bob"_n, n.account_keys.at("bob"_n));
   n.eosio_signers[1] = n.account_keys.at("bob"_n);
   c.produce_block();

   // a classic key or a BLS-only policy next to the activation
   const std::vector<private_key_type> signers = {n.eosio_signers[0], n.eosio_signers[1], n.account_keys.at("chainer"_n)};
   const auto old_prods = host(2, fc::raw::pack(mixed)), old_policy = host(0, n.policy(false));
   BOOST_CHECK_EXCEPTION(push(c, {old_prods, activate_act(c, stage_2)}, signers), protocol_feature_exception, says("in the proposed schedule"));
   BOOST_CHECK_EXCEPTION(push(c, {old_policy, activate_act(c, stage_2)}, signers), protocol_feature_exception, says("the proposed finalizer policy"));
   BOOST_CHECK_EXCEPTION(push(c, {activate_act(c, stage_2), old_prods}, signers), wasm_execution_error, says("includes a classic key"));
   BOOST_CHECK_EXCEPTION(push(c, {activate_act(c, stage_2), old_policy}, signers), wasm_execution_error, says("must name post-quantum keys"));
   c.produce_block();

   n.activate(stage_2);
   BOOST_CHECK_EXCEPTION(n.run_host(2, fc::raw::pack(mixed)), wasm_execution_error, says("includes a classic key"));
   BOOST_CHECK_EXCEPTION(n.run_host(0, n.policy(false)), wasm_execution_error, says("must name post-quantum keys"));
   const auto carol_k1 = c.get_private_key("carol"_n, "active");
   push(c, {ping(c, "carol"_n)}, {carol_k1}); // signatures count until the block ends
   c.produce_block();
   BOOST_REQUIRE(c.control->is_builtin_activated(stage_2));
   BOOST_CHECK_THROW(push(c, {ping(c, "carol"_n)}, {carol_k1}), disabled_signature_type);
   n.check_lib_moves();
   BOOST_REQUIRE_EQUAL(c.validate(), true);
} FC_LOG_AND_RETHROW() }

// A proposal made by an earlier transaction of the same block counts as well.
BOOST_AUTO_TEST_CASE(stage_2_same_block_proposals) { try {
   old_chain n;
   auto& c = n.c;
   move_account(c, "chainer"_n, n.account_keys.at("chainer"_n));
   const auto eosio_pq = new_key<pq::fndsa512_private_key>();
   move_account(c, config::system_account_name, eosio_pq);
   n.eosio_signers = {eosio_pq};
   n.pq_producers();
   n.pq_finality();
   n.activate(stage_1);
   c.produce_block();
   const auto k1 = producer_with("bob"_n, {c.get_public_key("bob"_n, "active")});
   n.run_host(2, fc::raw::pack(std::vector<producer_authority>{k1}));
   BOOST_CHECK_EXCEPTION(n.activate(stage_2), protocol_feature_exception, says("producer bob in the proposed schedule"));
} FC_LOG_AND_RETHROW() }

// Stage 2 active: classic signatures sign nothing, post-quantum ones everything.
BOOST_AUTO_TEST_CASE(stage_2_signatures) { try {
   pq_only_chain n;
   auto& c = n.c;
   const auto dave_k1 = c.get_private_key("dave"_n, "active"), frozen_k1 = c.get_private_key("frozen"_n, "active");
   const auto dave_pq = n.account_keys.at("dave"_n), erin_pq = n.account_keys.at("erin"_n);

   push(c, {ping(c, "erin"_n)}, {erin_pq});
   BOOST_CHECK_EXCEPTION(push(c, {ping(c, "frozen"_n)}, {frozen_k1}), disabled_signature_type, says("only signatures of post-quantum keys"));
   BOOST_CHECK_THROW(push(c, {updateauth_act("frozen"_n, config::active_name, authority(erin_pq.get_public_key()))},
                          {c.get_private_key("frozen"_n, "owner")}), disabled_signature_type);
   // an account with 1 of {K1, FN-DSA-512}: only the second still signs
   BOOST_CHECK_THROW(push(c, {ping(c, "dave"_n)}, {dave_k1}), disabled_signature_type);
   BOOST_CHECK_THROW(push(c, {ping(c, "dave"_n)}, {dave_k1, dave_pq}), disabled_signature_type);
   push(c, {ping(c, "dave"_n)}, {dave_pq});

   // what a wallet is told to sign with
   transaction trx;
   trx.actions = {ping(c, "dave"_n)};
   const auto& am = c.control->get_authorization_manager();
   const flat_set<public_key_type> both = {dave_k1.get_public_key(), dave_pq.get_public_key()};
   BOOST_CHECK(am.get_required_keys(trx, both) == (flat_set<public_key_type>{dave_pq.get_public_key()}));
   BOOST_CHECK_THROW(am.get_required_keys(trx, {dave_k1.get_public_key()}), unsatisfied_authorization);

   // a contract that asks whether a key satisfies a permission
   auto ask = [&](name who, const private_key_type& k) {
      bytes data;
      append(data, who);
      append(data, config::active_name);
      append(data, flat_set<public_key_type>{k.get_public_key()});
      return n.run_host(4, data);
   };
   ask("dave"_n, dave_pq);
   BOOST_CHECK_EXCEPTION(ask("dave"_n, dave_k1), eosio_assert_message_exception, says("not satisfied"));
   BOOST_CHECK_EXCEPTION(ask("frozen"_n, frozen_k1), eosio_assert_message_exception, says("not satisfied"));

   // a privileged contract can give a frozen account a post-quantum key
   const auto rescued = new_key<pq::mldsa44_private_key>();
   n.run_host(3, fc::raw::pack(updateauth_act("frozen"_n, config::active_name, authority(rescued.get_public_key()))));
   push(c, {ping(c, "frozen"_n)}, {rescued});

   n.check_lib_moves();
   // producer changes go on among post-quantum keys
   n.pq_producers();
   n.check_lib_moves();
   BOOST_REQUIRE_EQUAL(c.validate(), true);
} FC_LOG_AND_RETHROW() }

// Before the activation a contract's question about a K1 key is answered with yes; a node that replays the chain accepts
// the K1 signatures made before the activation, and one that starts from a snapshot refuses new ones.
BOOST_AUTO_TEST_CASE(stage_2_replay_and_snapshot) { try {
   pq_only_chain n;
   auto& c = n.c;
   c.produce_blocks(4);

   tester replay(setup_policy::none);
   for( uint32_t i = replay.control->head().block_num() + 1; i <= c.control->head().block_num(); ++i )
      replay.push_block(c.control->fetch_block_by_number(i));
   BOOST_CHECK(replay.control->head().id() == c.control->head().id());

   c.control->abort_block();
   auto writer = buffered_snapshot_suite::get_writer();
   c.control->write_snapshot(writer);
   auto snapshot = buffered_snapshot_suite::finalize(writer);
   snapshotted_tester s(c.get_config(), buffered_snapshot_suite::get_reader(snapshot), 1);
   BOOST_CHECK(s.control->is_builtin_activated(stage_2));
   const auto k1 = c.get_private_key("frozen"_n, "active");
   const auto b = c.produce_block();
   s.push_block(b);
   BOOST_CHECK(s.control->head().id() == b->calculate_id());
   BOOST_CHECK_THROW(push(s, {ping(s, "frozen"_n)}, {k1}), disabled_signature_type);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
