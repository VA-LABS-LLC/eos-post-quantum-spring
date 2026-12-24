// Moving existing accounts from K1 keys to post-quantum keys (PQ_KEYS, PQ_FNDSA_PRESTANDARD).
//
// Every account on a chain today holds K1 keys, and those public keys are on chain. These tests take accounts of the
// shapes found on a live chain (a plain account, a multisig account whose members move one by one, a contract
// account, an account with a permission linked to one action) and move them to post-quantum keys with nothing but
// updateauth, the way a wallet would: what keeps working, what stops working, and what the move costs in RAM, NET and
// block size. Each test runs on a validating tester, so a second node checks every block, under legacy consensus and
// under Savanna.

#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/permission_object.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/chain/resource_limits.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/elliptic_pq.hpp>
#include <fc/io/json.hpp>

#include <boost/test/unit_test.hpp>

#include <contracts.hpp>
#include <snapshot_suites.hpp>
#include <snapshot_tester.hpp>
#include <test_contracts.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

using namespace eosio::chain;
using namespace eosio::testing;
using mvo = fc::mutable_variant_object;

namespace {

namespace pq = fc::crypto::pq;

template<typename Shim>
private_key_type new_key() { return private_key_type::generate<Shim>(); }

// push_transaction takes a non-const reference
template<typename T>
transaction_trace_ptr push(T& c, signed_transaction trx) { return c.push_transaction(trx); }

template<typename T>
signed_transaction make_trx(T& c, vector<action> acts, const vector<private_key_type>& signers, uint32_t expiration = 30) {
   signed_transaction trx;
   trx.actions = std::move(acts);
   c.set_transaction_headers(trx, expiration);
   for( const auto& k : signers ) trx.sign(k, c.get_chain_id());
   return trx;
}

// a different memo each time, so that two transfers alike in the same block are not the same transaction
std::string next_memo() {
   static uint64_t n = 0;
   return "m" + std::to_string(++n);
}

template<typename T>
action transfer_act(T& c, name from, name to, const std::string& qty, name perm = config::active_name,
                    const std::string& memo = next_memo()) {
   return c.get_action("eosio.token"_n, "transfer"_n, {{from, perm}},
                       mvo()("from", from)("to", to)("quantity", qty)("memo", memo));
}

action updateauth_act(name acct, name declared, name perm, name parent, const authority& a) {
   return action(vector<permission_level>{{acct, declared}},
                 updateauth{.account = acct, .permission = perm, .parent = parent, .auth = a});
}

action linkauth_act(name acct, name code, name type, name requirement) {
   linkauth l;
   l.account     = acct;
   l.code        = code;
   l.type        = type;
   l.requirement = requirement;
   return action(vector<permission_level>{{acct, config::active_name}}, l);
}

// the usual way to move: one transaction signed with the old owner key replaces active, then owner
action move_active(name acct, const authority& a) {
   return updateauth_act(acct, config::owner_name, config::active_name, config::owner_name, a);
}
action move_owner(name acct, const authority& a) {
   return updateauth_act(acct, config::owner_name, config::owner_name, name(), a);
}

bytes packed_abi(const std::string& json) { return fc::raw::pack(fc::json::from_string(json).as<abi_def>()); }

template<typename T>
authority stored(T& c, name acct, name perm) {
   return c.control->get_authorization_manager().get_permission({acct, perm}).auth.to_authority();
}

template<typename T>
int64_t ram_of(T& c, name acct) { return c.control->get_resource_limits_manager().get_account_ram_usage(acct); }

template<typename T>
asset balance(T& c, name acct) { return c.get_currency_balance("eosio.token"_n, symbol(4, "EOS"), acct); }

template<typename T>
size_t head_block_bytes(T& c) { return fc::raw::pack_size(*c.control->head().block()); }

// eosio.token with 1,000,000,000.0000 EOS held by eosio.token, and a privileged eosio.msig
template<typename T>
void setup_contracts(T& c) {
   c.create_accounts({"eosio.msig"_n, "eosio.token"_n});
   c.produce_block();
   c.push_action(config::system_account_name, "setpriv"_n, config::system_account_name,
                 mvo()("account", "eosio.msig")("is_priv", 1));
   c.set_code("eosio.token"_n, test_contracts::eosio_token_wasm());
   c.set_abi("eosio.token"_n, test_contracts::eosio_token_abi());
   c.set_code("eosio.msig"_n, test_contracts::eosio_msig_wasm());
   c.set_abi("eosio.msig"_n, test_contracts::eosio_msig_abi());
   c.produce_block();
   c.push_action("eosio.token"_n, "create"_n, "eosio.token"_n,
                 mvo()("issuer", "eosio.token")("maximum_supply", "1000000000.0000 EOS"));
   c.push_action("eosio.token"_n, "issue"_n, "eosio.token"_n,
                 mvo()("to", "eosio.token")("quantity", "1000000000.0000 EOS")("memo", ""));
   c.produce_block();
}

// accounts as a wallet makes them: owner and active one K1 key each, no eosio.code entry; 50 per block, so a
// block stays within its CPU limit
template<typename T>
void create_plain(T& c, const vector<name>& accts) {
   for( size_t i = 0; i < accts.size(); ++i ) {
      c.create_account(accts[i], config::system_account_name, false, false);
      if( i % 50 == 49 ) c.produce_block();
   }
   c.produce_block();
}

template<typename T>
void fund(T& c, const vector<name>& accts, const std::string& qty) {
   for( size_t i = 0; i < accts.size(); i += 50 ) {
      vector<action> acts;
      for( size_t j = i; j < std::min(accts.size(), i + 50); ++j )
         acts.push_back(transfer_act(c, "eosio.token"_n, accts[j], qty));
      push(c, make_trx(c, std::move(acts), {c.get_private_key("eosio.token"_n, "active")}));
      c.produce_block();
   }
}

// the default K1 keys the tester gave an account at creation
template<typename T>
private_key_type old_owner(T& c, name acct) { return c.get_private_key(acct, "owner"); }
template<typename T>
private_key_type old_active(T& c, name acct) { return c.get_private_key(acct, "active"); }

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
}

template<typename T>
void activate_pq_features(T& c) {
   const auto& pfm = c.control->get_protocol_feature_manager();
   for( auto f : {builtin_protocol_feature_t::pq_keys, builtin_protocol_feature_t::pq_fndsa_prestandard} ) {
      const auto& d = pfm.get_builtin_digest(f);
      BOOST_REQUIRE(d);
      c.preactivate_protocol_features({*d});
      c.produce_block();
   }
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard));
}

template<typename T>
const char* mode_of(T& c) { return c.control->head_block_state_legacy() ? "legacy" : "Savanna"; }

} // namespace

BOOST_AUTO_TEST_SUITE(pq_migration_tests)

// Accounts made and used with K1 keys before the features are active keep working unchanged when they are
// activated; an account cannot move to a post-quantum key before then, and can right after.
BOOST_AUTO_TEST_CASE(accounts_from_before_activation) { try {
   legacy_validating_tester c({}, nullptr, setup_policy::preactivate_feature_and_new_bios);
   activate_all_but_pq(c);
   setup_contracts(c);
   c.create_accounts({"veteran"_n, "neighbour"_n});
   c.produce_block();
   fund(c, {"veteran"_n, "neighbour"_n}, "100.0000 EOS");
   push(c, make_trx(c, {transfer_act(c, "veteran"_n, "neighbour"_n, "1.0000 EOS")}, {old_active(c, "veteran"_n)}));
   c.produce_block();

   const auto fn = new_key<pq::fndsa512_private_key>();
   BOOST_CHECK_THROW(push(c, make_trx(c, {move_active("veteran"_n, authority(fn.get_public_key()))},
                                      {old_owner(c, "veteran"_n)})),
                     unactivated_key_type);

   activate_pq_features(c);

   // nothing changes for K1 accounts that do not move
   push(c, make_trx(c, {transfer_act(c, "veteran"_n, "neighbour"_n, "1.0000 EOS")}, {old_active(c, "veteran"_n)}));
   push(c, make_trx(c, {transfer_act(c, "neighbour"_n, "veteran"_n, "1.0000 EOS")}, {old_active(c, "neighbour"_n)}));
   c.produce_block();

   // and one moves
   push(c, make_trx(c, {move_active("veteran"_n, authority(fn.get_public_key()))}, {old_owner(c, "veteran"_n)}));
   c.produce_block();
   push(c, make_trx(c, {transfer_act(c, "veteran"_n, "neighbour"_n, "1.0000 EOS")}, {fn}));
   c.produce_block();
   BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, "veteran"_n, "neighbour"_n, "1.0000 EOS")},
                                      {old_active(c, "veteran"_n)})),
                     unsatisfied_authorization);
   BOOST_CHECK_EQUAL(balance(c, "veteran"_n), asset::from_string("98.0000 EOS"));
} FC_LOG_AND_RETHROW() }

// A plain account moves active, then owner, to FN-DSA-512 keys. Afterwards neither old K1 key does anything, the
// new keys do the work of their permissions, and the account's RAM does not grow.
BOOST_AUTO_TEST_CASE_TEMPLATE(plain_account, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   const name acct = "plainuser"_n;
   create_plain(c, {acct, "shop"_n});
   fund(c, {acct}, "100.0000 EOS");
   const auto ram_before = ram_of(c, acct);

   const auto new_owner  = new_key<pq::fndsa512_private_key>();
   const auto new_active = new_key<pq::fndsa512_private_key>();
   push(c, make_trx(c, {move_active(acct, authority(new_active.get_public_key())),
                        move_owner(acct, authority(new_owner.get_public_key()))},
                    {old_owner(c, acct)}));
   c.produce_block();
   BOOST_CHECK(stored(c, acct, config::active_name) == authority(new_active.get_public_key()));
   BOOST_CHECK(stored(c, acct, config::owner_name) == authority(new_owner.get_public_key()));
   const auto ram_after = ram_of(c, acct);
   BOOST_TEST_MESSAGE(mode_of(c) << ": " << acct << " RAM " << ram_before << " B with K1 keys, " << ram_after
                      << " B after the move");
   BOOST_CHECK_LE(ram_after, ram_before);

   // the new active key spends; the old ones do not, whichever permission they claim
   push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "5.0000 EOS")}, {new_active}));
   c.produce_block();
   BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "5.0000 EOS")}, {old_active(c, acct)})),
                     unsatisfied_authorization);
   BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "5.0000 EOS", config::owner_name)},
                                      {old_owner(c, acct)})),
                     unsatisfied_authorization);
   // the old owner key cannot take the account back
   BOOST_CHECK_THROW(push(c, make_trx(c, {move_owner(acct, authority(old_owner(c, acct).get_public_key()))},
                                      {old_owner(c, acct)})),
                     unsatisfied_authorization);
   // a wallet that still adds the old key's signature is refused: the chain rejects signatures it does not need
   BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "5.0000 EOS")},
                                      {new_active, old_active(c, acct)})),
                     tx_irrelevant_sig);

   // the new owner key replaces a lost active key
   const auto replacement = new_key<pq::fndsa512_private_key>();
   push(c, make_trx(c, {move_active(acct, authority(replacement.get_public_key()))}, {new_owner}));
   c.produce_block();
   push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "5.0000 EOS")}, {replacement}));
   c.produce_block();
   BOOST_CHECK_EQUAL(balance(c, acct), asset::from_string("90.0000 EOS"));
} FC_LOG_AND_RETHROW() }

// A gentler move for wallets that cannot all switch on the same day: first either key works (1 of 2), then both
// are needed (2 of 2: the account is safe from a forger who has only one), then the post-quantum key alone.
BOOST_AUTO_TEST_CASE_TEMPLATE(overlap_period, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   const name acct = "overlap"_n;
   c.create_accounts({acct, "shop"_n});
   c.produce_block();
   fund(c, {acct}, "100.0000 EOS");
   const auto k1 = old_active(c, acct);
   const auto fn = new_key<pq::fndsa512_private_key>();
   auto both = [&](uint32_t threshold) {
      std::vector<key_weight> keys{{k1.get_public_key(), 1}, {fn.get_public_key(), 1}};
      std::sort(keys.begin(), keys.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
      return authority(threshold, keys);
   };
   auto spend = [&](const vector<private_key_type>& keys) {
      return push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "1.0000 EOS")}, keys));
   };

   // 1 of 2: old and new wallets both work
   push(c, make_trx(c, {move_active(acct, both(1))}, {old_owner(c, acct)}));
   c.produce_block();
   spend({k1});
   spend({fn});
   c.produce_block();

   // 2 of 2: one key alone is not enough
   push(c, make_trx(c, {move_active(acct, both(2))}, {old_owner(c, acct)}));
   c.produce_block();
   BOOST_CHECK_THROW(spend({k1}), unsatisfied_authorization);
   BOOST_CHECK_THROW(spend({fn}), unsatisfied_authorization);
   spend({k1, fn});
   c.produce_block();

   // post-quantum key alone; owner moves too, in the same transaction, signed by the old owner key for the last time
   const auto fn_owner = new_key<pq::fndsa1024_private_key>();
   push(c, make_trx(c, {move_active(acct, authority(fn.get_public_key())), move_owner(acct, authority(fn_owner.get_public_key()))},
                    {old_owner(c, acct)}));
   c.produce_block();
   BOOST_CHECK_THROW(spend({k1}), unsatisfied_authorization);
   BOOST_CHECK_THROW(spend({k1, fn}), tx_irrelevant_sig);
   spend({fn});
   c.produce_block();
   BOOST_CHECK_EQUAL(balance(c, acct), asset::from_string("96.0000 EOS"));
} FC_LOG_AND_RETHROW() }

// A team account whose active is 2 of 3 member accounts. Members move to post-quantum keys one at a time (one
// FN-DSA-512, one ML-DSA-65, one stays K1); proposals through eosio.msig keep working with a mix of keys. The
// team account's own owner key and the eosio.msig contract account's keys move too; eosio.msig still executes
// proposals, and its ABI is set again with its new key.
BOOST_AUTO_TEST_CASE_TEMPLATE(multisig_and_contract_accounts, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   const name team = "team"_n, ma = "membera"_n, mb = "memberb"_n, mc = "memberc"_n;
   c.create_accounts({team, ma, mb, mc});
   c.produce_block();
   fund(c, {team}, "1000.0000 EOS");

   // team@active: 2 of membera, memberb, memberc (each @active)
   authority team_active(2, {}, {{{ma, config::active_name}, 1}, {{mb, config::active_name}, 1}, {{mc, config::active_name}, 1}});
   push(c, make_trx(c, {move_active(team, team_active)}, {old_owner(c, team)}));
   c.produce_block();

   // members move: a to FN-DSA-512, b to ML-DSA-65; c keeps K1. The team owner moves to FN-DSA-1024.
   const auto ka = new_key<pq::fndsa512_private_key>();
   const auto kb = new_key<pq::mldsa65_private_key>();
   const auto kc = old_active(c, mc);
   const auto team_owner = new_key<pq::fndsa1024_private_key>();
   push(c, make_trx(c, {move_active(ma, authority(ka.get_public_key()))}, {old_owner(c, ma)}));
   push(c, make_trx(c, {move_active(mb, authority(kb.get_public_key()))}, {old_owner(c, mb)}));
   push(c, make_trx(c, {move_owner(team, authority(team_owner.get_public_key()))}, {old_owner(c, team)}));
   c.produce_block();

   // eosio.msig (a contract account) moves; its active keeps eosio.msig@eosio.code
   const auto msig_key = new_key<pq::fndsa512_private_key>();
   authority msig_active(1, {{msig_key.get_public_key(), 1}}, {{{"eosio.msig"_n, config::eosio_code_name}, 1}});
   push(c, make_trx(c, {move_active("eosio.msig"_n, msig_active), move_owner("eosio.msig"_n, authority(msig_key.get_public_key()))},
                    {old_owner(c, "eosio.msig"_n)}));
   c.produce_block();

   auto proposal = [&](const std::string& qty) {
      transaction trx;
      trx.actions.push_back(transfer_act(c, team, mc, qty));
      c.set_transaction_headers(trx, 600);
      return trx;
   };
   const vector<permission_level> requested{{ma, config::active_name}, {mb, config::active_name}, {mc, config::active_name}};
   auto propose = [&](name pname, const std::string& qty) {
      push(c, make_trx(c, {c.get_action("eosio.msig"_n, "propose"_n, {{ma, config::active_name}},
                                        mvo()("proposer", ma)("proposal_name", pname)("requested", requested)("trx", proposal(qty)))},
                       {ka}));
   };
   auto approve = [&](name pname, name member, const private_key_type& k) {
      push(c, make_trx(c, {c.get_action("eosio.msig"_n, "approve"_n, {{member, config::active_name}},
                                        mvo()("proposer", ma)("proposal_name", pname)("level", permission_level{member, config::active_name}))},
                       {k}));
   };
   auto exec = [&](name pname, name executer, const private_key_type& k) {
      return push(c, make_trx(c, {c.get_action("eosio.msig"_n, "exec"_n, {{executer, config::active_name}},
                                               mvo()("proposer", ma)("proposal_name", pname)("executer", executer))},
                              {k}));
   };

   // FN-DSA member + K1 member approve: executes
   propose("payone"_n, "10.0000 EOS");
   approve("payone"_n, ma, ka);
   approve("payone"_n, mc, kc);
   c.produce_block();
   exec("payone"_n, mb, kb);
   c.produce_block();
   BOOST_CHECK_EQUAL(balance(c, mc), asset::from_string("10.0000 EOS"));

   // FN-DSA member + ML-DSA member approve: executes
   propose("paytwo"_n, "20.0000 EOS");
   approve("paytwo"_n, ma, ka);
   approve("paytwo"_n, mb, kb);
   c.produce_block();
   exec("paytwo"_n, mc, kc);
   c.produce_block();
   BOOST_CHECK_EQUAL(balance(c, mc), asset::from_string("30.0000 EOS"));

   // one approval is not enough
   propose("paythree"_n, "30.0000 EOS");
   approve("paythree"_n, ma, ka);
   c.produce_block();
   BOOST_CHECK_THROW(exec("paythree"_n, ma, ka), eosio_assert_message_exception);

   // a member's old K1 key no longer approves
   BOOST_CHECK_THROW(approve("paythree"_n, mb, old_active(c, mb)), unsatisfied_authorization);

   // the team's owner key, now FN-DSA-1024, can still change the team's active
   push(c, make_trx(c, {move_active(team, authority(new_key<pq::fndsa512_private_key>().get_public_key()))}, {team_owner}));
   c.produce_block();

   // eosio.msig's new key deploys to it
   push(c, make_trx(c, {action(vector<permission_level>{{"eosio.msig"_n, config::active_name}},
                               setabi{.account = "eosio.msig"_n, .abi = packed_abi(test_contracts::eosio_msig_abi())})},
                    {msig_key}));
   c.produce_block();
   BOOST_CHECK_THROW(push(c, make_trx(c, {action(vector<permission_level>{{"eosio.msig"_n, config::active_name}},
                                                 setabi{.account = "eosio.msig"_n, .abi = packed_abi(test_contracts::eosio_msig_abi())})},
                                      {old_active(c, "eosio.msig"_n)})),
                     unsatisfied_authorization);
   BOOST_TEST_MESSAGE(mode_of(c) << ": multisig with FN-DSA, ML-DSA and K1 members, contract account moved");
} FC_LOG_AND_RETHROW() }

// An account whose custom permission "trade" is linked to eosio.token::transfer moves only that permission; active
// stays K1. The linked action then needs the new key, and the old trade key is out.
BOOST_AUTO_TEST_CASE_TEMPLATE(linked_permission, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   const name acct = "trader"_n;
   c.create_accounts({acct, "shop"_n});
   c.produce_block();
   fund(c, {acct}, "100.0000 EOS");
   const auto old_trade = new_key<fc::ecc::private_key_shim>();
   push(c, make_trx(c, {updateauth_act(acct, config::active_name, "trade"_n, config::active_name, authority(old_trade.get_public_key())),
                        linkauth_act(acct, "eosio.token"_n, "transfer"_n, "trade"_n)},
                    {old_active(c, acct)}));
   c.produce_block();
   push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "1.0000 EOS", "trade"_n)}, {old_trade}));
   c.produce_block();

   const auto new_trade = new_key<pq::fndsa512_private_key>();
   push(c, make_trx(c, {updateauth_act(acct, config::active_name, "trade"_n, config::active_name, authority(new_trade.get_public_key()))},
                    {old_active(c, acct)}));
   c.produce_block();
   push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "1.0000 EOS", "trade"_n)}, {new_trade}));
   c.produce_block();
   BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "1.0000 EOS", "trade"_n)}, {old_trade})),
                     unsatisfied_authorization);
   // active, still K1, also covers the linked action
   push(c, make_trx(c, {transfer_act(c, acct, "shop"_n, "1.0000 EOS")}, {old_active(c, acct)}));
   c.produce_block();
   BOOST_CHECK_EQUAL(balance(c, acct), asset::from_string("97.0000 EOS"));
} FC_LOG_AND_RETHROW() }

// What a move costs for each key type: RAM of the account before and after, and the NET billed for one transfer
// signed with the new key (K1 to a new K1 key is the control).
BOOST_AUTO_TEST_CASE_TEMPLATE(cost_per_key_type, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   struct key_case { std::string label; name acct; private_key_type priv; };
   std::vector<key_case> cases{
      {"K1", "costkone"_n, new_key<fc::ecc::private_key_shim>()},
      {"FN-DSA-512", "costfnsmall"_n, new_key<pq::fndsa512_private_key>()},
      {"FN-DSA-1024", "costfnbig"_n, new_key<pq::fndsa1024_private_key>()},
      {"ML-DSA-44", "costmlsmall"_n, new_key<pq::mldsa44_private_key>()},
      {"ML-DSA-65", "costmldsa"_n, new_key<pq::mldsa65_private_key>()},
      {"ML-DSA-87", "costmlbig"_n, new_key<pq::mldsa87_private_key>()},
      {"SLH-DSA-SHA2-128s", "costslh"_n, new_key<pq::slhdsa128s_private_key>()},
   };
   vector<name> accts;
   for( const auto& k : cases ) accts.push_back(k.acct);
   create_plain(c, accts);
   create_plain(c, {"shop"_n});
   fund(c, accts, "100.0000 EOS");

   uint64_t k1_net = 0, prev_net = 0;
   for( const auto& k : cases ) {
      const auto before = ram_of(c, k.acct);
      push(c, make_trx(c, {move_active(k.acct, authority(k.priv.get_public_key())),
                           move_owner(k.acct, authority(k.priv.get_public_key()))},
                       {old_owner(c, k.acct)}));
      c.produce_block();
      const auto after = ram_of(c, k.acct);
      auto trace = push(c, make_trx(c, {transfer_act(c, k.acct, "shop"_n, "1.0000 EOS")}, {k.priv}));
      c.produce_block();
      const uint64_t net = trace->net_usage;
      BOOST_TEST_MESSAGE(mode_of(c) << ": " << k.label << ": account RAM " << before << " -> " << after
                         << " B; one transfer signed with it bills " << net << " B of NET and "
                         << trace->receipt->cpu_usage_us << " us of CPU");
      BOOST_CHECK_LE(after, before);
      if( k.label == "K1" ) k1_net = net;
      else BOOST_CHECK_GT(net, prev_net);   // the cases are in order of signature size
      prev_net = net;
      BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, k.acct, "shop"_n, "1.0000 EOS")}, {old_active(c, k.acct)})),
                        unsatisfied_authorization);
   }
   BOOST_CHECK_GT(k1_net, 0u);
} FC_LOG_AND_RETHROW() }

// The same for the candidate schemes (PQ_CANDIDATES, measurement only; the default setup activates it). Not in
// order of size, so only the measurements and the old key's refusal are checked.
BOOST_AUTO_TEST_CASE_TEMPLATE(cost_per_candidate_key_type, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   BOOST_REQUIRE(c.control->is_builtin_activated(builtin_protocol_feature_t::pq_candidates));
   struct key_case { std::string label; name acct; private_key_type priv; };
   std::vector<key_case> cases{
      {"MAYO-1", "costmayoone"_n, new_key<pq::mayo1_private_key>()},
      {"MAYO-2", "costmayotwo"_n, new_key<pq::mayo2_private_key>()},
   };
   vector<name> accts;
   for( const auto& k : cases ) accts.push_back(k.acct);
   create_plain(c, accts);
   create_plain(c, {"shop"_n});
   fund(c, accts, "100.0000 EOS");
   for( const auto& k : cases ) {
      const auto before = ram_of(c, k.acct);
      push(c, make_trx(c, {move_active(k.acct, authority(k.priv.get_public_key())),
                           move_owner(k.acct, authority(k.priv.get_public_key()))},
                       {old_owner(c, k.acct)}));
      c.produce_block();
      const auto after = ram_of(c, k.acct);
      const auto t0 = std::chrono::steady_clock::now();
      auto trace = push(c, make_trx(c, {transfer_act(c, k.acct, "shop"_n, "1.0000 EOS")}, {k.priv}));
      const auto ms = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
      c.produce_block();
      BOOST_TEST_MESSAGE(mode_of(c) << ": " << k.label << ": account RAM " << before << " -> " << after
                         << " B; one transfer signed with it bills " << trace->net_usage << " B of NET and "
                         << trace->receipt->cpu_usage_us << " us of CPU, "
                         << trace->elapsed.count() << " us elapsed, push " << ms << " us");
      BOOST_CHECK_LE(after, before);
      BOOST_CHECK_THROW(push(c, make_trx(c, {transfer_act(c, k.acct, "shop"_n, "1.0000 EOS")}, {old_active(c, k.acct)})),
                        unsatisfied_authorization);
   }
} FC_LOG_AND_RETHROW() }

// A rush: 100 accounts move in the same few blocks, then each spends with its new key. RAM does not grow; the
// blocks carrying the new signatures are larger.
BOOST_AUTO_TEST_CASE_TEMPLATE(many_accounts_at_once, T, validating_testers) { try {
   T c;
   setup_contracts(c);
   const std::string letters = "abcdefghijklmnopqrstuvwxyz";
   vector<name> accts;
   for( size_t i = 0; i < 100; ++i ) accts.push_back(name("mig" + std::string(1, letters[i / 26]) + letters[i % 26]));
   create_plain(c, accts);
   create_plain(c, {"shop"_n});
   fund(c, accts, "10.0000 EOS");

   // 50 K1-signed transfers in one block, for comparison
   for( size_t i = 0; i < 50; ++i )
      push(c, make_trx(c, {transfer_act(c, accts[i], "shop"_n, "0.0001 EOS")}, {old_active(c, accts[i])}));
   c.produce_block();
   const auto k1_block = head_block_bytes(c);

   // RAM is counted from here: a first transfer makes the sender pay for its own token balance row (eosio.token
   // moves the row's payer to its owner), which is not part of moving keys
   int64_t ram_before = 0, ram_after = 0;
   for( auto a : accts ) ram_before += ram_of(c, a);

   std::vector<private_key_type> keys;
   for( size_t i = 0; i < accts.size(); ++i ) {
      keys.push_back(new_key<pq::fndsa512_private_key>());
      push(c, make_trx(c, {move_active(accts[i], authority(keys[i].get_public_key())),
                           move_owner(accts[i], authority(keys[i].get_public_key()))},
                       {old_owner(c, accts[i])}));
      if( i % 50 == 49 ) c.produce_block();
   }
   c.produce_block();
   for( auto a : accts ) ram_after += ram_of(c, a);

   for( size_t i = 0; i < 50; ++i )
      push(c, make_trx(c, {transfer_act(c, accts[i], "shop"_n, "0.0001 EOS")}, {keys[i]}));
   c.produce_block();
   const auto fn_block = head_block_bytes(c);
   for( size_t i = 50; i < accts.size(); ++i )
      push(c, make_trx(c, {transfer_act(c, accts[i], "shop"_n, "0.0001 EOS")}, {keys[i]}));
   c.produce_block();

   BOOST_TEST_MESSAGE(mode_of(c) << ": 100 accounts moved to FN-DSA-512: RAM of all of them " << ram_before << " -> "
                      << ram_after << " B; a block of 50 transfers is " << k1_block << " B signed with K1 keys, "
                      << fn_block << " B signed with FN-DSA-512 keys");
   BOOST_CHECK_LE(ram_after, ram_before);
   BOOST_CHECK_GT(fn_block, k1_block);
   BOOST_CHECK_EQUAL(balance(c, "shop"_n), asset::from_string("0.0150 EOS"));
} FC_LOG_AND_RETHROW() }

// A snapshot taken after accounts moved: a node started from it has the new permissions and checks the blocks that
// follow, whose transactions are signed with the new keys.
BOOST_AUTO_TEST_CASE_TEMPLATE(snapshot_after_moving, T, testers) { try {
   T c;
   setup_contracts(c);
   const vector<name> accts{"snapa"_n, "snapb"_n};
   c.create_accounts(accts);
   c.create_accounts({"shop"_n});
   c.produce_block();
   fund(c, accts, "10.0000 EOS");
   const auto ka = new_key<pq::fndsa512_private_key>();
   const auto kb = new_key<pq::mldsa65_private_key>();
   push(c, make_trx(c, {move_active("snapa"_n, authority(ka.get_public_key()))}, {old_owner(c, "snapa"_n)}));
   push(c, make_trx(c, {move_active("snapb"_n, authority(kb.get_public_key()))}, {old_owner(c, "snapb"_n)}));
   c.produce_block();
   c.control->abort_block();

   auto writer = buffered_snapshot_suite::get_writer();
   c.control->write_snapshot(writer);
   auto snapshot = buffered_snapshot_suite::finalize(writer);
   snapshotted_tester s(c.get_config(), buffered_snapshot_suite::get_reader(snapshot), 1);
   BOOST_CHECK(stored(s, "snapa"_n, config::active_name) == authority(ka.get_public_key()));
   BOOST_CHECK(stored(s, "snapb"_n, config::active_name) == authority(kb.get_public_key()));

   push(c, make_trx(c, {transfer_act(c, "snapa"_n, "shop"_n, "1.0000 EOS")}, {ka}));
   push(c, make_trx(c, {transfer_act(c, "snapb"_n, "shop"_n, "1.0000 EOS")}, {kb}));
   c.produce_block();
   c.produce_block();
   for( uint32_t n = s.control->head().block_num() + 1; n <= c.control->head().block_num(); ++n )
      s.push_block(c.control->fetch_block_by_number(n));
   BOOST_CHECK(s.control->head().id() == c.control->head().id());
   BOOST_CHECK_EQUAL(balance(s, "shop"_n), asset::from_string("2.0000 EOS"));
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
