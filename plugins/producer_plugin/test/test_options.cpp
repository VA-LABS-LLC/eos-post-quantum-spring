#include <boost/test/unit_test.hpp>

#include <eosio/producer_plugin/producer_plugin.hpp>

#include <eosio/testing/tester.hpp>

#include <eosio/chain/genesis_state.hpp>
#include <eosio/chain/thread_utils.hpp>
#include <eosio/chain/trace.hpp>
#include <eosio/chain/name.hpp>

#include <eosio/chain/application.hpp>
#include <eosio/chain/exceptions.hpp>

#include <fc/crypto/elliptic_ed.hpp>
#include <fc/crypto/elliptic_em.hpp>
#include <fc/crypto/elliptic_pq.hpp>

using namespace eosio;
using namespace eosio::chain;

BOOST_AUTO_TEST_SUITE(program_options)

BOOST_AUTO_TEST_CASE(state_dir) {
   fc::temp_directory temp;
   auto temp_dir = temp.path();
   auto state_dir = temp.path() / "state";
   auto custom_state_dir = temp.path() / "custom_state_dir";

   auto temp_dir_str = temp_dir.string();
   auto custom_state_dir_str = custom_state_dir.string();
      
   appbase::scoped_app app;

   std::promise<std::tuple<producer_plugin*, chain_plugin*>> plugin_promise;
   std::future<std::tuple<producer_plugin*, chain_plugin*>> plugin_fut = plugin_promise.get_future();
   std::thread app_thread( [&]() {
      try {
         fc::logger::get(DEFAULT_LOGGER).set_log_level(fc::log_level::debug);
         std::vector<const char*> argv =
            {"test",
             "--data-dir",   temp_dir_str.c_str(),
             "--state-dir",  custom_state_dir_str.c_str(),
             "--config-dir", temp_dir_str.c_str(),
             "-p", "eosio", "-e" };
         app->initialize<chain_plugin, producer_plugin>( argv.size(), (char**) &argv[0] );
         app->startup();
         plugin_promise.set_value( {app->find_plugin<producer_plugin>(), app->find_plugin<chain_plugin>()} );
         app->exec();
         return;
      } FC_LOG_AND_DROP()
      BOOST_CHECK(!"app threw exception see logged error");
   } );

   auto[prod_plug, chain_plug] = plugin_fut.get();
   [[maybe_unused]] auto chain_id = chain_plug->get_chain_id();

   // check that "--state-dir" option was taken into account
   BOOST_CHECK(  exists( custom_state_dir ));
   BOOST_CHECK( !exists( state_dir ));
      
   app->quit();
   app_thread.join();
}

// alcor-chain: EM and ED keys never sign blocks, so nodeos refuses one as a signature provider (a block signing key).
// K1 and post-quantum keys are taken; a post-quantum key signs only once PQ_BLOCK_SIGNING_KEYS is active and a
// producer schedule holds it.
BOOST_AUTO_TEST_CASE(signature_provider_key_types) {
   auto initialize = [](const private_key_type& priv) {
      fc::temp_directory temp;
      const auto dir      = temp.path().string();
      const auto provider = priv.get_public_key().to_string({}) + "=KEY:" + priv.to_string({});
      appbase::scoped_app app;
      std::vector<const char*> argv = {"test", "--data-dir", dir.c_str(), "--config-dir", dir.c_str(),
                                       "-p", "eosio", "-e", "--signature-provider", provider.c_str()};
      return app->initialize<chain_plugin, producer_plugin>( argv.size(), (char**) &argv[0] );
   };
   auto refused = [](const fc::exception& e) {
      return e.code() == plugin_config_exception::code_value &&
             e.to_detail_string().find("is an EM or ED key: these keys sign transactions only, not blocks") != std::string::npos;
   };
   const auto em = private_key_type::regenerate<fc::em::private_key_shim>(fc::sha256::hash(std::string("em")));
   const auto ed = private_key_type::regenerate<fc::ed::private_key_shim>(fc::ed::secret_key_from_seed(fc::sha256::hash(std::string("ed"))));
   BOOST_CHECK_EXCEPTION(initialize(em), fc::exception, refused);
   BOOST_CHECK_EXCEPTION(initialize(ed), fc::exception, refused);
   BOOST_CHECK(initialize(private_key_type::generate()));
   BOOST_CHECK(initialize(private_key_type::generate<fc::crypto::pq::mldsa65_private_key>()));
   BOOST_CHECK(initialize(private_key_type::generate<fc::crypto::pq::fndsa512_private_key>()));
}

BOOST_AUTO_TEST_SUITE_END()
