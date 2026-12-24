#include <eosio/chain/account_object.hpp>
#include <eosio/chain/webassembly/interface.hpp>
#include <eosio/chain/global_property_object.hpp>
#include <eosio/chain/protocol_state_object.hpp>
#include <eosio/chain/key_types.hpp>
#include <eosio/chain/transaction_context.hpp>
#include <eosio/chain/resource_limits.hpp>
#include <eosio/chain/apply_context.hpp>
#include <eosio/chain/finalizer_policy.hpp>
#include <eosio/chain/finalizer_authority.hpp>

#include <fc/io/datastream.hpp>

#include <vector>
#include <set>

namespace eosio { namespace chain { namespace webassembly {

   int interface::is_feature_active( int64_t feature_name ) const { return false; }

   void interface::activate_feature( int64_t feature_name ) const {
      EOS_ASSERT( false, unsupported_feature, "Unsupported Hardfork Detected" );
   }

   void interface::preactivate_feature( legacy_ptr<const digest_type> feature_digest ) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "preactivate_feature not allowed in a readonly transaction");
      const bool classic_keys_disabled = context.control.classic_keys_disabled_or_preactivated();
      context.control.preactivate_feature( *feature_digest, context.trx_context.is_transient() );
      if( !classic_keys_disabled && context.control.classic_keys_disabled_or_preactivated() )
         context.control.assert_classic_keys_not_needed( context.trx_context );
   }

   void interface::set_resource_limits( account_name account, int64_t ram_bytes, int64_t net_weight, int64_t cpu_weight ) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_resource_limits not allowed in a readonly transaction");
      EOS_ASSERT(ram_bytes >= -1, wasm_execution_error, "invalid value for ram resource limit expected [-1,INT64_MAX]");
      EOS_ASSERT(net_weight >= -1, wasm_execution_error, "invalid value for net resource weight expected [-1,INT64_MAX]");
      EOS_ASSERT(cpu_weight >= -1, wasm_execution_error, "invalid value for cpu resource weight expected [-1,INT64_MAX]");
      if( context.control.get_mutable_resource_limits_manager().set_account_limits(account, ram_bytes, net_weight, cpu_weight, context.trx_context.is_transient()) ) {
         context.trx_context.validate_ram_usage.insert( account );
      }
   }

   void interface::get_resource_limits( account_name account, legacy_ptr<int64_t> ram_bytes, legacy_ptr<int64_t> net_weight, legacy_ptr<int64_t> cpu_weight ) const {
      context.control.get_resource_limits_manager().get_account_limits( account, *ram_bytes, *net_weight, *cpu_weight);
      (void)legacy_ptr<int64_t>(std::move(ram_bytes));
      (void)legacy_ptr<int64_t>(std::move(net_weight));
      (void)legacy_ptr<int64_t>(std::move(cpu_weight));
   }

   int64_t set_proposed_producers_common( apply_context& context, vector<producer_authority> && producers, bool validate_keys ) {
      EOS_ASSERT( producers.size() > 0
                  || !context.control.is_builtin_activated( builtin_protocol_feature_t::disallow_empty_producer_schedule ),
                  wasm_execution_error,
                  "Producer schedule cannot be empty"
      );

      const size_t num_supported_key_types = context.db.get<protocol_state_object>().num_supported_key_types;
      // Post-quantum producer keys need PQ_BLOCK_SIGNING_KEYS; until then producer keys stay K1/R1/WebAuthn even
      // after PQ_KEYS is activated. EM and ED keys never sign blocks.
      const bool pq_block_keys = context.control.is_builtin_activated( builtin_protocol_feature_t::pq_block_signing_keys );
      const bool classic_keys_disabled = context.control.classic_keys_disabled_or_preactivated();

      // check that producers are unique
      std::set<account_name> unique_producers;
      for (const auto& p: producers) {
         EOS_ASSERT( context.is_account(p.producer_name), wasm_execution_error, "producer schedule includes a nonexisting account" );
         std::visit([&p, num_supported_key_types, pq_block_keys, classic_keys_disabled, validate_keys](const auto& a) {
            uint32_t sum_weights = 0;
            std::set<public_key_type> unique_keys;
            for (const auto& kw: a.keys ) {
               EOS_ASSERT( !is_wallet_key_type(kw.key.which()), wasm_execution_error,
                           "producer schedule includes an EM or ED key for ${account}: these keys sign transactions only, not blocks",
                           ("account", p.producer_name) );
               EOS_ASSERT( kw.key.which() < num_supported_key_types, unactivated_key_type,
                           "Unactivated key type used in proposed producer schedule");
               EOS_ASSERT( pq_block_keys || !is_pq_key_type(kw.key.which()), wasm_execution_error,
                           "post-quantum keys cannot be used as block signing keys");

               EOS_ASSERT( !classic_keys_disabled || is_pq_key_type(kw.key.which()), wasm_execution_error,
                           "producer schedule includes a classic key for ${account}, disabled by DISABLE_CLASSIC_KEYS_STAGE_2",
                           ("account", p.producer_name) );

               if( validate_keys ) {
                  EOS_ASSERT( kw.key.valid(), wasm_execution_error, "producer schedule includes an invalid key" );
               }

               if (std::numeric_limits<uint32_t>::max() - sum_weights <= kw.weight) {
                  sum_weights = std::numeric_limits<uint32_t>::max();
               } else {
                  sum_weights += kw.weight;
               }

               unique_keys.insert(kw.key);
            }

            EOS_ASSERT( a.keys.size() == unique_keys.size(), wasm_execution_error, "producer schedule includes a duplicated key for ${account}", ("account", p.producer_name));
            EOS_ASSERT( a.threshold > 0, wasm_execution_error, "producer schedule includes an authority with a threshold of 0 for ${account}", ("account", p.producer_name));
            EOS_ASSERT( sum_weights >= a.threshold, wasm_execution_error, "producer schedule includes an unsatisfiable authority for ${account}", ("account", p.producer_name));
         }, p.authority);

         unique_producers.insert(p.producer_name);
      }
      EOS_ASSERT( producers.size() == unique_producers.size(), wasm_execution_error, "duplicate producer name in producer schedule" );

      return context.control.set_proposed_producers( context.trx_context, std::move(producers) );
   }

   uint32_t interface::get_wasm_parameters_packed( span<char> packed_parameters, uint32_t max_version ) const {
      auto& gpo = context.control.get_global_properties();
      auto& params = gpo.wasm_configuration;
      uint32_t version = std::min( max_version, uint32_t(0) );

      auto s = fc::raw::pack_size( version ) + fc::raw::pack_size( params );
      if ( packed_parameters.size() == 0 )
         return s;

      if ( s <= packed_parameters.size() ) {
         fc::datastream<char*> ds( packed_parameters.data(), s );
         fc::raw::pack(ds, version);
         fc::raw::pack(ds, params);
      }
      return s;
   }
   void interface::set_wasm_parameters_packed( span<const char> packed_parameters ) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_wasm_parameters_packed not allowed in a readonly transaction");
      fc::datastream<const char*> ds( packed_parameters.data(), packed_parameters.size() );
      uint32_t version;
      chain::wasm_config cfg;
      fc::raw::unpack(ds, version);
      EOS_ASSERT(version == 0, wasm_config_unknown_version, "set_wasm_parameters_packed: Unknown version: ${version}", ("version", version));
      fc::raw::unpack(ds, cfg);
      cfg.validate();
      context.db.modify( context.control.get_global_properties(),
         [&]( auto& gprops ) {
            gprops.wasm_configuration = cfg;
         }
      );
   }
   int64_t interface::set_proposed_producers( legacy_span<const char> packed_producer_schedule) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_proposed_producers not allowed in a readonly transaction");
      fc::datastream<const char*> ds( packed_producer_schedule.data(), packed_producer_schedule.size() );
      std::vector<producer_authority> producers;
      std::vector<legacy::producer_key> old_version;
      fc::raw::unpack(ds, old_version);

      /*
       * Up-convert the producers
       */
      for ( const auto& p : old_version ) {
         producers.emplace_back( producer_authority{ p.producer_name, block_signing_authority_v0{ 1, {{p.block_signing_key, 1}} } } );
      }

      return set_proposed_producers_common( context, std::move(producers), true );
   }

   int64_t interface::set_proposed_producers_ex( uint64_t packed_producer_format, legacy_span<const char> packed_producer_schedule) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_proposed_producers_ex not allowed in a readonly transaction");
      if (packed_producer_format == 0) {
         return set_proposed_producers(std::move(packed_producer_schedule));
      } else if (packed_producer_format == 1) {
         fc::datastream<const char*> ds( packed_producer_schedule.data(), packed_producer_schedule.size() );
         vector<producer_authority> producers;

         fc::raw::unpack(ds, producers);
         return set_proposed_producers_common( context, std::move(producers), false);
      } else {
         EOS_THROW(wasm_execution_error, "Producer schedule is in an unknown format!");
      }
   }

   // format for packed_finalizer_policy
   struct finalizer_authority {
      std::string              description;
      uint64_t                 weight = 0; // weight that this finalizer's vote has for meeting fthreshold
      std::vector<uint8_t>     public_key; // Affine little endian non-montgomery g1, cdt/abi_serializer has issues with std::array, size 96
   };
   struct finalizer_policy {
      uint64_t                          threshold = 0;
      std::vector<finalizer_authority>  finalizers;
   };

   // format 1 (PQ_FINALIZER_KEYS): each finalizer also names a post-quantum key
   struct pq_finalizer_public_key {
      uint8_t                  type = 0;   // 0 FN-DSA-512, 1 FN-DSA-1024, 2 ML-DSA-65, 4 ML-DSA-44, 5 ML-DSA-87 (3 is unused);
                                       // candidates 6 MAYO-1, 7 MAYO-2
      std::vector<uint8_t>     data;       // the whole public key
   };
   struct finalizer_authority_v1 {
      std::string              description;
      uint64_t                 weight = 0;
      std::vector<uint8_t>     public_key; // BLS, as in format 0
      pq_finalizer_public_key  pq_public_key;
   };
   struct finalizer_policy_v1 {
      uint64_t                             threshold = 0;
      std::vector<finalizer_authority_v1>  finalizers;
   };

   void interface::set_finalizers(uint64_t packed_finalizer_format, span<const char> packed_finalizer_policy) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error,
                 "set_finalizers not allowed in a readonly transaction");
      if (packed_finalizer_format == 1) {
         EOS_ASSERT( context.control.is_builtin_activated(builtin_protocol_feature_t::pq_finalizer_keys), wasm_execution_error,
                     "Finalizer policy format 1 needs PQ_FINALIZER_KEYS" );
      } else if (packed_finalizer_format != 0) {
         EOS_THROW(wasm_execution_error, "Finalizer policy is in an unknown format!");
      }
      EOS_ASSERT( packed_finalizer_format == 1 || !context.control.classic_keys_disabled_or_preactivated(), wasm_execution_error,
                  "Finalizer policies must name post-quantum keys (format 1) since DISABLE_CLASSIC_KEYS_STAGE_2" );

      fc::datastream<const char*> ds( packed_finalizer_policy.data(), packed_finalizer_policy.size() );
      finalizer_policy abi_finpol;
      std::vector<chain::pq_fin_public_key> pq_keys;
      if (packed_finalizer_format == 1) {
         finalizer_policy_v1 v1;
         fc::raw::unpack(ds, v1);
         abi_finpol.threshold = v1.threshold;
         for (auto& f : v1.finalizers) {
            const uint8_t t = f.pq_public_key.type;
            EOS_ASSERT( chain::pq_fin_public_key_size(t) != 0, wasm_execution_error,
                        "Unknown post-quantum finalizer key type ${t}", ("t", t) );
            const bool fndsa = t == static_cast<uint8_t>(chain::pq_fin_key_type::fndsa512)
                            || t == static_cast<uint8_t>(chain::pq_fin_key_type::fndsa1024);
            EOS_ASSERT( !fndsa || context.control.is_builtin_activated(builtin_protocol_feature_t::pq_fndsa_prestandard),
                        wasm_execution_error, "FN-DSA finalizer keys need PQ_FNDSA_PRESTANDARD" );
            EOS_ASSERT( t != static_cast<uint8_t>(chain::pq_fin_key_type::mldsa44) ||
                        context.control.is_builtin_activated(builtin_protocol_feature_t::pq_mldsa44),
                        wasm_execution_error, "ML-DSA-44 finalizer keys need PQ_MLDSA44" );
            EOS_ASSERT( t != static_cast<uint8_t>(chain::pq_fin_key_type::mldsa87) ||
                        context.control.is_builtin_activated(builtin_protocol_feature_t::pq_mldsa87),
                        wasm_execution_error, "ML-DSA-87 finalizer keys need PQ_MLDSA87" );
            EOS_ASSERT( t < static_cast<uint8_t>(chain::pq_fin_key_type::mayo1) ||
                        context.control.is_builtin_activated(builtin_protocol_feature_t::pq_candidates),
                        wasm_execution_error, "candidate finalizer keys need PQ_CANDIDATES" );
            chain::pq_fin_public_key k{.type = t, .data = std::vector<char>(f.pq_public_key.data.begin(), f.pq_public_key.data.end())};
            EOS_ASSERT( k.valid(), wasm_execution_error, "Invalid ${n} finalizer key length",
                        ("n", chain::pq_fin_key_type_name(t)) );
            pq_keys.push_back(std::move(k));
            abi_finpol.finalizers.push_back(finalizer_authority{.description = std::move(f.description),
                                                               .weight = f.weight,
                                                               .public_key = std::move(f.public_key)});
         }
      } else {
         fc::raw::unpack(ds, abi_finpol);
      }

      std::vector<finalizer_authority>& finalizers = abi_finpol.finalizers;

      EOS_ASSERT( finalizers.size() <= config::max_finalizers, wasm_execution_error,
                  "Finalizer policy exceeds the maximum finalizer count for this chain" );
      EOS_ASSERT( finalizers.size() > 0, wasm_execution_error, "Finalizers cannot be empty" );

      std::set<fc::crypto::blslib::bls_public_key> unique_finalizer_keys;

      uint64_t weight_sum = 0;

      chain::finalizer_policy finpol;
      finpol.threshold = abi_finpol.threshold;
      for (auto& f: finalizers) {
         EOS_ASSERT( f.description.size() <= config::max_finalizer_description_size, wasm_execution_error,
                     "Finalizer description greater than ${s}", ("s", config::max_finalizer_description_size) );
         EOS_ASSERT(std::numeric_limits<uint64_t>::max() - weight_sum >= f.weight, wasm_execution_error,
                    "sum of weights causes uint64_t overflow");
         weight_sum += f.weight;
         EOS_ASSERT(f.public_key.size() == 96, wasm_execution_error, "Invalid bls public key length");
         fc::crypto::blslib::bls_public_key pk(std::span<const uint8_t,96>(f.public_key.data(), 96));
         EOS_ASSERT( unique_finalizer_keys.insert(pk).second, wasm_execution_error,
                     "Duplicate public key: ${pk}", ("pk", pk.to_string()) );
         finpol.finalizers.push_back(chain::finalizer_authority{.description = std::move(f.description),
                                                                .weight = f.weight,
                                                                .public_key{pk}});
      }

      EOS_ASSERT( weight_sum >= finpol.threshold && finpol.threshold > weight_sum / 2, wasm_execution_error,
                  "Finalizer policy threshold (${t}) must be greater than half of the sum of the weights (${w}), "
                  "and less than or equal to the sum of the weights",
                  ("t", finpol.threshold)("w", weight_sum) );

      if (!pq_keys.empty()) {
         // no post-quantum key twice, and a BLS key keeps the post-quantum key it has in the active, pending and
         // proposed policies: a finalizer signs one post-quantum vote that serves both the active and the pending
         // policy, and a proposed one can become pending while this one waits behind it
         std::set<chain::pq_fin_public_key> unique_pq_keys;
         for (const auto& k : pq_keys) {
            EOS_ASSERT( unique_pq_keys.insert(k).second, wasm_execution_error, "Duplicate post-quantum finalizer key" );
         }
         auto check_same_as = [&](const chain::finalizer_policy_ptr& other) {
            if (!other || !other->requires_pq())
               return;
            for (size_t i = 0; i < finpol.finalizers.size(); ++i) {
               for (size_t j = 0; j < other->finalizers.size(); ++j) {
                  if (other->finalizers[j].public_key == finpol.finalizers[i].public_key) {
                     EOS_ASSERT( other->pq_keys[j] == pq_keys[i], wasm_execution_error,
                                 "Finalizer ${k} must keep its post-quantum key while it is in the active, the pending or a proposed policy",
                                 ("k", finpol.finalizers[i].public_key.to_string()) );
                  }
               }
            }
         };
         check_same_as(context.control.head_active_finalizer_policy());
         check_same_as(context.control.head_pending_finalizer_policy());
         for (const auto& p : context.control.head_proposed_finalizer_policies())
            check_same_as(p);
         finpol.pq_keys = std::move(pq_keys);
      }

      context.trx_context.set_proposed_finalizers( std::move(finpol) );
   }

   uint32_t interface::get_blockchain_parameters_packed( legacy_span<char> packed_blockchain_parameters ) const {
      auto& gpo = context.control.get_global_properties();

      auto s = fc::raw::pack_size( gpo.configuration.v0() );
      if( packed_blockchain_parameters.size() == 0 ) return s;

      if ( s <= packed_blockchain_parameters.size() ) {
         fc::datastream<char*> ds( packed_blockchain_parameters.data(), s );
         fc::raw::pack(ds, gpo.configuration.v0());
         return s;
      }
      return 0;
   }

   void interface::set_blockchain_parameters_packed( legacy_span<const char> packed_blockchain_parameters ) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_blockchain_parameters_packed not allowed in a readonly transaction");
      fc::datastream<const char*> ds( packed_blockchain_parameters.data(), packed_blockchain_parameters.size() );
      chain::chain_config_v0 cfg;
      fc::raw::unpack(ds, cfg);
      cfg.validate();
      context.db.modify( context.control.get_global_properties(),
         [&]( auto& gprops ) {
              gprops.configuration = cfg;
      });
   }
   
   uint32_t interface::get_parameters_packed( span<const char> packed_parameter_ids, span<char> packed_parameters) const{
      fc::datastream<const char*> ds_ids( packed_parameter_ids.data(), packed_parameter_ids.size() );

      chain::chain_config cfg = context.control.get_global_properties().configuration;
      std::vector<fc::unsigned_int> ids;
      fc::raw::unpack(ds_ids, ids);
      const config_range config_range(cfg, std::move(ids), {context.control});
      
      auto size = fc::raw::pack_size( config_range );
      if( packed_parameters.size() == 0 ) return size;

      EOS_ASSERT(size <= packed_parameters.size(),
                 chain::config_parse_error,
                 "get_parameters_packed: buffer size is smaller than ${size}", ("size", size));
      
      fc::datastream<char*> ds( packed_parameters.data(), size );
      fc::raw::pack( ds, config_range );
      return size;
   }

   void interface::set_parameters_packed( span<const char> packed_parameters ){
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_parameters_packed not allowed in a readonly transaction");
      fc::datastream<const char*> ds( packed_parameters.data(), packed_parameters.size() );

      chain::chain_config cfg = context.control.get_global_properties().configuration;
      config_range config_range(cfg, {context.control});

      fc::raw::unpack(ds, config_range);
      
      config_range.config.validate();
      context.db.modify( context.control.get_global_properties(),
         [&]( auto& gprops ) {
              gprops.configuration = config_range.config;
      });
   }

   bool interface::is_privileged( account_name n ) const {
      return context.db.get<account_metadata_object, by_name>( n ).is_privileged();
   }

   void interface::set_privileged( account_name n, bool is_priv ) {
      EOS_ASSERT(!context.trx_context.is_read_only(), wasm_execution_error, "set_privileged not allowed in a readonly transaction");
      const auto& a = context.db.get<account_metadata_object, by_name>( n );
      context.db.modify( a, [&]( auto& ma ){
         ma.set_privileged( is_priv );
      });
   }
}}} // ns eosio::chain::webassembly

FC_REFLECT(eosio::chain::webassembly::finalizer_authority, (description)(weight)(public_key));
FC_REFLECT(eosio::chain::webassembly::finalizer_policy, (threshold)(finalizers));
FC_REFLECT(eosio::chain::webassembly::pq_finalizer_public_key, (type)(data));
FC_REFLECT(eosio::chain::webassembly::finalizer_authority_v1, (description)(weight)(public_key)(pq_public_key));
FC_REFLECT(eosio::chain::webassembly::finalizer_policy_v1, (threshold)(finalizers));
