#pragma once
#include <eosio/chain/types.hpp>

#include <fc/static_variant.hpp>

namespace eosio::chain {

   /// Variant indexes of the alcor-chain key types, the same in public_key_type and signature_type.
   inline constexpr size_t em_key_type = fc::get_index<public_key_type::storage_type, fc::em::public_key_shim>();
   inline constexpr size_t ed_key_type = fc::get_index<public_key_type::storage_type, fc::ed::public_key_shim>();
   static_assert(em_key_type == 3 && ed_key_type == 4);
   static_assert(em_key_type == fc::get_index<signature_type::storage_type, fc::em::signature_shim>());
   static_assert(ed_key_type == fc::get_index<signature_type::storage_type, fc::ed::signature_shim>());

   /// Variant indexes of the post-quantum key types. On AntelopeIO Spring they are 3 to 6; here EM and ED hold 3 and 4.
   inline constexpr size_t mldsa65_key_type    = fc::get_index<public_key_type::storage_type, fc::crypto::pq::mldsa65_public_key>();
   inline constexpr size_t slhdsa128s_key_type = fc::get_index<public_key_type::storage_type, fc::crypto::pq::slhdsa128s_public_key>();
   inline constexpr size_t fndsa512_key_type   = fc::get_index<public_key_type::storage_type, fc::crypto::pq::fndsa512_public_key>();
   inline constexpr size_t fndsa1024_key_type  = fc::get_index<public_key_type::storage_type, fc::crypto::pq::fndsa1024_public_key>();
   inline constexpr size_t mldsa44_key_type    = fc::get_index<public_key_type::storage_type, fc::crypto::pq::mldsa44_public_key>();
   inline constexpr size_t mldsa87_key_type    = fc::get_index<public_key_type::storage_type, fc::crypto::pq::mldsa87_public_key>();
   /// candidate schemes (PQ_CANDIDATES, measurement only): MAYO-1, MAYO-2 (Spring: 9 and 10)
   inline constexpr size_t mayo1_key_type      = fc::get_index<public_key_type::storage_type, fc::crypto::pq::mayo1_public_key>();
   inline constexpr size_t mayo2_key_type      = fc::get_index<public_key_type::storage_type, fc::crypto::pq::mayo2_public_key>();
   static_assert(mldsa65_key_type == 5 && slhdsa128s_key_type == 6 && fndsa512_key_type == 7 && fndsa1024_key_type == 8 &&
                 mldsa44_key_type == 9 && mldsa87_key_type == 10 && mayo1_key_type == 11 &&
                 mayo2_key_type == 12);
   static_assert(mldsa65_key_type    == fc::get_index<signature_type::storage_type, fc::crypto::pq::mldsa65_signature>());
   static_assert(slhdsa128s_key_type == fc::get_index<signature_type::storage_type, fc::crypto::pq::slhdsa128s_signature>());
   static_assert(fndsa512_key_type   == fc::get_index<signature_type::storage_type, fc::crypto::pq::fndsa512_signature>());
   static_assert(fndsa1024_key_type  == fc::get_index<signature_type::storage_type, fc::crypto::pq::fndsa1024_signature>());
   static_assert(mldsa44_key_type    == fc::get_index<signature_type::storage_type, fc::crypto::pq::mldsa44_signature>());
   static_assert(mldsa87_key_type    == fc::get_index<signature_type::storage_type, fc::crypto::pq::mldsa87_signature>());
   static_assert(mayo1_key_type      == fc::get_index<signature_type::storage_type, fc::crypto::pq::mayo1_signature>());
   static_assert(mayo2_key_type      == fc::get_index<signature_type::storage_type, fc::crypto::pq::mayo2_signature>());

   /// num_supported_key_types once PQ_KEYS (ML-DSA-65, SLH-DSA-SHA2-128s), PQ_FNDSA_PRESTANDARD (FN-DSA),
   /// PQ_MLDSA44 (ML-DSA-44) and PQ_MLDSA87 (ML-DSA-87) are active
   inline constexpr uint32_t pq_keys_num_supported_key_types    = slhdsa128s_key_type + 1;
   inline constexpr uint32_t pq_fndsa_num_supported_key_types   = fndsa1024_key_type + 1;
   inline constexpr uint32_t pq_mldsa44_num_supported_key_types = mldsa44_key_type + 1;
   inline constexpr uint32_t pq_mldsa87_num_supported_key_types = mldsa87_key_type + 1;
   inline constexpr uint32_t pq_candidates_num_supported_key_types = mayo2_key_type + 1;

   /// The post-quantum key types, activated by the PQ_KEYS, PQ_FNDSA_PRESTANDARD, PQ_MLDSA44 and PQ_MLDSA87 protocol features,
   /// and the candidate schemes of PQ_CANDIDATES.
   inline constexpr bool is_pq_key_type(size_t which) {
      return which >= mldsa65_key_type && which <= mayo2_key_type;
   }

   /// The EM and ED keys of browser wallets, usable from genesis without a protocol feature.
   inline constexpr bool is_wallet_key_type(size_t which) {
      return which == em_key_type || which == ed_key_type;
   }

   /**
    * Whether a key type may be used in an account authority. K1 and R1 come from genesis and WA with the
    * WEBAUTHN_KEY protocol feature, both counted in protocol_state_object::num_supported_key_types; EM and ED
    * are supported from genesis. The post-quantum features raise num_supported_key_types past the EM and ED
    * indexes (to 7, then 9, then 10, then 11, then 13), so a post-quantum type is supported exactly when its index is below the count.
    */
   inline constexpr bool is_supported_key_type(size_t which, uint32_t num_supported_key_types) {
      return which < num_supported_key_types || is_wallet_key_type(which);
   }

   /**
    * False for EM and ED keys, which sign transactions only, never blocks, and for post-quantum keys, which sign blocks
    * only once PQ_BLOCK_SIGNING_KEYS is active and a producer schedule holds them (set_proposed_producers checks that).
    * Checked for the genesis key, which signs the first blocks before any protocol feature is active.
    */
   inline constexpr bool is_block_signing_key_type(size_t which) {
      return !is_wallet_key_type(which) && !is_pq_key_type(which);
   }

   /**
    * Whether a contract may pass a signature or key of this type to recover_key / assert_recover_key: the types
    * counted in num_supported_key_types. EM and ED are not among them, as before the post-quantum features, which
    * raise the count past their indexes.
    */
   inline constexpr bool is_recover_key_type(size_t which, uint32_t num_supported_key_types) {
      return which < num_supported_key_types && !is_wallet_key_type(which);
   }

} // namespace eosio::chain
