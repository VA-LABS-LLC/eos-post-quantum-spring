#pragma once
#include <eosio/chain/types.hpp>

#include <fc/static_variant.hpp>

#include <variant>

namespace eosio::chain {

   /// Whether the variant index of a key type, the same in public_key_type and signature_type, is that of a post-quantum
   /// type. The others, K1 (0), R1 (1) and WebAuthn (2), are elliptic-curve keys, which a quantum computer can break.
   inline constexpr bool is_pq_key_type(size_t which) {
      static_assert(fc::get_index<public_key_type::storage_type, fc::crypto::pq::mldsa65_public_key>() == 3);
      return which >= 3 && which < std::variant_size_v<public_key_type::storage_type>;
   }

} // namespace eosio::chain
