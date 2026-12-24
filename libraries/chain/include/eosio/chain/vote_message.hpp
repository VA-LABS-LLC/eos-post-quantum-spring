#pragma once

#include <eosio/chain/types.hpp>
#include <eosio/chain/pq_finalizer_key.hpp>
#include <fc/crypto/bls_public_key.hpp>
#include <fc/crypto/bls_signature.hpp>
#include <fc/io/raw.hpp>
#include <fc/variant_object.hpp>


namespace eosio::chain {

   inline fc::logger vote_logger{"vote"};

   using bls_public_key          = fc::crypto::blslib::bls_public_key;
   using bls_signature           = fc::crypto::blslib::bls_signature;

   struct vote_message {
      block_id_type       block_id;
      bool                strong{false};
      bls_public_key      finalizer_key;
      bls_signature       sig;
      std::optional<pq_fin_signature> pq_sig; // PQ_FINALIZER_KEYS: over the same digest, for policies that name pq keys

      auto operator<=>(const vote_message&) const = default;
      bool operator==(const vote_message&) const = default;
   };

   using vote_message_ptr = std::shared_ptr<vote_message>;

   // Not FC_REFLECTed: a vote without a post-quantum signature keeps its earlier bytes. With one, bit 1 of the byte
   // that holds `strong` is set and the signature follows the BLS signature.
   constexpr uint8_t vote_message_pq_flag = 0x02;

   template<typename Stream>
   Stream& operator<<(Stream& s, const vote_message& v) {
      fc::raw::pack(s, v.block_id);
      const uint8_t b = (v.strong ? 1 : 0) | (v.pq_sig ? vote_message_pq_flag : 0);
      fc::raw::pack(s, b);
      fc::raw::pack(s, v.finalizer_key);
      fc::raw::pack(s, v.sig);
      if (v.pq_sig)
         fc::raw::pack(s, *v.pq_sig);
      return s;
   }
   template<typename Stream>
   Stream& operator>>(Stream& s, vote_message& v) {
      fc::raw::unpack(s, v.block_id);
      uint8_t b = 0;
      fc::raw::unpack(s, b);
      FC_ASSERT((b & ~(1 | vote_message_pq_flag)) == 0, "malformed vote message");
      v.strong = (b & 1) != 0;
      fc::raw::unpack(s, v.finalizer_key);
      fc::raw::unpack(s, v.sig);
      v.pq_sig.reset();
      if (b & vote_message_pq_flag) {
         pq_fin_signature ps;
         fc::raw::unpack(s, ps);
         v.pq_sig = std::move(ps);
      }
      return s;
   }

} // namespace eosio::chain

// found by ADL from fc's variant templates
namespace eosio::chain {
   inline void to_variant(const vote_message& m, fc::variant& v) {
      fc::mutable_variant_object mvo;
      mvo("block_id", m.block_id)("strong", m.strong)("finalizer_key", m.finalizer_key)("sig", m.sig);
      if (m.pq_sig)
         mvo("pq_sig", *m.pq_sig);
      v = std::move(mvo);
   }
   inline void from_variant(const fc::variant& v, vote_message& m) {
      const auto& o = v.get_object();
      fc::from_variant(o["block_id"], m.block_id);
      fc::from_variant(o["strong"], m.strong);
      fc::from_variant(o["finalizer_key"], m.finalizer_key);
      fc::from_variant(o["sig"], m.sig);
      m.pq_sig.reset();
      if (auto itr = o.find("pq_sig"); itr != o.end()) {
         pq_fin_signature ps;
         fc::from_variant(itr->value(), ps);
         m.pq_sig = std::move(ps);
      }
   }
} // namespace eosio::chain
