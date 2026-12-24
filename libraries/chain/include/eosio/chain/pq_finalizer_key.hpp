#pragma once

// Post-quantum finalizer keys (PQ_FINALIZER_KEYS, prototype): a finalizer may hold a post-quantum key next to its BLS
// key; a finalizer policy that names them requires every vote and every QC for it to carry one post-quantum signature
// per vote, in addition to the BLS signature. See docs/pq_finalizers_design.md.
//
// Unlike account keys (fc::crypto::public_key, which holds a 32-byte key id), a finalizer's post-quantum key is held
// whole: nodes check vote signatures against it, and the signatures in votes and QCs are raw, without the key.

#include <eosio/chain/types.hpp>
#include <fc/reflect/reflect.hpp>
#include <fc/reflect/variant.hpp>

#include <compare>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace eosio::chain {

   enum class pq_fin_key_type : uint8_t {
      fndsa512   = 0,
      fndsa1024  = 1,
      mldsa65    = 2,
      // 3 is unused: it was SLH-DSA-SHA2-128s, too slow to vote (about 1.3 s a signature; finality stopped)
      mldsa44    = 4,  // needs PQ_MLDSA44
      mldsa87    = 5,  // needs PQ_MLDSA87
      // candidates, measurement only; need PQ_CANDIDATES
      mayo1 = 6, mayo2 = 7
   };
   constexpr uint8_t pq_fin_key_type_count = 8;

   // FIPS 204/205/206 context string for finalizer votes, so that a vote signature is not valid as any other signature
   // (account signatures and fndsa_verify use the empty context)
   constexpr std::string_view pq_vote_context = "SAVANNA_PQ_VOTE_V1";

   const char* pq_fin_key_type_name(uint8_t type);
   size_t      pq_fin_public_key_size(uint8_t type); // 0 for an unknown type
   size_t      pq_fin_signature_size(uint8_t type);  // 0 for an unknown type

   struct pq_fin_public_key {
      uint8_t           type = 0;  // pq_fin_key_type
      std::vector<char> data;      // the whole public key

      bool        valid() const { return pq_fin_public_key_size(type) != 0 && data.size() == pq_fin_public_key_size(type); }
      std::string to_string() const; // "PQFIN_<type>_<hex>"
      static pq_fin_public_key from_string(const std::string& s);

      auto operator<=>(const pq_fin_public_key&) const = default;
   };

   struct pq_fin_signature {
      std::vector<char> data;      // raw signature, the length its key type gives

      auto operator<=>(const pq_fin_signature&) const = default;
   };

   class pq_fin_private_key {
   public:
      pq_fin_private_key() = default;
      // takes the account private key forms of the post-quantum types: PVT_FNDSA512_..., PVT_FNDSA1024_...,
      // PVT_MLDSA65_..., PVT_MLDSA44_..., PVT_MLDSA87_...; not PVT_SLHDSA128S_...
      explicit pq_fin_private_key(const std::string& pvt_str);

      uint8_t           type() const { return _type; }
      pq_fin_public_key get_public_key() const;
      // signs msg (a strong or weak finality digest) under pq_vote_context
      pq_fin_signature  sign(std::span<const uint8_t> msg) const;

   private:
      uint8_t           _type = 0;
      std::vector<char> _data;     // the raw private key of the type
   };

   // checks sig on msg under pq_vote_context; false for a malformed key or signature
   bool pq_fin_verify(const pq_fin_public_key& key, std::span<const uint8_t> msg, const pq_fin_signature& sig);

} // namespace eosio::chain

FC_REFLECT( eosio::chain::pq_fin_public_key, (type)(data) )
FC_REFLECT( eosio::chain::pq_fin_signature, (data) )
