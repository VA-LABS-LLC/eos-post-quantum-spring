#pragma once
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/elliptic_r1.hpp>
#include <fc/crypto/elliptic_webauthn.hpp>
#include <fc/crypto/elliptic_em.hpp>
#include <fc/crypto/elliptic_ed.hpp>
#include <fc/crypto/elliptic_pq.hpp>
#include <fc/crypto/signature.hpp>
#include <fc/reflect/reflect.hpp>
#include <fc/reflect/variant.hpp>
#include <fc/static_variant.hpp>

namespace fc { namespace crypto {
   namespace config {
      constexpr const char* public_key_legacy_prefix = "EOS";
      constexpr const char* public_key_base_prefix = "PUB";
      constexpr const char* public_key_prefix[] = {
         "K1",
         "R1",
         "WA",
         "EM", // alcor-chain
         "ED", // alcor-chain
         "MLDSA65",
         "SLHDSA128S",
         "FNDSA512",
         "FNDSA1024",
         "MLDSA44",
         "MLDSA87",
         "MAYO1",
         "MAYO2"
      };
   };

   class public_key
   {
      public:
         // 0 K1, 1 R1, 2 WA, 3 EM (alcor-chain, secp256k1 / MetaMask), 4 ED (alcor-chain, ed25519 / Solana),
         // 5 ML-DSA-65, 6 SLH-DSA-SHA2-128s (PQ_KEYS), 7 FN-DSA-512, 8 FN-DSA-1024 (PQ_FNDSA_PRESTANDARD).
         // On AntelopeIO Spring the post-quantum types are 3 to 6; here EM and ED already hold 3 and 4.
         using storage_type = std::variant<ecc::public_key_shim, r1::public_key_shim, webauthn::public_key,
                                           em::public_key_shim, ed::public_key_shim,
                                           pq::mldsa65_public_key, pq::slhdsa128s_public_key,
                                           pq::fndsa512_public_key, pq::fndsa1024_public_key,
                                           pq::mldsa44_public_key, pq::mldsa87_public_key,
                                           pq::mayo1_public_key, pq::mayo2_public_key>;
         // the post-quantum alternatives must not make the variant larger than WebAuthn already does
         static_assert(sizeof(pq::mldsa65_public_key) <= sizeof(webauthn::public_key));
         static_assert(sizeof(pq::slhdsa128s_public_key) <= sizeof(webauthn::public_key));

         public_key() = default;
         public_key( public_key&& ) = default;
         public_key( const public_key& ) = default;
         public_key& operator= (const public_key& ) = default;

         public_key( const signature& c, const sha256& digest, bool check_canonical = true );

         public_key( storage_type&& other_storage )
            :_storage(std::move(other_storage))
         {}

         bool valid()const;

         size_t which()const;

         // serialize to/from string
         explicit public_key(const std::string& base58str);
         std::string to_string(const fc::yield_function_t& yield) const;

         storage_type _storage;

      private:
         friend std::ostream& operator<<(std::ostream& s, const public_key& k);
         friend bool operator==( const public_key& p1, const public_key& p2);
         friend bool operator!=( const public_key& p1, const public_key& p2);
         friend bool operator<( const public_key& p1, const public_key& p2);
         friend struct reflector<public_key>;
         friend class private_key;
   }; // public_key

} }  // fc::crypto

namespace fc {
   void to_variant(const crypto::public_key& var, variant& vo, const fc::yield_function_t& yield = fc::yield_function_t());

   void from_variant(const variant& var, crypto::public_key& vo);
} // namespace fc

FC_REFLECT(fc::crypto::public_key, (_storage) )
