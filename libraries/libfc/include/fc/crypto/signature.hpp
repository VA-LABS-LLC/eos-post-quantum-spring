#pragma once
#include <fc/static_variant.hpp>
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/elliptic_r1.hpp>
#include <fc/crypto/elliptic_webauthn.hpp>
#include <fc/crypto/elliptic_em.hpp>
#include <fc/crypto/elliptic_ed.hpp>
#include <fc/crypto/elliptic_pq.hpp>
#include <fc/reflect/reflect.hpp>
#include <fc/reflect/variant.hpp>

namespace fc { namespace crypto {
   namespace config {
      constexpr const char* signature_base_prefix = "SIG";
      constexpr const char* signature_prefix[] = {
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

   class signature
   {
      public:
         // 0 K1, 1 R1, 2 WA, 3 EM (alcor-chain, r ‖ s ‖ v), 4 ED (alcor-chain, public key ‖ signature),
         // 5 ML-DSA-65, 6 SLH-DSA-SHA2-128s, 7 FN-DSA-512, 8 FN-DSA-1024 (post-quantum: public key ‖ signature)
         using storage_type = std::variant<ecc::signature_shim, r1::signature_shim, webauthn::signature,
                                           em::signature_shim, ed::signature_shim,
                                           pq::mldsa65_signature, pq::slhdsa128s_signature,
                                           pq::fndsa512_signature, pq::fndsa1024_signature,
                                           pq::mldsa44_signature, pq::mldsa87_signature,
                                           pq::mayo1_signature, pq::mayo2_signature>;
         // the post-quantum alternatives must not make the variant larger than WebAuthn already does
         static_assert(sizeof(pq::mldsa65_signature) <= sizeof(webauthn::signature));
         static_assert(sizeof(pq::slhdsa128s_signature) <= sizeof(webauthn::signature));

         signature() = default;
         signature( signature&& ) = default;
         signature( const signature& ) = default;
         signature& operator= (const signature& ) = default;

         // serialize to/from string
         explicit signature(const std::string& base58str);
         std::string to_string(const fc::yield_function_t& yield = fc::yield_function_t()) const;

         constexpr bool is_webauthn() const { return _storage.index() == fc::get_index<storage_type, webauthn::signature>(); }

         size_t which() const;

         size_t variable_size() const;

      private:
         storage_type _storage;

         signature( storage_type&& other_storage )
         :_storage(std::move(other_storage))
         {}

         friend bool operator == ( const signature& p1, const signature& p2);
         friend bool operator != ( const signature& p1, const signature& p2);
         friend bool operator < ( const signature& p1, const signature& p2);
         friend std::size_t hash_value(const signature& b); //not cryptographic; for containers
         friend struct reflector<signature>;
         friend class private_key;
         friend class public_key;
   }; // public_key

   size_t hash_value(const signature& b);

} }  // fc::crypto

namespace fc {
   void to_variant(const crypto::signature& var, variant& vo, const fc::yield_function_t& yield = fc::yield_function_t());

   void from_variant(const variant& var, crypto::signature& vo);
} // namespace fc

namespace std {
   template <> struct hash<fc::crypto::signature> {
      std::size_t operator()(const fc::crypto::signature& k) const {
         return fc::crypto::hash_value(k);
      }
   };
} // std

FC_REFLECT(fc::crypto::signature, (_storage) )
