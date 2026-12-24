#include <eosio/chain/pq_finalizer_key.hpp>
#include <eosio/chain/exceptions.hpp>

#include <fc/crypto/elliptic_pq.hpp>
#include <fc/crypto/hex.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/io/raw.hpp>

#include <cstring>

namespace eosio::chain {

namespace pq = fc::crypto::pq;

namespace {
   // index of each post-quantum type in fc::crypto::private_key::storage_type (taken from the variant: forks
   // such as Alcor put their own key types before these)
   using pvt_storage = fc::crypto::private_key::storage_type;
   constexpr uint32_t pvt_index_mldsa65    = fc::get_index<pvt_storage, pq::mldsa65_private_key>();
   constexpr uint32_t pvt_index_fndsa512   = fc::get_index<pvt_storage, pq::fndsa512_private_key>();
   constexpr uint32_t pvt_index_fndsa1024  = fc::get_index<pvt_storage, pq::fndsa1024_private_key>();
   constexpr uint32_t pvt_index_mldsa44    = fc::get_index<pvt_storage, pq::mldsa44_private_key>();
   constexpr uint32_t pvt_index_mldsa87    = fc::get_index<pvt_storage, pq::mldsa87_private_key>();
   constexpr uint32_t pvt_index_mayo1      = fc::get_index<pvt_storage, pq::mayo1_private_key>();
   constexpr uint32_t pvt_index_mayo2      = fc::get_index<pvt_storage, pq::mayo2_private_key>();

   // calls f with a value of the algorithm type (a tag: the algorithms are structs of static functions)
   template<typename F>
   auto with_alg(uint8_t type, F&& f) {
      switch (static_cast<pq_fin_key_type>(type)) {
      case pq_fin_key_type::fndsa512:   return f(pq::fndsa512{});
      case pq_fin_key_type::fndsa1024:  return f(pq::fndsa1024{});
      case pq_fin_key_type::mldsa65:    return f(pq::mldsa65{});
      case pq_fin_key_type::mldsa44:    return f(pq::mldsa44{});
      case pq_fin_key_type::mldsa87:    return f(pq::mldsa87{});
      case pq_fin_key_type::mayo1:      return f(pq::mayo1{});
      case pq_fin_key_type::mayo2:      return f(pq::mayo2{});
      }
      EOS_THROW(chain_exception, "unknown post-quantum finalizer key type ${t}", ("t", type));
   }

   template<typename Array>
   Array to_array(const std::vector<char>& v) {
      Array a;
      FC_ASSERT(v.size() == sizeof(a.data));
      std::memcpy(a.data, v.data(), sizeof(a.data));
      return a;
   }

   template<typename Array>
   std::vector<char> to_vector(const Array& a) {
      return std::vector<char>(a.data, a.data + sizeof(a.data));
   }
} // namespace

const char* pq_fin_key_type_name(uint8_t type) {
   switch (static_cast<pq_fin_key_type>(type)) {
   case pq_fin_key_type::fndsa512:   return "FNDSA512";
   case pq_fin_key_type::fndsa1024:  return "FNDSA1024";
   case pq_fin_key_type::mldsa65:    return "MLDSA65";
   case pq_fin_key_type::mldsa44:    return "MLDSA44";
   case pq_fin_key_type::mldsa87:    return "MLDSA87";
   case pq_fin_key_type::mayo1:      return "MAYO1";
   case pq_fin_key_type::mayo2:      return "MAYO2";
   }
   return "UNKNOWN";
}

size_t pq_fin_public_key_size(uint8_t type) {
   switch (static_cast<pq_fin_key_type>(type)) {
   case pq_fin_key_type::fndsa512:   return sizeof(pq::fndsa512::public_key_data);
   case pq_fin_key_type::fndsa1024:  return sizeof(pq::fndsa1024::public_key_data);
   case pq_fin_key_type::mldsa65:    return sizeof(pq::mldsa65::public_key_data);
   case pq_fin_key_type::mldsa44:    return sizeof(pq::mldsa44::public_key_data);
   case pq_fin_key_type::mldsa87:    return sizeof(pq::mldsa87::public_key_data);
   case pq_fin_key_type::mayo1:      return sizeof(pq::mayo1::public_key_data);
   case pq_fin_key_type::mayo2:      return sizeof(pq::mayo2::public_key_data);
   }
   return 0;
}

size_t pq_fin_signature_size(uint8_t type) {
   switch (static_cast<pq_fin_key_type>(type)) {
   case pq_fin_key_type::fndsa512:   return sizeof(pq::fndsa512::signature_data);
   case pq_fin_key_type::fndsa1024:  return sizeof(pq::fndsa1024::signature_data);
   case pq_fin_key_type::mldsa65:    return sizeof(pq::mldsa65::signature_data);
   case pq_fin_key_type::mldsa44:    return sizeof(pq::mldsa44::signature_data);
   case pq_fin_key_type::mldsa87:    return sizeof(pq::mldsa87::signature_data);
   case pq_fin_key_type::mayo1:      return sizeof(pq::mayo1::signature_data);
   case pq_fin_key_type::mayo2:      return sizeof(pq::mayo2::signature_data);
   }
   return 0;
}

std::string pq_fin_public_key::to_string() const {
   return std::string("PQFIN_") + pq_fin_key_type_name(type) + "_" + fc::to_hex(data);
}

pq_fin_public_key pq_fin_public_key::from_string(const std::string& s) {
   const std::string prefix = "PQFIN_";
   EOS_ASSERT(s.starts_with(prefix), chain_exception, "post-quantum finalizer key must start with ${p}", ("p", prefix));
   const auto sep = s.find('_', prefix.size());
   EOS_ASSERT(sep != std::string::npos, chain_exception, "malformed post-quantum finalizer key");
   const std::string type_name = s.substr(prefix.size(), sep - prefix.size());
   pq_fin_public_key k;
   bool found = false;
   for (uint8_t t = 0; t < pq_fin_key_type_count; ++t) {
      if (type_name == pq_fin_key_type_name(t)) { k.type = t; found = true; break; }
   }
   EOS_ASSERT(found, chain_exception, "unknown post-quantum finalizer key type ${t}", ("t", type_name));
   const std::string hex = s.substr(sep + 1);
   k.data.resize(hex.size() / 2);
   EOS_ASSERT(hex.size() % 2 == 0 && fc::from_hex(hex, k.data.data(), k.data.size()) == k.data.size(), chain_exception,
              "malformed post-quantum finalizer key");
   EOS_ASSERT(k.valid(), chain_exception, "post-quantum finalizer key has the wrong length for its type");
   return k;
}

pq_fin_private_key::pq_fin_private_key(const std::string& pvt_str) {
   // the account form of the key, packed: the variant index, then the raw private key of that type
   const fc::crypto::private_key pk(pvt_str);
   const auto packed = fc::raw::pack(pk);
   fc::datastream<const char*> ds(packed.data(), packed.size());
   fc::unsigned_int which;
   fc::raw::unpack(ds, which);
   switch (which.value) {
   case pvt_index_fndsa512:   _type = static_cast<uint8_t>(pq_fin_key_type::fndsa512);   break;
   case pvt_index_fndsa1024:  _type = static_cast<uint8_t>(pq_fin_key_type::fndsa1024);  break;
   case pvt_index_mldsa65:    _type = static_cast<uint8_t>(pq_fin_key_type::mldsa65);    break;
   case pvt_index_mldsa44:    _type = static_cast<uint8_t>(pq_fin_key_type::mldsa44);    break;
   case pvt_index_mldsa87:    _type = static_cast<uint8_t>(pq_fin_key_type::mldsa87);    break;
   case pvt_index_mayo1:      _type = static_cast<uint8_t>(pq_fin_key_type::mayo1);      break;
   case pvt_index_mayo2:      _type = static_cast<uint8_t>(pq_fin_key_type::mayo2);      break;
   default:
      EOS_THROW(chain_exception, "a post-quantum finalizer key must be FN-DSA-512, FN-DSA-1024, ML-DSA-65, ML-DSA-44, ML-DSA-87 or a candidate scheme");
   }
   _data.assign(packed.begin() + (packed.size() - ds.remaining()), packed.end());
   with_alg(_type, [&](auto alg) {
      using Alg = decltype(alg);
      EOS_ASSERT(_data.size() == sizeof(typename Alg::private_key_data), chain_exception,
                 "${a} private key has the wrong length", ("a", Alg::name));
      return 0;
   });
}

pq_fin_public_key pq_fin_private_key::get_public_key() const {
   return with_alg(_type, [&](auto alg) {
      using Alg = decltype(alg);
      const auto sk = to_array<typename Alg::private_key_data>(_data);
      return pq_fin_public_key{.type = _type, .data = to_vector(Alg::public_from_private(sk))};
   });
}

pq_fin_signature pq_fin_private_key::sign(std::span<const uint8_t> msg) const {
   return with_alg(_type, [&](auto alg) {
      using Alg = decltype(alg);
      const auto sk  = to_array<typename Alg::private_key_data>(_data);
      const auto sig = Alg::sign_message(sk, reinterpret_cast<const char*>(msg.data()), msg.size(),
                                         pq_vote_context.data(), pq_vote_context.size());
      return pq_fin_signature{.data = to_vector(sig)};
   });
}

bool pq_fin_verify(const pq_fin_public_key& key, std::span<const uint8_t> msg, const pq_fin_signature& sig) {
   if (!key.valid() || sig.data.size() != pq_fin_signature_size(key.type))
      return false;
   return with_alg(key.type, [&](auto alg) {
      using Alg = decltype(alg);
      const auto pk = to_array<typename Alg::public_key_data>(key.data);
      const auto s  = to_array<typename Alg::signature_data>(sig.data);
      return Alg::verify_message(pk, reinterpret_cast<const char*>(msg.data()), msg.size(),
                                 pq_vote_context.data(), pq_vote_context.size(), s);
   });
}

} // namespace eosio::chain
