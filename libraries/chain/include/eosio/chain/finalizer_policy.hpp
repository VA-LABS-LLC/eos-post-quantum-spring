#pragma once

#include <eosio/chain/types.hpp>
#include <eosio/chain/finalizer_authority.hpp>
#include <eosio/chain/pq_finalizer_key.hpp>
#include <fc/container/ordered_diff.hpp>
#include <fc/io/raw.hpp>
#include <fc/variant_object.hpp>

namespace eosio::chain {

   using finalizers_differ = fc::ordered_diff<finalizer_authority, uint16_t>;
   // Verify finalizers_differ::size_type can represent all index values in the
   // diff between two policies that could each hold up to max_finalizers entries.
   static_assert(std::numeric_limits<finalizers_differ::size_type>::max() >= config::max_finalizers - 1);
   using finalizers_diff_t = finalizers_differ::diff_result;

   // PQ_FINALIZER_KEYS: a policy may name a post-quantum key for each of its finalizers (pq_keys, in the order of
   // finalizers, or empty). A policy without them keeps the exact bytes it had before the feature: its serialized form
   // is hashed into the finality digest. A policy with them is serialized with the top bit of the generation set,
   // followed by the keys after the finalizers. Generations are counters that never reach 2^31.
   constexpr uint32_t finalizer_policy_pq_marker = 0x80000000u;

   struct finalizer_policy_diff {
      uint32_t                         generation = 0; ///< sequentially incrementing version number
      uint64_t                         threshold = 0;  ///< vote weight threshold to finalize blocks
      finalizers_diff_t                finalizers_diff;
      std::vector<pq_fin_public_key>   pq_keys;        ///< the target policy's post-quantum keys, whole (not a diff)
   };

   struct finalizer_policy {
      uint32_t                         generation = 0; ///< sequentially incrementing version number
      uint64_t                         threshold = 0;  ///< vote weight threshold to finalize blocks
      std::vector<finalizer_authority> finalizers;     ///< Instant Finality voter set
      std::vector<pq_fin_public_key>   pq_keys;        ///< empty, or one post-quantum key per finalizer (PQ_FINALIZER_KEYS)

      bool requires_pq() const { return !pq_keys.empty(); }

      finalizer_policy_diff create_diff(const finalizer_policy& target) const {
         return {.generation = target.generation,
                 .threshold = target.threshold,
                 .finalizers_diff = finalizers_differ::diff(finalizers, target.finalizers),
                 .pq_keys = target.pq_keys};
      }

      template <typename X>
      requires std::same_as<std::decay_t<X>, finalizer_policy_diff>
      [[nodiscard]] finalizer_policy apply_diff(X&& diff) const {
         finalizer_policy result;
         result.generation = diff.generation;
         result.threshold = diff.threshold;
         auto copy = finalizers;
         result.pq_keys = diff.pq_keys;
         result.finalizers = finalizers_differ::apply_diff(std::move(copy), std::forward<X>(diff).finalizers_diff);
         return result;
      }

      // max accumulated weak weight before becoming weak_final
      uint64_t max_weak_sum_before_weak_final() const {
         // the init value sets the accumulator type: a plain 0 summed the uint64_t weights in int
         uint64_t sum = std::accumulate( finalizers.begin(), finalizers.end(), uint64_t{0},
            [](uint64_t acc, const finalizer_authority& f) {
               return acc + f.weight;
            }
         );

         return (sum - threshold);
      }

      auto operator<=>(const finalizer_policy&) const = default;
   };

   // This is used by SHiP and Deepmind which require public keys in string format.
   struct finalizer_policy_with_string_key {
      uint32_t                                         generation = 0;
      uint64_t                                         threshold = 0;
      std::vector<finalizer_authority_with_string_key> finalizers;

      finalizer_policy_with_string_key() = default;
      explicit finalizer_policy_with_string_key(const finalizer_policy& input)
         : generation(input.generation)
         , threshold(input.threshold)
      {
         finalizers.resize(input.finalizers.size());
         std::transform(
            input.finalizers.begin(),
            input.finalizers.end(),
            finalizers.begin(),
            [](const finalizer_authority& fin_authority) {
               return finalizer_authority_with_string_key(fin_authority); });
      }
   };

   using finalizer_policy_ptr = std::shared_ptr<finalizer_policy>;
   using finalizer_policy_diff_ptr = std::shared_ptr<finalizer_policy_diff>;

} /// eosio::chain

FC_REFLECT( eosio::chain::finalizers_diff_t, (remove_indexes)(insert_indexes) )
FC_REFLECT( eosio::chain::finalizer_policy_with_string_key, (generation)(threshold)(finalizers) )

// finalizer_policy and finalizer_policy_diff are not FC_REFLECTed: their binary form depends on whether they hold
// post-quantum keys (see finalizer_policy_pq_marker).
namespace eosio::chain {

   namespace detail {
      inline uint32_t pack_generation(uint32_t generation, bool pq) {
         FC_ASSERT(!(generation & finalizer_policy_pq_marker), "finalizer policy generation ${g} is too large", ("g", generation));
         return pq ? (generation | finalizer_policy_pq_marker) : generation;
      }
      inline void check_pq_keys(size_t num_finalizers, const std::vector<pq_fin_public_key>& pq_keys) {
         FC_ASSERT(pq_keys.empty() || pq_keys.size() == num_finalizers,
                   "a finalizer policy with post-quantum keys must have one per finalizer");
      }
   }

   template<typename Stream>
   Stream& operator<<(Stream& s, const finalizer_policy& p) {
      const bool pq = p.requires_pq();
      fc::raw::pack(s, detail::pack_generation(p.generation, pq));
      fc::raw::pack(s, p.threshold);
      fc::raw::pack(s, p.finalizers);
      if (pq)
         fc::raw::pack(s, p.pq_keys);
      return s;
   }
   template<typename Stream>
   Stream& operator>>(Stream& s, finalizer_policy& p) {
      uint32_t g = 0;
      fc::raw::unpack(s, g);
      p.generation = g & ~finalizer_policy_pq_marker;
      fc::raw::unpack(s, p.threshold);
      fc::raw::unpack(s, p.finalizers);
      p.pq_keys.clear();
      if (g & finalizer_policy_pq_marker) {
         fc::raw::unpack(s, p.pq_keys);
         FC_ASSERT(!p.pq_keys.empty(), "a finalizer policy marked as post-quantum has no post-quantum keys");
         detail::check_pq_keys(p.finalizers.size(), p.pq_keys);
      }
      return s;
   }

   template<typename Stream>
   Stream& operator<<(Stream& s, const finalizer_policy_diff& d) {
      const bool pq = !d.pq_keys.empty();
      fc::raw::pack(s, detail::pack_generation(d.generation, pq));
      fc::raw::pack(s, d.threshold);
      fc::raw::pack(s, d.finalizers_diff);
      if (pq)
         fc::raw::pack(s, d.pq_keys);
      return s;
   }
   template<typename Stream>
   Stream& operator>>(Stream& s, finalizer_policy_diff& d) {
      uint32_t g = 0;
      fc::raw::unpack(s, g);
      d.generation = g & ~finalizer_policy_pq_marker;
      fc::raw::unpack(s, d.threshold);
      fc::raw::unpack(s, d.finalizers_diff);
      d.pq_keys.clear();
      if (g & finalizer_policy_pq_marker) {
         fc::raw::unpack(s, d.pq_keys);
         FC_ASSERT(!d.pq_keys.empty(), "a finalizer policy diff marked as post-quantum has no post-quantum keys");
      }
      return s;
   }

} // namespace eosio::chain

// found by ADL from fc's variant templates
namespace eosio::chain {
   inline void to_variant(const finalizer_policy& p, fc::variant& v) {
      fc::mutable_variant_object mvo;
      mvo("generation", p.generation)("threshold", p.threshold)("finalizers", p.finalizers);
      if (p.requires_pq())
         mvo("pq_keys", p.pq_keys);
      v = std::move(mvo);
   }
   inline void from_variant(const fc::variant& v, finalizer_policy& p) {
      const auto& o = v.get_object();
      fc::from_variant(o["generation"], p.generation);
      fc::from_variant(o["threshold"], p.threshold);
      fc::from_variant(o["finalizers"], p.finalizers);
      p.pq_keys.clear();
      if (auto itr = o.find("pq_keys"); itr != o.end())
         fc::from_variant(itr->value(), p.pq_keys);
   }
   inline void to_variant(const finalizer_policy_diff& d, fc::variant& v) {
      fc::mutable_variant_object mvo;
      mvo("generation", d.generation)("threshold", d.threshold)("finalizers_diff", d.finalizers_diff);
      if (!d.pq_keys.empty())
         mvo("pq_keys", d.pq_keys);
      v = std::move(mvo);
   }
   inline void from_variant(const fc::variant& v, finalizer_policy_diff& d) {
      const auto& o = v.get_object();
      fc::from_variant(o["generation"], d.generation);
      fc::from_variant(o["threshold"], d.threshold);
      fc::from_variant(o["finalizers_diff"], d.finalizers_diff);
      d.pq_keys.clear();
      if (auto itr = o.find("pq_keys"); itr != o.end())
         fc::from_variant(itr->value(), d.pq_keys);
   }
} // namespace eosio::chain
