#include <boost/test/unit_test.hpp>

#include <fc/crypto/base58.hpp>
#include <fc/exception/exception.hpp>

#include <chrono>
#include <random>
#include <string>
#include <vector>

namespace {

const char* alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// byte-at-a-time reference (the textbook algorithm); slow but obviously correct
std::string ref_encode(const std::vector<char>& in) {
   size_t zeros = 0;
   while (zeros < in.size() && in[zeros] == 0) ++zeros;
   std::vector<unsigned char> b58;   // little endian base-58 digits
   for (size_t i = zeros; i < in.size(); ++i) {
      int carry = static_cast<unsigned char>(in[i]);
      for (auto& d : b58) {
         carry += 256 * d;
         d     = carry % 58;
         carry /= 58;
      }
      while (carry) {
         b58.push_back(carry % 58);
         carry /= 58;
      }
   }
   std::string out(zeros, '1');
   for (auto it = b58.rbegin(); it != b58.rend(); ++it) out += alphabet[*it];
   return out;
}

std::vector<char> ref_decode(const std::string& s) {
   size_t zeros = 0;
   while (zeros < s.size() && s[zeros] == '1') ++zeros;
   std::vector<unsigned char> b256;   // little endian bytes
   for (size_t i = zeros; i < s.size(); ++i) {
      int carry = static_cast<int>(std::string(alphabet).find(s[i]));
      for (auto& b : b256) {
         carry += 58 * b;
         b     = carry & 0xff;
         carry >>= 8;
      }
      while (carry) {
         b256.push_back(carry & 0xff);
         carry >>= 8;
      }
   }
   std::vector<char> out(zeros, 0);
   for (auto it = b256.rbegin(); it != b256.rend(); ++it) out.push_back(static_cast<char>(*it));
   return out;
}

std::vector<char> unhex(const std::string& h) {
   std::vector<char> out;
   for (size_t i = 0; i < h.size(); i += 2) out.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
   return out;
}

} // namespace

BOOST_AUTO_TEST_SUITE(base58)

// Bitcoin Core's base58_encode_decode vectors
BOOST_AUTO_TEST_CASE(known_vectors) try {
   const std::vector<std::pair<std::string, std::string>> v = {
      {"", ""},
      {"61", "2g"},
      {"626262", "a3gV"},
      {"636363", "aPEr"},
      {"73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"},
      {"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
      {"516b6fcd0f", "ABnLTmg"},
      {"bf4f89001e670274dd", "3SEo3LWLoPntC"},
      {"572e4794", "3EFU7m"},
      {"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
      {"10c8511e", "Rt5zm"},
      {"00000000000000000000", "1111111111"},
   };
   for (const auto& [hex, b58] : v) {
      const auto bytes = unhex(hex);
      BOOST_CHECK_EQUAL(fc::to_base58(bytes.data(), bytes.size(), {}), b58);
      BOOST_CHECK(fc::from_base58(b58) == bytes);
   }
} FC_LOG_AND_RETHROW();

// random inputs of many lengths, with and without leading zero bytes, against the reference
BOOST_AUTO_TEST_CASE(matches_reference) try {
   std::mt19937 rng(20261206);
   std::vector<size_t> lengths;
   for (size_t n = 0; n <= 80; ++n) lengths.push_back(n);
   for (size_t n : {127, 128, 129, 255, 256, 257, 1000, 1953, 3309, 5262, 7889}) lengths.push_back(n);
   for (size_t n : lengths) {
      for (int lead : {0, 1, 3}) {
         for (int rep = 0; rep < (n > 1000 ? 1 : 4); ++rep) {
            std::vector<char> in(n);
            for (auto& c : in) c = static_cast<char>(rng());
            for (int i = 0; i < lead && i < int(n); ++i) in[i] = 0;
            if (rep == 1 && n > 0) in[n - 1] = 0;   // trailing zero byte
            if (rep == 2) std::fill(in.begin(), in.end(), char(0xff));
            const auto s = fc::to_base58(in.data(), in.size(), {});
            BOOST_REQUIRE_MESSAGE(s == ref_encode(in), "encode mismatch, length " << n);
            BOOST_REQUIRE_MESSAGE(fc::from_base58(s) == in, "decode mismatch, length " << n);
            BOOST_REQUIRE_MESSAGE(ref_decode(s) == in, "reference decode mismatch, length " << n);
         }
      }
   }
} FC_LOG_AND_RETHROW();

// whitespace and invalid characters behave as before
BOOST_AUTO_TEST_CASE(parsing_rules) try {
   BOOST_CHECK(fc::from_base58("  2g") == unhex("61"));
   BOOST_CHECK(fc::from_base58("2g  \n") == unhex("61"));
   BOOST_CHECK(fc::from_base58("") == std::vector<char>{});
   BOOST_CHECK(fc::from_base58("111") == std::vector<char>(3, 0));
   BOOST_CHECK_THROW(fc::from_base58("2g0"), fc::parse_error_exception);   // '0' is not in the alphabet
   BOOST_CHECK_THROW(fc::from_base58("2gI"), fc::parse_error_exception);
   BOOST_CHECK_THROW(fc::from_base58("2 g"), fc::parse_error_exception);
   BOOST_CHECK_THROW(fc::from_base58("2g-"), fc::parse_error_exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(long_strings_are_fast) try {
   std::vector<char> in(7889);
   std::mt19937 rng(7);
   for (auto& c : in) c = static_cast<char>(rng());
   auto t0 = std::chrono::steady_clock::now();
   const auto s = fc::to_base58(in.data(), in.size(), {});
   auto t1 = std::chrono::steady_clock::now();
   BOOST_CHECK(fc::from_base58(s) == in);
   auto t2 = std::chrono::steady_clock::now();
   auto ms = [](auto d) { return std::chrono::duration<double, std::milli>(d).count(); };
   BOOST_TEST_MESSAGE("7889 bytes: encode " << ms(t1 - t0) << " ms, decode " << ms(t2 - t1) << " ms");
   BOOST_CHECK_LT(ms(t1 - t0), 50.0);   // was ~250 ms with the bignum version
   BOOST_CHECK_LT(ms(t2 - t1), 50.0);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
