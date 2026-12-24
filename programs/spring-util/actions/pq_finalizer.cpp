#include "pq_finalizer.hpp"

#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/name.hpp>
#include <eosio/chain/pq_finalizer_key.hpp>

#include <fc/crypto/bls_public_key.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/io/raw.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>

using namespace eosio::chain;

namespace {

fc::crypto::private_key generate(const std::string& type) {
   using fc::crypto::private_key;
   namespace pq = fc::crypto::pq;
   if (type == "FNDSA512")  return private_key::generate<pq::fndsa512_private_key>();
   if (type == "FNDSA1024") return private_key::generate<pq::fndsa1024_private_key>();
   if (type == "MLDSA44")   return private_key::generate<pq::mldsa44_private_key>();
   if (type == "MLDSA65")   return private_key::generate<pq::mldsa65_private_key>();
   if (type == "MLDSA87")   return private_key::generate<pq::mldsa87_private_key>();
   if (type == "MAYO1")     return private_key::generate<pq::mayo1_private_key>();
   if (type == "MAYO2")     return private_key::generate<pq::mayo2_private_key>();
   FC_THROW("unknown finalizer key type ${t}", ("t", type));
}

// The private key in a file: alone on its line, or as `create key` writes it ("Private key: PVT_...")
std::string read_private_key(const std::string& path) {
   std::ifstream in(path);
   FC_ASSERT(in.is_open(), "failed to open file ${f}", ("f", path));
   std::string found, word;
   while (in >> word) {
      if (!word.starts_with("PVT_") || word.starts_with("PVT_BLS_"))
         continue;
      FC_ASSERT(found.empty(), "file ${f} holds more than one private key", ("f", path));
      found = word;
   }
   FC_ASSERT(!found.empty(), "file ${f} holds no post-quantum private key (PVT_...)", ("f", path));
   return found;
}

} // namespace

void pq_finalizer_actions::setup(CLI::App& app) {
   // callback helper with error code handling
   auto err_guard = [this](int (pq_finalizer_actions::*fun)()) {
      try {
         int rc = (this->*fun)();
         if(rc) throw(CLI::RuntimeError(rc));
      } catch(...) {
         print_exception();
         throw(CLI::RuntimeError(-1));
      }
   };

   // main command
   auto* sub = app.add_subcommand("pq-finalizer", "Post-quantum finalizer key utility (prototype)");
   sub->require_subcommand();

   auto create = sub->add_subcommand("create", "Create post-quantum finalizer items");
   create->require_subcommand();

   // sub-subcommand - key
   auto* key = create->add_subcommand("key", "Create a new post-quantum finalizer keypair and print the public and private keys")->callback([err_guard]() { err_guard(&pq_finalizer_actions::create_key); });
   key->add_option("--key-type", opt->key_type, "FNDSA512, FNDSA1024, MLDSA44, MLDSA65 or MLDSA87 (FNDSA is pre-standard); for measurement only: MAYO1, MAYO2")->capture_default_str();
   key->add_option("-f,--file", opt->key_file, "Name of file to write private/public key output to. (Must be set, unless \"--to-console\" is passed)");
   key->add_flag("--to-console", opt->print_console, "Print private/public keys to console.");

   // sub-subcommand - proof
   auto* proof = create->add_subcommand("proof", "Create the proof of possession that the system contract's action regfinpqkey asks for")->callback([err_guard]() { err_guard(&pq_finalizer_actions::create_proof); });
   proof->add_option("-f,--file", opt->key_file, "Name of file storing the post-quantum private key, as written by \"create key\"")->required();
   proof->add_option("--finalizer", opt->finalizer, "Account of the producer that registers the key")->required();
   proof->add_option("--bls-key", opt->bls_public_key, "The registered finalizer key (PUB_BLS_...) to bind the post-quantum key to")->required();
   proof->add_option("--system-account", opt->system_account, "Account of the system contract")->capture_default_str();
}

int pq_finalizer_actions::create_key() {
   if (opt->key_file.empty() == !opt->print_console) {
      std::cerr << "ERROR: Either indicate a file using \"-f, --file\" or pass \"--to-console\", and not both\n";
      return -1;
   }

   const auto private_key = generate(opt->key_type).to_string({});
   const std::string out_str = "Private key: " + private_key + "\n" +
                               "Finalizer key: " + pq_fin_private_key{private_key}.get_public_key().to_string() + "\n";
   if (opt->print_console) {
      std::cout << out_str;
      return 0;
   }

   // a private key: for its owner only, and never in place of another one
   if (std::filesystem::exists(opt->key_file)) {
      std::cerr << "ERROR: file " << opt->key_file << " exists already\n";
      return -1;
   }
   std::ofstream out(opt->key_file);
   std::filesystem::permissions(opt->key_file, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
   out << out_str << std::flush;
   if (!out) {
      std::cerr << "ERROR: failed to write file " << opt->key_file << "\n";
      return -1;
   }
   std::cout << "saved keys to " << opt->key_file << "\n";
   return 0;
}

int pq_finalizer_actions::create_proof() {
   const std::string private_key_str = read_private_key(opt->key_file);
   std::optional<fc::crypto::private_key> private_key;
   pq_fin_public_key public_key;
   try {
      private_key.emplace(private_key_str);
      public_key = pq_fin_private_key{private_key_str}.get_public_key(); // refuses types that cannot be finalizer keys
   } catch (const fc::exception&) { // its message may hold the key
      std::cerr << "ERROR: the private key in " << opt->key_file << " is not of a type that a finalizer can use\n";
      return -1;
   }

   // what eosio.system checks: the key's signature over sha256 of these, packed one after the other
   const fc::crypto::blslib::bls_public_key bls(opt->bls_public_key);
   const auto& bls_bytes = bls.affine_non_montgomery_le();
   fc::sha256::encoder enc;
   fc::raw::pack(enc, std::string("regfinpqkey"));
   fc::raw::pack(enc, name(opt->system_account));
   fc::raw::pack(enc, name(opt->finalizer));
   fc::raw::pack(enc, std::vector<char>(bls_bytes.begin(), bls_bytes.end()));

   std::cout << "Proof of Possession: " << private_key->sign(enc.result()).to_string({}) << "\n";
   std::cout << "Finalizer key: " << public_key.to_string() << "\n";
   return 0;
}
