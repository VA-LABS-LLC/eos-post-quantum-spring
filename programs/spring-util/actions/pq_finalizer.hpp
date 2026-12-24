#include "subcommand.hpp"

#include <string>

struct pq_finalizer_options {
   std::string key_type = "FNDSA512";
   std::string key_file;       // key: file to write to; proof: file with the post-quantum private key
   std::string finalizer;
   std::string bls_public_key;
   std::string system_account = "eosio";

   // flags
   bool print_console{false};
};

// Keys and proofs for a producer that registers a post-quantum finalizer key (PQ_FINALIZER_KEYS, prototype)
class pq_finalizer_actions : public sub_command<pq_finalizer_options> {
public:
   void setup(CLI::App& app);

protected:
   int create_key();
   int create_proof();
};
