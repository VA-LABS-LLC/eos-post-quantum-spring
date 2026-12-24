// trx_load: signs a set of token transfers first, then sends them to a node's p2p port at a fixed rate.
// trx_generator signs while it sends, which is too slow a source for the post-quantum signature types.
//
//   trx_load --chain-id <id> --ref-block-id <id> --keys <file: "account private_key" per line> --count N --rate N
//            [--threads N] [--port N] [--to eosio] [--contract eosio.token] [--symbol 4,EOS]
//
// Prints "ready" when everything is signed, waits for a line on stdin, sends, prints "sent".
#include <eosio/chain/asset.hpp>
#include <eosio/chain/config.hpp>
#include <eosio/chain/transaction.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/io/raw.hpp>
#include <boost/asio.hpp>
#include <boost/program_options.hpp>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iostream>
#include <thread>

namespace bpo = boost::program_options;
using namespace eosio::chain;

static constexpr uint32_t packed_trx_which = 8; // packed_transaction in net_message

static std::vector<char> message(const packed_transaction& trx) {
   const uint32_t payload = fc::raw::pack_size(unsigned_int(packed_trx_which)) + fc::raw::pack_size(trx);
   std::vector<char> out(sizeof(payload) + payload);
   fc::datastream<char*> ds(out.data(), out.size());
   ds.write(reinterpret_cast<const char*>(&payload), sizeof(payload));
   fc::raw::pack(ds, unsigned_int(packed_trx_which));
   fc::raw::pack(ds, trx);
   return out;
}

int main(int argc, char** argv) try {
   std::string chain_id, ref_block, keys_file, to, contract, sym;
   uint32_t count = 0, rate = 0, threads = 1;
   uint16_t port = 9876;
   bpo::options_description cli("trx_load");
   cli.add_options()
      ("chain-id", bpo::value(&chain_id)->required(), "")
      ("ref-block-id", bpo::value(&ref_block)->required(), "")
      ("keys", bpo::value(&keys_file)->required(), "file of \"account private_key\" lines")
      ("count", bpo::value(&count)->required(), "")
      ("rate", bpo::value(&rate)->required(), "transactions per second")
      ("threads", bpo::value(&threads)->default_value(1), "signing threads")
      ("port", bpo::value(&port)->default_value(9876), "")
      ("to", bpo::value(&to)->default_value("eosio"), "")
      ("contract", bpo::value(&contract)->default_value("eosio.token"), "")
      ("symbol", bpo::value(&sym)->default_value("4,EOS"), "");
   bpo::variables_map vm;
   bpo::store(bpo::parse_command_line(argc, argv, cli), vm);
   bpo::notify(vm);

   std::vector<std::pair<name, fc::crypto::private_key>> senders;
   std::ifstream in(keys_file);
   for (std::string account, key; in >> account >> key;)
      senders.emplace_back(name(account), fc::crypto::private_key(key));
   FC_ASSERT(!senders.empty() && threads && rate, "no keys, no threads or no rate");

   const chain_id_type id(chain_id);
   const block_id_type ref(ref_block);
   const symbol token = symbol::from_string(sym);
   const fc::time_point_sec expiration{fc::time_point::now() + fc::seconds(3500)};

   std::vector<std::vector<char>> messages(count);
   std::atomic<uint32_t> next = 0;
   std::vector<std::thread> signers;
   for (uint32_t t = 0; t < threads; ++t)
      signers.emplace_back([&] {
         for (uint32_t i; (i = next++) < count;) {
            const auto& [from, key] = senders[i % senders.size()];
            signed_transaction trx;
            trx.expiration = expiration;
            trx.set_reference_block(ref);
            // the amount makes every transaction of a sender different
            trx.actions.emplace_back(std::vector<permission_level>{{from, eosio::chain::config::active_name}}, name(contract), "transfer"_n,
                                     fc::raw::pack<name>(from, name(to), asset(1 + i / senders.size(), token), std::string()));
            trx.sign(key, id);
            messages[i] = message(packed_transaction(std::move(trx), packed_transaction::compression_type::none));
         }
      });
   for (auto& t : signers) t.join();
   std::cout << "ready" << std::endl;
   std::string line;
   std::getline(std::cin, line);

   boost::asio::io_context ctx;
   boost::asio::ip::tcp::socket socket(ctx);
   socket.connect({boost::asio::ip::make_address("127.0.0.1"), port});
   const auto start = std::chrono::steady_clock::now();
   for (uint32_t sent = 0; sent < count;) {
      const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
      for (const uint32_t due = std::min<double>(count, s * rate); sent < due; ++sent)
         boost::asio::write(socket, boost::asio::buffer(messages[sent]));
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
   }
   std::cout << "sent in " << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() << " s" << std::endl;
   std::getline(std::cin, line); // keep the connection open until told to stop
   return 0;
} catch (const fc::exception& e) {
   std::cerr << e.name() << std::endl; // not the message: it could hold a key
   return 1;
} catch (const std::exception& e) {
   std::cerr << e.what() << std::endl;
   return 1;
}
