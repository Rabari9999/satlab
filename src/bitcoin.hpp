#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace satlab {
using Bytes = std::vector<std::uint8_t>;
constexpr std::uint64_t max_money = 2'100'000'000'000'000;
struct Input {
    std::string txid;
    std::uint32_t index;
    Bytes script;
    std::uint32_t sequence;
    std::vector<Bytes> witness;
};
struct Output {
    std::uint64_t value;
    Bytes script;
};
struct Transaction {
    std::uint32_t version;
    std::vector<Input> inputs;
    std::vector<Output> outputs;
    std::uint32_t locktime;
    bool segwit;
    std::string txid, wtxid;
    std::size_t size, stripped_size, weight, vsize;
};
struct Coin {
    std::string txid;
    std::uint32_t index;
    Output output;
};
struct Plan {
    std::vector<Coin> coins;
    std::uint64_t fee, change, vsize;
    Bytes unsigned_tx, psbt;
};
struct Psbt {
    Transaction tx;
    std::vector<std::optional<Output>> prevouts;
    std::optional<std::uint64_t> fee;
};
Bytes unhex(const std::string& text);
std::string hex(const Bytes& bytes);
std::string base64(const Bytes& bytes);
Bytes unbase64(const std::string& text);
std::string script_type(const Bytes& script);
Transaction parse_transaction(const Bytes& raw);
Psbt parse_psbt(const Bytes& raw);
Plan plan_payment(const std::vector<Coin>& coins, std::uint64_t amount, std::uint64_t fee_rate,
                  const Bytes& destination, const Bytes& change_script, bool smallest_first = false);
std::string transaction_json(const Transaction& tx);
std::string psbt_json(const Psbt& psbt);
std::string plan_json(const Plan& plan);
}
