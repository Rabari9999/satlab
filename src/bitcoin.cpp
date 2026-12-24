#include "bitcoin.hpp"
#include <algorithm>
#include <array>
#include <limits>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <set>
#include <sstream>
#include <stdexcept>

namespace satlab {
namespace {
constexpr std::size_t max_blob = 4'000'000;
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
class Reader {
    const Bytes& data;
    std::size_t cursor = 0;
public:
    explicit Reader(const Bytes& bytes) : data(bytes) { require(bytes.size() <= max_blob, "input exceeds 4 MB"); }
    std::size_t remaining() const { return data.size() - cursor; }
    std::uint8_t peek() const { require(remaining() > 0, "truncated data"); return data[cursor]; }
    std::uint64_t le(unsigned width) {
        require(width <= 8 && remaining() >= width, "truncated integer");
        std::uint64_t result = 0;
        for (unsigned i = 0; i < width; ++i) result |= std::uint64_t(data[cursor++]) << (i * 8);
        return result;
    }
    Bytes take(std::size_t count) {
        require(remaining() >= count, "truncated bytes");
        Bytes result(data.begin() + cursor, data.begin() + cursor + count);
        cursor += count;
        return result;
    }
    std::uint64_t compact() {
        auto head = le(1);
        if (head < 253) return head;
        unsigned width = head == 253 ? 2 : head == 254 ? 4 : 8;
        auto value = le(width);
        require(value >= (width == 2 ? 253ULL : width == 4 ? 65536ULL : 4294967296ULL), "non-canonical CompactSize");
        return value;
    }
    Bytes varbytes() { auto length = compact(); require(length <= remaining(), "truncated field"); return take(static_cast<std::size_t>(length)); }
};
void append(Bytes& destination, const Bytes& source) { destination.insert(destination.end(), source.begin(), source.end()); }
void le(Bytes& destination, std::uint64_t value, unsigned width) {
    for (unsigned i = 0; i < width; ++i) destination.push_back(static_cast<std::uint8_t>(value >> (8*i)));
}
void compact(Bytes& destination, std::uint64_t value) {
    if (value < 253) { le(destination, value, 1); return; }
    unsigned width = value <= 0xffff ? 2 : value <= 0xffffffff ? 4 : 8;
    le(destination, width == 2 ? 253 : width == 4 ? 254 : 255, 1);
    le(destination, value, width);
}
void varbytes(Bytes& destination, const Bytes& bytes) { compact(destination, bytes.size()); append(destination, bytes); }
std::uint64_t money_add(std::uint64_t left, std::uint64_t right) {
    require(left <= max_money && right <= max_money - left, "amount outside Bitcoin money range");
    return left + right;
}
std::string hash256(const Bytes& bytes) {
    Bytes hash(32), second(32);
    SHA256(bytes.data(), bytes.size(), hash.data());
    SHA256(hash.data(), hash.size(), second.data());
    std::reverse(second.begin(), second.end());
    return hex(second);
}
Bytes serialize_output(const Output& output) {
    Bytes raw; le(raw, output.value, 8); varbytes(raw, output.script); return raw;
}
Output read_output(Reader& reader) {
    auto value = reader.le(8);
    require(value <= max_money, "output value outside Bitcoin money range");
    return {value, reader.varbytes()};
}
Bytes serialize_stripped(const Transaction& tx) {
    Bytes raw; le(raw, tx.version, 4); compact(raw, tx.inputs.size());
    for (const auto& input : tx.inputs) {
        auto hash = unhex(input.txid); std::reverse(hash.begin(), hash.end()); append(raw, hash);
        le(raw, input.index, 4); varbytes(raw, input.script); le(raw, input.sequence, 4);
    }
    compact(raw, tx.outputs.size());
    for (const auto& output : tx.outputs) append(raw, serialize_output(output));
    le(raw, tx.locktime, 4); return raw;
}
using Map = std::vector<std::pair<Bytes, Bytes>>;
Map read_map(Reader& reader) {
    Map result; std::set<Bytes> keys;
    while (true) {
        auto key = reader.varbytes();
        if (key.empty()) return result;
        require(keys.insert(key).second, "duplicate PSBT key");
        result.emplace_back(key, reader.varbytes());
    }
}
const Bytes* field(const Map& map, std::uint8_t type) {
    for (const auto& [key,value] : map) if (key == Bytes{type}) return &value;
    return nullptr;
}
void pair(Bytes& raw, std::uint8_t type, const Bytes& value) { varbytes(raw, Bytes{type}); varbytes(raw, value); }
std::string output_json(const Output& output) {
    return "{\"value_sats\":" + std::to_string(output.value) + ",\"script\":\"" + hex(output.script) + "\",\"type\":\"" + script_type(output.script) + "\"}";
}
std::uint32_t bech32_polymod(const std::vector<std::uint8_t>& values) {
    static constexpr std::array<std::uint32_t, 5> generator{
        0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
    };
    std::uint32_t chk = 1;
    for (auto v : values) {
        std::uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffffu) << 5) ^ v;
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1u) chk ^= generator[static_cast<std::size_t>(i)];
        }
    }
    return chk;
}
std::vector<std::uint8_t> bech32_hrp_expand(const std::string& hrp) {
    std::vector<std::uint8_t> out;
    out.reserve(hrp.size() * 2 + 1);
    for (char c : hrp) out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c) >> 5));
    out.push_back(0);
    for (char c : hrp) out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c) & 31));
    return out;
}
bool convert_bits(const std::vector<std::uint8_t>& in, unsigned frombits, unsigned tobits, bool pad, std::vector<std::uint8_t>& out) {
    std::uint32_t acc = 0;
    unsigned bits = 0;
    const std::uint32_t maxv = (1u << tobits) - 1u;
    const std::uint32_t max_acc = (1u << (frombits + tobits - 1u)) - 1u;
    for (auto value : in) {
        if ((value >> frombits) != 0) return false;
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push_back(static_cast<std::uint8_t>((acc >> bits) & maxv));
        }
    }
    if (pad) {
        if (bits > 0) out.push_back(static_cast<std::uint8_t>((acc << (tobits - bits)) & maxv));
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv) != 0) {
        return false;
    }
    return true;
}
const char* opcode_name(std::uint8_t op) {
    switch (op) {
        case 0x00: return "OP_0";
        case 0x4f: return "OP_1NEGATE";
        case 0x51: return "OP_1"; case 0x52: return "OP_2"; case 0x53: return "OP_3"; case 0x54: return "OP_4";
        case 0x55: return "OP_5"; case 0x56: return "OP_6"; case 0x57: return "OP_7"; case 0x58: return "OP_8";
        case 0x59: return "OP_9"; case 0x5a: return "OP_10"; case 0x5b: return "OP_11"; case 0x5c: return "OP_12";
        case 0x5d: return "OP_13"; case 0x5e: return "OP_14"; case 0x5f: return "OP_15"; case 0x60: return "OP_16";
        case 0x61: return "OP_NOP"; case 0x63: return "OP_IF"; case 0x64: return "OP_NOTIF"; case 0x67: return "OP_ELSE";
        case 0x68: return "OP_ENDIF"; case 0x69: return "OP_VERIFY"; case 0x6a: return "OP_RETURN";
        case 0x6b: return "OP_TOALTSTACK"; case 0x6c: return "OP_FROMALTSTACK"; case 0x6e: return "OP_2DUP";
        case 0x75: return "OP_DROP"; case 0x76: return "OP_DUP"; case 0x77: return "OP_NIP"; case 0x78: return "OP_OVER";
        case 0x7c: return "OP_SWAP"; case 0x82: return "OP_SIZE"; case 0x87: return "OP_EQUAL"; case 0x88: return "OP_EQUALVERIFY";
        case 0x93: return "OP_ADD"; case 0x94: return "OP_SUB"; case 0xa5: return "OP_WITHIN";
        case 0xa9: return "OP_HASH160"; case 0xaa: return "OP_HASH256"; case 0xac: return "OP_CHECKSIG";
        case 0xad: return "OP_CHECKSIGVERIFY"; case 0xae: return "OP_CHECKMULTISIG"; case 0xaf: return "OP_CHECKMULTISIGVERIFY";
        case 0xb1: return "OP_CHECKLOCKTIMEVERIFY"; case 0xb2: return "OP_CHECKSEQUENCEVERIFY"; case 0xba: return "OP_CHECKSIGADD";
        default: return nullptr;
    }
}
}

Bytes unhex(const std::string& text) {
    require(text.size() % 2 == 0 && text.size() <= max_blob*2, "invalid hex length");
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("invalid hex digit");
    };
    Bytes result; result.reserve(text.size()/2);
    for (std::size_t i = 0; i < text.size(); i += 2) result.push_back(static_cast<std::uint8_t>(digit(text[i])*16+digit(text[i+1])));
    return result;
}
std::string hex(const Bytes& bytes) {
    static constexpr char alphabet[] = "0123456789abcdef";
    std::string result; result.reserve(bytes.size()*2);
    for (auto b : bytes) { result.push_back(alphabet[b>>4]); result.push_back(alphabet[b&15]); }
    return result;
}
std::string base64(const Bytes& bytes) {
    std::string result(4*((bytes.size()+2)/3)+1, '\0');
    auto length = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(result.data()), bytes.data(), static_cast<int>(bytes.size()));
    result.resize(static_cast<std::size_t>(length)); return result;
}
Bytes unbase64(const std::string& text) {
    require(!text.empty() && text.size()%4 == 0 && text.size() <= 6'000'000, "invalid Base64 length");
    Bytes bytes(text.size()/4*3);
    auto length = EVP_DecodeBlock(bytes.data(), reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()));
    require(length >= 0, "invalid Base64 alphabet");
    if (text.ends_with("==")) length -= 2; else if (text.ends_with("=")) --length;
    require(length >= 0, "invalid Base64 padding"); bytes.resize(static_cast<std::size_t>(length));
    require(base64(bytes) == text, "non-canonical Base64"); return bytes;
}
std::string script_type(const Bytes& s) {
    if (s.size()==25 && s[0]==0x76 && s[1]==0xa9 && s[2]==20 && s[23]==0x88 && s[24]==0xac) return "P2PKH";
    if (s.size()==23 && s[0]==0xa9 && s[1]==20 && s[22]==0x87) return "P2SH";
    if (s.size()==22 && s[0]==0 && s[1]==20) return "P2WPKH";
    if (s.size()==34 && s[0]==0 && s[1]==32) return "P2WSH";
    if (s.size()==34 && s[0]==0x51 && s[1]==32) return "P2TR";
    if (!s.empty() && s[0]==0x6a) return "OP_RETURN";
    return "unknown";
}
bool is_coinbase_input(const Input& input) {
    return input.index == 0xffffffffu && input.txid == std::string(64, '0');
}
bool is_coinbase(const Transaction& tx) {
    return tx.inputs.size() == 1 && is_coinbase_input(tx.inputs.front());
}
bool is_rbf_signaling(const Transaction& tx) {
    for (const auto& input : tx.inputs) {
        if (input.sequence < 0xfffffffeu) return true;
    }
    return false;
}
std::string locktime_kind(std::uint32_t locktime) {
    if (locktime == 0) return "none";
    return locktime < 500'000'000u ? "block_height" : "unix_timestamp";
}
RelativeLocktime decode_relative_locktime(std::uint32_t version, std::uint32_t sequence) {
    if (version < 2 || (sequence & (1u << 31)) != 0) return {false, false, 0};
    const bool is_time = (sequence & (1u << 22)) != 0;
    const std::uint32_t raw = sequence & 0xffffu;
    return {true, is_time, is_time ? raw * 512u : raw};
}
std::uint64_t dust_threshold_sats(const Bytes& script) {
    const auto type = script_type(script);
    if (type == "OP_RETURN") return 0;
    if (type == "P2WPKH") return 294;
    if (type == "P2WSH") return 330;
    if (type == "P2TR") return 330;
    if (type == "P2SH") return 540;
    return 546;
}
bool is_dust_output(const Output& output) {
    const auto type = script_type(output.script);
    if (type == "OP_RETURN") return false;
    return output.value < dust_threshold_sats(output.script);
}
std::string disassemble_script(const Bytes& script) {
    std::ostringstream out;
    std::size_t i = 0;
    bool first = true;
    auto sep = [&]() { if (!first) out << ' '; first = false; };
    while (i < script.size()) {
        const std::uint8_t op = script[i++];
        if (op >= 0x01 && op <= 0x4b) {
            sep();
            const std::size_t len = op;
            if (len > script.size() - i) { out << "[truncated push " << len << "]"; break; }
            out << hex(Bytes(script.begin() + static_cast<std::ptrdiff_t>(i), script.begin() + static_cast<std::ptrdiff_t>(i + len)));
            i += len;
        } else if (op == 0x4c || op == 0x4d || op == 0x4e) {
            sep();
            const std::size_t width = (op == 0x4c) ? 1 : (op == 0x4d ? 2 : 4);
            if (width > script.size() - i) { out << "[truncated pushdata]"; break; }
            std::size_t len = 0;
            for (std::size_t b = 0; b < width; ++b) len |= std::size_t(script[i++]) << (b * 8);
            if (len > script.size() - i) { out << "[truncated pushdata " << len << "]"; break; }
            out << hex(Bytes(script.begin() + static_cast<std::ptrdiff_t>(i), script.begin() + static_cast<std::ptrdiff_t>(i + len)));
            i += len;
        } else {
            sep();
            if (const char* name = opcode_name(op)) out << name;
            else out << "OP_UNKNOWN_0x" << hex(Bytes{op});
        }
    }
    return out.str();
}
std::string encode_bech32_address(const Bytes& script, const std::string& hrp) {
    require(!hrp.empty() && hrp.size() <= 83, "invalid bech32 HRP");
    const auto type = script_type(script);
    std::uint8_t version = 0;
    Bytes program;
    if (type == "P2WPKH") {
        version = 0;
        program.assign(script.begin() + 2, script.end());
    } else if (type == "P2WSH") {
        version = 0;
        program.assign(script.begin() + 2, script.end());
    } else if (type == "P2TR") {
        version = 1;
        program.assign(script.begin() + 2, script.end());
    } else {
        return "";
    }
    std::vector<std::uint8_t> data;
    data.push_back(version);
    require(convert_bits(program, 8, 5, true, data), "failed to encode witness program");
    const std::uint32_t spec = (version == 0) ? 1u : 0x2bc830a3u;
    auto values = bech32_hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    values.resize(values.size() + 6, 0);
    const std::uint32_t polymod = bech32_polymod(values) ^ spec;
    static constexpr char charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::string result = hrp + "1";
    for (auto d : data) result.push_back(charset[d]);
    for (int i = 0; i < 6; ++i) result.push_back(charset[(polymod >> (5 * (5 - i))) & 31u]);
    return result;
}
Transaction parse_transaction(const Bytes& raw) {
    Reader reader(raw); Transaction tx{}; tx.version = static_cast<std::uint32_t>(reader.le(4));
    if (reader.peek() == 0) {
        reader.le(1); require(reader.le(1) == 1, "unsupported witness flag"); tx.segwit = true;
    }
    auto inputs = reader.compact(); require(inputs > 0 && inputs <= reader.remaining()/41, "invalid input count");
    for (std::uint64_t i=0; i<inputs; ++i) {
        auto hash = reader.take(32); std::reverse(hash.begin(), hash.end());
        auto index = static_cast<std::uint32_t>(reader.le(4)); auto script = reader.varbytes();
        auto sequence = static_cast<std::uint32_t>(reader.le(4));
        tx.inputs.push_back({hex(hash), index, script, sequence, {}});
    }
    auto outputs = reader.compact(); require(outputs > 0 && outputs <= reader.remaining()/9, "invalid output count");
    std::uint64_t total = 0;
    for (std::uint64_t i=0; i<outputs; ++i) { auto output = read_output(reader); total = money_add(total, output.value); tx.outputs.push_back(std::move(output)); }
    if (tx.segwit) {
        bool witness_present = false;
        for (auto& input : tx.inputs) {
            auto count = reader.compact(); require(count <= reader.remaining(), "invalid witness count");
            witness_present |= count != 0;
            for (std::uint64_t j=0; j<count; ++j) input.witness.push_back(reader.varbytes());
        }
        require(witness_present, "superfluous witness serialization");
    }
    tx.locktime = static_cast<std::uint32_t>(reader.le(4)); require(reader.remaining()==0, "trailing transaction bytes");
    auto stripped = serialize_stripped(tx);
    tx.size=raw.size(); tx.stripped_size=stripped.size(); tx.weight=tx.stripped_size*3+tx.size; tx.vsize=(tx.weight+3)/4;
    tx.txid=hash256(stripped); tx.wtxid=hash256(raw); return tx;
}
Psbt parse_psbt(const Bytes& raw) {
    Reader reader(raw); require(reader.take(5)==Bytes({0x70,0x73,0x62,0x74,0xff}), "invalid PSBT magic");
    auto global = read_map(reader); const auto* version=field(global,0xfb);
    require(!version || *version==Bytes(4,0), "only PSBT v0 is supported");
    const auto* unsigned_tx=field(global,0); require(unsigned_tx, "PSBT unsigned transaction missing");
    Psbt result{parse_transaction(*unsigned_tx),{},std::nullopt};
    require(!result.tx.segwit, "PSBT unsigned transaction contains witness");
    std::uint64_t total_inputs=0, total_outputs=0; bool all_prevouts=true;
    for (const auto& input : result.tx.inputs) {
        require(input.script.empty(), "PSBT unsigned transaction has scriptSig");
        auto map = read_map(reader); std::optional<Output> prevout;
        if (const auto* value=field(map,0)) {
            auto previous = parse_transaction(*value); require(previous.txid==input.txid && input.index<previous.outputs.size(), "PSBT previous transaction mismatch");
            prevout=previous.outputs[input.index];
        }
        if (const auto* value=field(map,1)) {
            Reader output_reader(*value); auto witness_output=read_output(output_reader); require(output_reader.remaining()==0, "trailing witness UTXO bytes");
            require(!prevout || (prevout->value==witness_output.value && prevout->script==witness_output.script), "inconsistent PSBT UTXOs");
            prevout=witness_output;
        }
        if (prevout) total_inputs=money_add(total_inputs,prevout->value); else all_prevouts=false;
        result.prevouts.push_back(prevout);
    }
    for (std::size_t i=0; i<result.tx.outputs.size(); ++i) { read_map(reader); total_outputs=money_add(total_outputs,result.tx.outputs[i].value); }
    require(reader.remaining()==0, "trailing PSBT bytes");
    if (all_prevouts) { require(total_inputs>=total_outputs, "PSBT outputs exceed input value"); result.fee=total_inputs-total_outputs; }
    return result;
}
Plan plan_payment(const std::vector<Coin>& coins, std::uint64_t amount, std::uint64_t rate,
                  const Bytes& destination, const Bytes& change_script, bool smallest_first) {
    require(!coins.empty() && coins.size()<=1000, "expected 1 to 1000 UTXOs");
    require(amount>=294 && amount<=max_money && rate>0 && rate<=100000, "invalid amount or fee rate");
    require(script_type(destination)=="P2WPKH" && script_type(change_script)=="P2WPKH", "planner supports P2WPKH outputs only");
    std::set<std::pair<std::string,std::uint32_t>> unique;
    auto sorted=coins;
    for (auto& coin: sorted) {
        auto hash=unhex(coin.txid); require(hash.size()==32, "invalid UTXO txid"); coin.txid=hex(hash);
        require(coin.output.value>0 && coin.output.value<=max_money && script_type(coin.output.script)=="P2WPKH", "invalid P2WPKH UTXO");
        require(unique.emplace(coin.txid,coin.index).second, "duplicate UTXO");
    }
    std::stable_sort(sorted.begin(),sorted.end(),[&](const Coin& a,const Coin& b){return smallest_first?a.output.value<b.output.value:a.output.value>b.output.value;});
    Plan result{}; std::uint64_t total=0; bool funded=false;
    for (const auto& coin: sorted) {
        result.coins.push_back(coin); total=money_add(total,coin.output.value);
        auto no_change=11+69*result.coins.size()+31, with_change=no_change+31;
        if (total<amount || total-amount<no_change*rate) continue;
        if (total-amount>=with_change*rate+294) { result.vsize=with_change; result.fee=with_change*rate; result.change=total-amount-result.fee; }
        else { result.vsize=no_change; result.fee=total-amount; }
        funded=true; break;
    }
    require(funded,"insufficient funds for amount and estimated fee");
    Transaction tx{}; tx.version=2;
    for (const auto& coin: result.coins) tx.inputs.push_back({coin.txid,coin.index,{},0xfffffffd,{}});
    tx.outputs.push_back({amount,destination}); if (result.change) tx.outputs.push_back({result.change,change_script});
    result.unsigned_tx=serialize_stripped(tx); result.psbt={0x70,0x73,0x62,0x74,0xff};
    pair(result.psbt,0,result.unsigned_tx); result.psbt.push_back(0);
    for (const auto& coin: result.coins) { pair(result.psbt,1,serialize_output(coin.output)); result.psbt.push_back(0); }
    for (const auto& output: tx.outputs) { (void)output; result.psbt.push_back(0); }
    return result;
}
std::string transaction_json(const Transaction& tx) {
    std::ostringstream json; json<<"{\"txid\":\""<<tx.txid<<"\",\"wtxid\":\""<<tx.wtxid<<"\",\"version\":"<<tx.version<<",\"locktime\":"<<tx.locktime<<",\"segwit\":"<<(tx.segwit?"true":"false")<<",\"size\":"<<tx.size<<",\"stripped_size\":"<<tx.stripped_size<<",\"weight\":"<<tx.weight<<",\"vsize\":"<<tx.vsize<<",\"inputs\":[";
    for (std::size_t i=0;i<tx.inputs.size();++i) {
        if(i) json<<','; const auto& in=tx.inputs[i]; json<<"{\"txid\":\""<<in.txid<<"\",\"vout\":"<<in.index<<",\"sequence\":"<<in.sequence<<",\"script\":\""<<hex(in.script)<<"\",\"witness\":[";
        for(std::size_t j=0;j<in.witness.size();++j){if(j)json<<',';json<<'"'<<hex(in.witness[j])<<'"';} json<<"]}";
    }
    json<<"],\"outputs\":["; for(std::size_t i=0;i<tx.outputs.size();++i){if(i)json<<',';json<<output_json(tx.outputs[i]);} json<<"]}"; return json.str();
}
std::string psbt_json(const Psbt& psbt) {
    std::ostringstream json; json<<"{\"transaction\":"<<transaction_json(psbt.tx)<<",\"fee_sats\":";
    if(psbt.fee)json<<*psbt.fee;else json<<"null";
    json<<",\"prevouts\":[";for(std::size_t i=0;i<psbt.prevouts.size();++i){if(i)json<<',';if(psbt.prevouts[i])json<<output_json(*psbt.prevouts[i]);else json<<"null";}json<<"]}";return json.str();
}
std::string plan_json(const Plan& plan) {
    std::ostringstream json; json<<"{\"selected_utxos\":"<<plan.coins.size()<<",\"fee_sats\":"<<plan.fee<<",\"change_sats\":"<<plan.change<<",\"estimated_vsize\":"<<plan.vsize<<",\"unsigned_tx\":\""<<hex(plan.unsigned_tx)<<"\",\"psbt\":\""<<base64(plan.psbt)<<"\"}";return json.str();
}
}
