#include "bitcoin.hpp"
#include <charconv>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
std::uint64_t integer(std::string_view text) {
    std::uint64_t n{};
    auto [p, ec] = std::from_chars(text.data(), text.data()+text.size(), n);
    if (ec != std::errc{} || p != text.data()+text.size()) throw std::runtime_error("invalid integer");
    return n;
}
satlab::Coin coin(const std::string& value) {
    auto a=value.find(':'), b=value.find(':',a+1), c=value.find(':',b+1);
    if(a==std::string::npos||b==std::string::npos||c==std::string::npos) throw std::runtime_error("expected TXID:VOUT:SATS:SCRIPT");
    auto index=integer(std::string_view(value).substr(a+1,b-a-1));
    if(index>std::numeric_limits<std::uint32_t>::max()) throw std::runtime_error("vout out of range");
    return {value.substr(0,a),static_cast<std::uint32_t>(index),{integer(std::string_view(value).substr(b+1,c-b-1)),satlab::unhex(value.substr(c+1))}};
}
int inspect_batch(std::istream& input, std::ostream& output) {
    // Bound allocation even when callers stream an oversized record without a newline.
    constexpr std::size_t max_record = 6'000'008;
    std::vector<char> buffer(max_record + 2);
    std::size_t line_number = 0;
    bool had_error = false;
    const auto reject = [&](std::string_view code) {
        output << "{\"line\":" << line_number << ",\"error\":\"" << code << "\"}\n";
        had_error = true;
    };

    while (true) {
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (input.bad()) throw std::runtime_error("could not read batch input");
        if (input.gcount() == 0 && input.eof()) break;
        ++line_number;
        if (input.fail()) {
            reject("record_too_long");
            if (input.eof()) break;
            input.clear();
            input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            continue;
        }

        const auto length = static_cast<std::size_t>(input.gcount()) - (input.eof() ? 0 : 1);
        if (length > max_record) {
            reject("record_too_long");
            continue;
        }
        auto record = std::string_view(buffer.data(), length);
        if (record.ends_with('\r')) record.remove_suffix(1);
        if (record.empty()) continue;
        const auto delimiter = record.find(' ');
        const auto format = record.substr(0, delimiter);
        if (delimiter == std::string_view::npos || (format != "tx" && format != "psbt")) {
            reject("expected_tx_or_psbt_record");
            continue;
        }
        const std::string payload(record.substr(delimiter + 1));
        try {
            const auto result = format == "tx"
                ? satlab::transaction_json(satlab::parse_transaction(satlab::unhex(payload)))
                : satlab::psbt_json(satlab::parse_psbt(satlab::unbase64(payload)));
            output << "{\"line\":" << line_number << ",\"format\":\"" << format << "\",\"result\":" << result << "}\n";
        } catch (const std::runtime_error&) {
            reject(format == "tx" ? "invalid_transaction" : "invalid_psbt");
        }
    }
    if (input.bad() || !output) throw std::runtime_error("batch input or output failed");
    return had_error ? 1 : 0;
}
std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        if (c == '\\' || c == '"') { out.push_back('\\'); out.push_back(c); }
        else out.push_back(c);
    }
    return out;
}
std::string network_hrp(std::string_view network) {
    if (network == "mainnet" || network == "bc") return "bc";
    if (network == "testnet" || network == "signet" || network == "tb") return "tb";
    if (network == "regtest" || network == "bcrt") return "bcrt";
    throw std::runtime_error("invalid network (expected mainnet, testnet, signet, or regtest)");
}
void usage() {
    std::cerr << "satlab inspect RAW_HEX\n"
              << "satlab analyze RAW_HEX [mainnet|testnet|signet|regtest]\n"
              << "satlab address SCRIPT_HEX [mainnet|testnet|signet|regtest]\n"
              << "satlab psbt BASE64\n"
              << "satlab batch < RECORDS\n"
              << "satlab plan largest|smallest AMOUNT RATE DEST_SCRIPT CHANGE_SCRIPT TXID:VOUT:SATS:SCRIPT...\n"
              << "satlab fee-bump PARENT_FEE PARENT_VSIZE TARGET_RATE CHILD_VSIZE REPLACEMENT_VSIZE\n";
}
}
int main(int argc,char** argv) {
    using namespace satlab;
    try {
        if(argc<2) {usage();return 2;}
        std::string_view command=argv[1];
        if(command=="inspect" && argc==3) std::cout<<transaction_json(parse_transaction(unhex(argv[2])))<<'\n';
        else if(command=="analyze" && (argc==3 || argc==4)) {
            const auto hrp = network_hrp(argc==4 ? argv[3] : "mainnet");
            const auto tx = parse_transaction(unhex(argv[2]));
            std::cout<<"{\"txid\":\""<<tx.txid<<"\",\"wtxid\":\""<<tx.wtxid
                     <<"\",\"version\":"<<tx.version
                     <<",\"is_coinbase\":"<<(is_coinbase(tx)?"true":"false")
                     <<",\"rbf_signaling\":"<<(is_rbf_signaling(tx)?"true":"false")
                     <<",\"locktime\":"<<tx.locktime
                     <<",\"locktime_kind\":\""<<locktime_kind(tx.locktime)<<"\""
                     <<",\"inputs\":[";
            for (std::size_t i=0;i<tx.inputs.size();++i) {
                if (i) std::cout<<',';
                const auto& in = tx.inputs[i];
                const auto rel = decode_relative_locktime(tx.version, in.sequence);
                std::cout<<"{\"txid\":\""<<in.txid<<"\",\"vout\":"<<in.index
                         <<",\"sequence\":"<<in.sequence
                         <<",\"script_asm\":\""<<json_escape(disassemble_script(in.script))<<"\""
                         <<",\"relative_locktime\":{\"enabled\":"<<(rel.enabled?"true":"false")
                         <<",\"type\":\""<<(rel.is_time?"seconds":"blocks")<<"\",\"value\":"<<rel.value<<"}}";
            }
            std::cout<<"],\"outputs\":[";
            for (std::size_t i=0;i<tx.outputs.size();++i) {
                if (i) std::cout<<',';
                const auto& out = tx.outputs[i];
                const auto addr = encode_bech32_address(out.script, hrp);
                std::cout<<"{\"value_sats\":"<<out.value
                         <<",\"type\":\""<<script_type(out.script)<<"\""
                         <<",\"address\":"<<(addr.empty()?"null":"\""+addr+"\"")
                         <<",\"dust_threshold_sats\":"<<dust_threshold_sats(out.script)
                         <<",\"is_dust\":"<<(is_dust_output(out)?"true":"false")
                         <<",\"script_asm\":\""<<json_escape(disassemble_script(out.script))<<"\"}";
            }
            std::cout<<"]}\n";
        } else if(command=="address" && (argc==3 || argc==4)) {
            const auto hrp = network_hrp(argc==4 ? argv[3] : "mainnet");
            const auto script = unhex(argv[2]);
            const auto addr = encode_bech32_address(script, hrp);
            std::cout<<"{\"type\":\""<<script_type(script)<<"\",\"network_hrp\":\""<<hrp
                     <<"\",\"address\":"<<(addr.empty()?"null":"\""+addr+"\"")
                     <<",\"dust_threshold_sats\":"<<dust_threshold_sats(script)
                     <<",\"script_asm\":\""<<json_escape(disassemble_script(script))<<"\"}\n";
        }
        else if(command=="psbt" && argc==3) std::cout<<psbt_json(parse_psbt(unbase64(argv[2])))<<'\n';
        else if(command=="batch" && argc==2) return inspect_batch(std::cin, std::cout);
        else if(command=="plan" && argc>=8) {
            std::string_view strategy=argv[2];
            if(strategy!="largest"&&strategy!="smallest") throw std::runtime_error("invalid strategy");
            std::vector<Coin> coins;
            for(int i=7;i<argc;++i) coins.push_back(coin(argv[i]));
            std::cout<<plan_json(plan_payment(coins,integer(argv[3]),integer(argv[4]),unhex(argv[5]),unhex(argv[6]),strategy=="smallest"))<<'\n';
        } else if(command=="fee-bump" && argc==7) {
            auto fee=integer(argv[2]), parent=integer(argv[3]), rate=integer(argv[4]), child=integer(argv[5]), replacement=integer(argv[6]);
            if(fee>max_money || parent==0 || child==0 || replacement==0 || parent>1000000 || child>1000000 || replacement>1000000 || rate==0 || rate>100000)
                throw std::runtime_error("invalid fee planning inputs");
            auto package=(parent+child)*rate;
            auto cpfp=std::max(child, package>fee?package-fee:0);
            auto rbf=std::max(fee+replacement,rate*replacement);
            std::cout<<"{\"cpfp_child_fee_sats\":"<<cpfp<<",\"rbf_replacement_fee_sats\":"<<rbf<<",\"assumed_min_relay_sat_vb\":1}\n";
        } else {usage();return 2;}
        return 0;
    } catch(const std::exception& e) {std::cerr<<"satlab: "<<e.what()<<'\n';return 1;}
}
