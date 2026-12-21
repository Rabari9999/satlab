#include "bitcoin.hpp"
#include <charconv>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>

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
void usage() {
    std::cerr << "satlab inspect RAW_HEX\n"
              << "satlab psbt BASE64\n"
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
        else if(command=="psbt" && argc==3) std::cout<<psbt_json(parse_psbt(unbase64(argv[2])))<<'\n';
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
