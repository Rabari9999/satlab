#include "bitcoin.hpp"
#include <iostream>
#include <stdexcept>
using namespace satlab;
void check(bool pass,const char* text){if(!pass)throw std::runtime_error(text);}
template<typename F> void rejects(F f){try{f();}catch(const std::runtime_error&){return;}throw std::runtime_error("expected rejected input");}
int main(){
    // Bitcoin genesis transaction (public block 0).
    auto raw=unhex("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000");
    auto genesis=parse_transaction(raw);
    check(genesis.txid=="4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","genesis txid");
    check(genesis.outputs[0].value==5000000000,"genesis amount");
    check(genesis.vsize==204 && genesis.wtxid==genesis.txid,"legacy weight");
    auto truncated=raw;truncated.pop_back();rejects([&]{parse_transaction(truncated);});
    auto malformed=raw;malformed.insert(malformed.begin()+4,0xfd);malformed.insert(malformed.begin()+6,0);malformed[5]=1;rejects([&]{parse_transaction(malformed);});
    auto script=unhex("00141111111111111111111111111111111111111111");
    std::vector<Coin> coins{{std::string(64,'a'),0,{70000,script}},{std::string(64,'b'),1,{40000,script}}};
    auto plan=plan_payment(coins,50000,5,script,script);
    check(plan.coins.size()==1 && plan.fee==710 && plan.change==19290,"fee and change");
    auto psbt=parse_psbt(plan.psbt);
    check(psbt.fee==plan.fee&&psbt.tx.outputs[1].value==plan.change,"PSBT round trip");
    check(unbase64(base64(plan.psbt))==plan.psbt,"base64 round trip");
    auto small=plan_payment(coins,50000,5,script,script,true);
    check(small.coins.size()==2,"smallest first");
    auto equal=plan_payment({{std::string(64,'a'),0,{50555,script}}},50000,5,script,script);
    check(equal.change==0 && equal.fee==555,"exact no-change plan");
    rejects([&]{plan_payment(coins,120000,5,script,script);});
    rejects([&]{plan_payment({coins.front(),coins.front()},50000,5,script,script);});
    auto bad_psbt=plan.psbt;bad_psbt.pop_back();rejects([&]{parse_psbt(bad_psbt);});
    // Synthetic witness serialization with one witness element.
    auto segwit=parse_transaction(unhex("02000000000101"+std::string(64,'1')+"0000000000fdffffff010100000000000000015101015100000000"));
    check(segwit.segwit && segwit.txid!=segwit.wtxid && segwit.weight==segwit.stripped_size*3+segwit.size,"witness weight");
    std::cout<<"core checks passed\n";
}
