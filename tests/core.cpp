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

    // Coinbase, RBF signaling, and locktime classification.
    check(is_coinbase(genesis),"genesis is coinbase");
    check(!is_coinbase(segwit),"segwit fixture is not coinbase");
    check(!is_rbf_signaling(genesis),"genesis does not signal RBF");
    check(is_rbf_signaling(segwit),"sequence 0xfffffffd signals RBF");
    check(locktime_kind(0)=="none","zero locktime");
    check(locktime_kind(840000)=="block_height","block height locktime");
    check(locktime_kind(1700000000)=="unix_timestamp","timestamp locktime");

    // BIP 68 relative locktime decoding.
    auto rel_disabled=decode_relative_locktime(2, 1u<<31);
    check(!rel_disabled.enabled,"BIP 68 disabled bit");
    auto rel_v1=decode_relative_locktime(1, 10);
    check(!rel_v1.enabled,"BIP 68 inactive for v1");
    auto rel_blocks=decode_relative_locktime(2, 144);
    check(rel_blocks.enabled && !rel_blocks.is_time && rel_blocks.value==144,"BIP 68 block locktime");
    auto rel_time=decode_relative_locktime(2, (1u<<22) | 3u);
    check(rel_time.enabled && rel_time.is_time && rel_time.value==1536,"BIP 68 time locktime");

    // Dust threshold analysis.
    auto p2wpkh=unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6");
    auto p2tr=unhex("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    auto op_ret=unhex("6a04deadbeef");
    check(dust_threshold_sats(p2wpkh)==294 && is_dust_output({293,p2wpkh}) && !is_dust_output({294,p2wpkh}),"P2WPKH dust threshold");
    check(dust_threshold_sats(p2tr)==330 && is_dust_output({329,p2tr}) && !is_dust_output({330,p2tr}),"P2TR dust threshold");
    check(dust_threshold_sats(op_ret)==0 && !is_dust_output({0,op_ret}),"OP_RETURN exempt from dust");

    // Script disassembly.
    check(disassemble_script(p2wpkh)=="OP_0 751e76e8199196d454941c45d1b3a323f1433bd6","P2WPKH disassembly");
    auto p2pkh=unhex("76a914111111111111111111111111111111111111111188ac");
    check(disassemble_script(p2pkh)=="OP_DUP OP_HASH160 1111111111111111111111111111111111111111 OP_EQUALVERIFY OP_CHECKSIG","P2PKH disassembly");
    check(disassemble_script(op_ret)=="OP_RETURN deadbeef","OP_RETURN disassembly");

    // Official BIP 173 (P2WPKH) & BIP 350 (P2TR) address encoding vectors.
    check(encode_bech32_address(p2wpkh,"bc")=="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","BIP 173 mainnet P2WPKH");
    check(encode_bech32_address(p2wpkh,"tb")=="tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","BIP 173 testnet P2WPKH");
    check(encode_bech32_address(p2tr,"bc")=="bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0","BIP 350 mainnet P2TR");
    check(encode_bech32_address(p2pkh,"bc").empty(),"non-witness script has no bech32 address");
    std::cout<<"core checks passed\n";
}
