#include "bitcoin.hpp"
#include <cstddef>
#include <cstdint>
#include <stdexcept>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 4'000'000) return 0;
    satlab::Bytes bytes;
    if (size) bytes.assign(data, data + size);
    try { satlab::parse_transaction(bytes); } catch (const std::runtime_error&) {}
    try { satlab::parse_psbt(bytes); } catch (const std::runtime_error&) {}
    return 0;
}

#ifdef SATLAB_STANDALONE_FUZZ
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::vector<satlab::Bytes> seeds;
    for (int i=1; i<argc; ++i) {
        std::ifstream file(argv[i],std::ios::binary);
        if (!file) return 2;
        seeds.emplace_back(std::istreambuf_iterator<char>(file),std::istreambuf_iterator<char>());
    }
    std::mt19937 rng(174);
    constexpr unsigned trials = 30000;
    for (unsigned trial=0;trial<trials;++trial) {
        auto bytes=seeds[rng()%seeds.size()];
        switch(rng()%4) {
        case 0: if (!bytes.empty()) bytes[rng()%bytes.size()]^=static_cast<std::uint8_t>(rng()); break;
        case 1: if (!bytes.empty()) bytes.resize(rng()%bytes.size()); break;
        case 2: bytes.insert(bytes.begin()+rng()%(bytes.size()+1),static_cast<std::uint8_t>(rng())); break;
        case 3: bytes.resize(rng()%256); for(auto& byte:bytes) byte=static_cast<std::uint8_t>(rng()); break;
        }
        LLVMFuzzerTestOneInput(bytes.data(),bytes.size());
    }
    std::cout << trials << " deterministic mutation cases completed\n";
}
#endif
