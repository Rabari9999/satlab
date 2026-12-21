#include "bitcoin.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <numeric>

int main() {
    using namespace satlab;
    const auto script = unhex("00141111111111111111111111111111111111111111");
    auto plan = plan_payment({{std::string(64,'a'),0,{70000,script}}},50000,5,script,script);
    const auto raw = plan.unsigned_tx;
    constexpr int iterations = 50'000;
    std::vector<double> samples;
    std::size_t sum=0;
    for (int run=0; run<5; ++run) {
        auto before = std::chrono::steady_clock::now();
        for (int iteration=0; iteration<iterations; ++iteration) {
            auto result = parse_transaction(raw);
            sum += result.vsize;
        }
        auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now()-before).count();
        samples.push_back(iterations / elapsed);
    }
    std::sort(samples.begin(),samples.end());
    std::cout << "Fixture bytes: " << raw.size() << "\nTrials: 5 x " << iterations
              << "\nMedian parses/sec: " << static_cast<unsigned>(samples[2])
              << "\nVsize checksum: " << sum << '\n';
}
