# SatLab

**Bitcoin transaction diagnostics and testing workbench**

[![Live workbench](https://img.shields.io/badge/Open-live_workbench-f5a44b?style=flat-square)](https://rabari9999.github.io/satlab/) [![CI](https://github.com/Rabari9999/satlab/actions/workflows/ci.yml/badge.svg)](https://github.com/Rabari9999/satlab/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Open the browser demo](https://rabari9999.github.io/satlab/) · [Regtest experiment](#reproduce-on-bitcoin-core) · [Build the CLI](#build-the-cli)

SatLab helps Bitcoin developers inspect a serialized transaction, understand its inputs and outputs, construct an unsigned payment, and estimate fee-bumping scenarios. It combines a C++20 command-line tool, a local browser workbench, and an isolated Bitcoin Core integration experiment.

The demo decodes actual binary data in the browser. The sample payment uses clearly labeled synthetic UTXOs. The regtest harness exercises real Bitcoin Core transactions with test-only coins.

Open a transaction hex file or binary or Base64 PSBT directly in the inspector. Download the decoded transaction or PSBT as JSON for comparison with the CLI or your own tooling. File contents stay in the browser.

## What you can do

| Operation | Supported functionality |
| --- | --- |
| Inspect raw transactions | Legacy and SegWit decoding, TXID and WTXID, serialized size, transaction weight, vsize, scripts, witness stacks and sequence numbers |
| Analyze transaction metadata | Coinbase and BIP 125 RBF signaling detection, `nLockTime` classification, BIP 68 relative timelock decoding, script disassembly, output dust thresholds, and Bech32/Bech32m addresses (BIP 173/350) |
| Analyze a PSBT | BIP 174 PSBT v0, unsigned transaction, supplied prevouts, fee if all input values are available |
| Plan a payment | P2WPKH UTXOs, largest-first or smallest-first greedy selection, integer-satoshi accounting, estimated fees and change, export an unsigned PSBT |
| Compare fee bumping | Illustrative replacement-by-fee (RBF) and child-pays-for-parent (CPFP) calculations |
| Reproduce on a local node | Fund a regtest wallet, sign and validate PSBTs with Bitcoin Core, replace a mempool transaction, spend an unconfirmed output, mine, invalidate and reconsider a block |

## Architecture

```mermaid
flowchart LR
    I[Serialized transaction / PSBT / UTXOs] --> C[C++20 CLI]
    I --> B[Browser workbench]
    C --> O[JSON diagnostics / unsigned PSBT]
    B --> V[Interactive view / unsigned PSBT]
    C -. shared conformance cases .- B
    O --> R[Bitcoin Core regtest harness]
    R --> S[Sign, validate, broadcast to regtest]
    S --> M[Mempool, blocks, rollback]
```

The C++ engine uses OpenSSL SHA-256 and explicit little-endian/CompactSize decoding. The browser engine uses JavaScript and Web Crypto. The two implementations are independent and checked against matching serialized fixtures and each other's output. GitHub Pages serves the static files in `docs/` over HTTPS, so interpreting a transaction does not require a hosted backend.

## Build the CLI

Requires CMake 3.20+, a C++20 compiler, and OpenSSL development headers. Example packages include `libssl-dev` on Debian and `openssl@3` on Homebrew.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
ctest --test-dir build --output-on-failure
node tests/conformance.mjs ./build/satlab
```

For a Homebrew OpenSSL installation, add `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` to CMake if necessary.

```bash
./build/satlab inspect RAW_HEX
./build/satlab analyze RAW_HEX [mainnet|testnet|signet|regtest]
./build/satlab address SCRIPT_HEX [mainnet|testnet|signet|regtest]
./build/satlab psbt BASE64
./build/satlab plan largest AMOUNT_SATS RATE_SAT_VB DEST_SCRIPT CHANGE_SCRIPT TXID:VOUT:SATS:SCRIPT
./build/satlab fee-bump 200 200 10 110 200
```

The last command models a 200-vB parent paying 200 sats, a 10 sat/vB target, a 110-vB child and a 200-vB replacement. Under the stated relay-fee assumptions, the child needs 2,900 sats and the replacement needs 2,000 sats. Output is JSON for scripting and independent checks.

### Inspect a batch from standard input

Use one `tx HEX` or `psbt BASE64` record per line. The command skips empty lines and emits one JSON object per record, with the input line number and either decoded data or an error code. Processing continues after a malformed or oversized record. The process exits with status 1 if any record fails.

```bash
./build/satlab batch < fixtures.txt > decoded.jsonl
```

This keeps the serialized inputs off the command line and allows one process to inspect a stream of fixtures. Successful records contain the same data as the corresponding single-item commands.

### Run the browser workbench locally

To install the native CLI and browser files together, use CMake's install target:

```bash
cmake --install build --prefix "$HOME/.local"
"$HOME/.local/bin/satlab" fee-bump 200 200 10 110 200
```

The default browser asset directory within that prefix is `share/satlab`. The source checkout can also serve the workbench directly:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory docs
```

Open `http://127.0.0.1:8080`. Localhost is a secure context for Web Crypto. The workbench uses no external JavaScript, font or API dependencies.

### Container build

```bash
docker build -t satlab .
docker run --rm satlab fee-bump 200 200 10 110 200
docker run --rm -p 127.0.0.1:8080:8080 --entrypoint python3 satlab -m http.server 8080 --directory /workbench
```

## Reproduce on Bitcoin Core

Download and verify the official Bitcoin Core 29.0 binaries from [bitcoincore.org](https://bitcoincore.org/bin/bitcoin-core-29.0/). With both programs on your PATH, run:

```bash
python3 scripts/regtest.py --bitcoind bitcoind --bitcoin-cli bitcoin-cli --satlab ./build/satlab --report build/regtest.json
node tests/conformance.mjs ./build/satlab build/regtest.json
```

The script starts an isolated temporary regtest node with no peers, mines 101 blocks, creates a P2WPKH payment and exports a real unsigned PSBT. Core checks the fee, signs and finalizes it, and validates it for mempool acceptance. The experiment then replaces the payment at a higher fee, spends its change through an unconfirmed child transaction, confirms both, invalidates the block and reconsiders it. The temporary node stops at the end.

Startup is limited to 30 seconds by default. Set `--startup-timeout SECONDS` on a slower runner. Startup failures include the end of the temporary node log. The harness also bounds RPC calls and shuts down the test node if an experiment fails.

The [regtest results in the workbench](https://rabari9999.github.io/satlab/) use a report generated by this harness. Each of the three transactions can be reopened in the inspector. The [JSON report](docs/regtest.json) includes the signed bytes, unsigned PSBT, fees, weight and Core checks. CI generates a fresh report and tests the browser against it on every run, including both transaction hashes and signed sizes. Transaction IDs change between runs because the test wallet generates new keys.

### Validation evidence

Local validation on Apple Silicon macOS with AppleClang 21 and Bitcoin Core 29.0, December 21, 2026.

- CTest completed 1 test program covering the canonical genesis transaction hash, legacy and witness weight, PSBT round trips, selection, insufficient funds, duplicate UTXOs and malformed data.
- Native/browser conformance passed using Node 24, including genesis and witness hashes, both selection strategies, identical PSBT bytes, fee scenarios and malformed-input rejection.
- Bitcoin Core regtest completed all 18 checkpoints, including three independently decoded and signed PSBTs, RBF replacement, an unconfirmed child spend and block rollback/reconsideration.
- The macOS Core archive SHA-256 was checked against the official release manifest (`34431c582a0399dd42e1276d87d25306cbdde0217f6744bd55a2945986645dda`).

The GitHub Actions workflow reruns native and browser checks, downloads a checksum-pinned Linux Core binary for the regtest experiment, and runs the instrumented libFuzzer target.

### Fuzzing and benchmark

The parser harness accepts arbitrary bytes and exercises both transaction and PSBT parsing. For a Clang installation that includes libFuzzer:

```bash
cmake -S . -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DSATLAB_FUZZ=ON
cmake --build build/fuzz --target satlab_fuzz -j2
cp -R tests/fuzz-seeds build/fuzz/corpus
./build/fuzz/satlab_fuzz -runs=30000 -max_len=4096 build/fuzz/corpus
```

Apple's local Command Line Tools lacked the libFuzzer runtime, so local validation used the same parser harness with a deterministic mutation driver, AddressSanitizer and UndefinedBehaviorSanitizer. All 30,000 mutations of the public genesis and synthetic payment seeds completed without sanitizer errors.

Run `./build/satlab_bench` for the native parsing microbenchmark. A local Release build processed a 113-byte unsigned payment fixture at a median 414,740 parses/second over five 50,000-iteration trials on this Mac. This measures one small in-memory fixture, including transaction hashes, and varies by workload, hardware and build flags.

## Design constraints

- Parsing validates binary structure, compact integer encoding and amount ranges. Bitcoin Core remains the authority for consensus and mempool acceptance checks.
- The planner supports P2WPKH inputs and outputs only. It assumes 69 vB/input, 31 vB/output, 11 vB overhead and a 294-satoshi dust threshold. It uses integer satoshis and greedy selection, rather than an exhaustive optimizer.
- PSBT v0 analysis accepts supplied witness or matching non-witness UTXOs. Supplied witness-only values must be checked against the intended wallet and node.
- Fee bump estimates assume 1 sat/vB incremental and minimum relay fee and omit other policy constraints, conflicts and ancestor fees. Wallet ownership and network eligibility are required for any actual fee bump.
- The browser performs local parsing and planning. No private keys, transaction signing, network broadcast, live mempool feed or full-node consensus validation are implemented there.

This is an unaudited educational developer tool. Use synthetic inputs and regtest to experiment, and verify any externally supplied transaction data independently.

## Development provenance

SatLab is a portfolio engineering project developed with AI-assisted implementation and independent validation against Bitcoin Core and native/browser conformance cases. The recorded checks describe the implemented behavior tested on the stated environment.

## References

- [BIP 141: Segregated Witness](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)
- [BIP 174: Partially Signed Bitcoin Transaction Format](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)
- [Bitcoin Core regtest testing guide](https://developer.bitcoin.org/examples/testing.html)
- [Bitcoin Optech: Fee bumping](https://bitcoinops.org/en/topics/fee-bumping/)

MIT License.
