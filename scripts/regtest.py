#!/usr/bin/env python3
"""Run SatLab against an isolated Bitcoin Core regtest wallet and node."""
import argparse
import decimal
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--bitcoind", default="bitcoind")
parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
parser.add_argument("--satlab", default="./build/satlab")
parser.add_argument("--report", type=Path, help="write the verified transaction lifecycle as JSON")
parser.add_argument("--startup-timeout", type=float, default=30, metavar="SECONDS")
args = parser.parse_args()
if not 0 < args.startup_timeout < float("inf"):
    parser.error("--startup-timeout must be a positive finite duration")
checks = []

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def checked(condition, label):
    if not condition:
        raise AssertionError(label)
    print("PASS", label, flush=True)
    checks.append(label)

def sats(btc):
    return int(decimal.Decimal(str(btc)) * 100_000_000)

def stop_node(process, stop):
    if process.poll() is not None:
        return
    try:
        stop()
        process.wait(timeout=10)
        return
    except (OSError, subprocess.SubprocessError):
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()

with tempfile.TemporaryDirectory(prefix="satlab-regtest-") as directory:
    port = available_port()
    common = ["-regtest", f"-datadir={directory}", f"-rpcport={port}"]
    log_path = Path(directory) / "node-console.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [args.bitcoind, *common, "-server=1", "-listen=0", "-dnsseed=0",
             "-discover=0", "-connect=0", "-fallbackfee=0.0001", "-txindex=1", "-printtoconsole=1"],
            stdout=log, stderr=subprocess.STDOUT,
        )
    def node_error(message):
        with log_path.open("rb") as log:
            log.seek(0, 2)
            log.seek(max(0, log.tell() - 4096))
            tail = log.read().decode(errors="replace").strip()
        return RuntimeError(f"{message}\n{tail}" if tail else message)

    def rpc(command, *values, wallet=False, timeout=30):
        arguments = [args.bitcoin_cli, *common]
        if wallet:
            arguments.append("-rpcwallet=satlab")
        arguments += [command, *map(str, values)]
        output = subprocess.check_output(arguments, text=True, timeout=timeout)
        try:
            return json.loads(output, parse_float=decimal.Decimal)
        except json.JSONDecodeError:
            return output.strip()

    def cli(*values):
        return json.loads(subprocess.check_output([args.satlab, *map(str, values)], text=True, timeout=30))

    def sign(plan):
        core_psbt = rpc("decodepsbt", plan["psbt"])
        checked(sats(core_psbt["fee"]) == plan["fee_sats"], "Core agrees with PSBT fee")
        signed = rpc("walletprocesspsbt", plan["psbt"], wallet=True)
        final = rpc("finalizepsbt", signed["psbt"])
        checked(final["complete"], "Core signs and finalizes unsigned PSBT")
        decoded = rpc("decoderawtransaction", final["hex"])
        native = cli("inspect", final["hex"])
        same_header = all(native[key] == decoded[key] for key in ("txid", "version", "locktime", "size", "weight", "vsize"))
        outpoints = [(item["txid"], item["vout"], item["sequence"]) for item in native["inputs"]]
        core_outpoints = [(item["txid"], item["vout"], item["sequence"]) for item in decoded["vin"]]
        outputs = [(item["value_sats"], item["script"]) for item in native["outputs"]]
        core_outputs = [(sats(item["value"]), item["scriptPubKey"]["hex"]) for item in decoded["vout"]]
        checked(same_header and native["wtxid"] == decoded["hash"] and outpoints == core_outpoints and outputs == core_outputs,
                "native parser agrees with Core hashes, sizes, outpoints and outputs")
        acceptance = rpc("testmempoolaccept", json.dumps([final["hex"]]))
        checked(acceptance[0]["allowed"], "Core mempool accepts signed transaction")
        return final["hex"], decoded

    try:
        deadline = time.monotonic() + args.startup_timeout
        while (remaining := deadline - time.monotonic()) > 0:
            if process.poll() is not None:
                raise node_error(f"regtest node exited with status {process.returncode}")
            try:
                ready = subprocess.run([args.bitcoin_cli, *common, "getblockchaininfo"],
                                       capture_output=True, timeout=min(remaining, 1))
                if ready.returncode == 0:
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(max(0, min(.25, deadline - time.monotonic())))
        else:
            raise node_error("regtest node did not become ready before the startup timeout")

        rpc("createwallet", "satlab")
        mine = rpc("getnewaddress", "", "bech32", wallet=True)
        rpc("generatetoaddress", 101, mine)
        destination = rpc("getnewaddress", "", "bech32", wallet=True)
        change = rpc("getnewaddress", "", "bech32", wallet=True)
        dest_script = rpc("getaddressinfo", destination, wallet=True)["scriptPubKey"]
        change_script = rpc("getaddressinfo", change, wallet=True)["scriptPubKey"]
        coin = rpc("listunspent", 1, wallet=True)[0]
        encoded = f'{coin["txid"]}:{coin["vout"]}:{sats(coin["amount"])}:{coin["scriptPubKey"]}'
        plan = cli("plan", "largest", 50_000, 5, dest_script, change_script, encoded)
        raw, parent = sign(plan)
        parent_id = rpc("sendrawtransaction", raw)
        checked(parent_id == parent["txid"] and parent_id in rpc("getrawmempool"), "original enters mempool")

        replacement = cli("plan", "largest", 50_000, 20, dest_script, change_script, encoded)
        replacement_raw, replacement_tx = sign(replacement)
        replacement_id = rpc("sendrawtransaction", replacement_raw)
        checked(rpc("getrawmempool") == [replacement_id] and replacement["fee_sats"] > plan["fee_sats"],
                "higher-fee replacement displaces original")

        output = replacement_tx["vout"][1]
        change_coin = f'{replacement_id}:1:{sats(output["value"])}:{output["scriptPubKey"]["hex"]}'
        child = cli("plan", "largest", 20_000, 30, dest_script, change_script, change_coin)
        child_raw, child_tx = sign(child)
        child_id = rpc("sendrawtransaction", child_raw)
        checked(rpc("getmempoolentry", child_id)["depends"] == [replacement_id],
                "mempool records the child's dependency on the unconfirmed replacement")

        block = rpc("generatetoaddress", 1, mine)[0]
        checked(rpc("getrawmempool") == [] and rpc("getblock", block)["tx"][1:] == [replacement_id, child_id],
                "mined block contains the parent before its child")
        rpc("invalidateblock", block)
        checked(set(rpc("getrawmempool")) == {child_id, replacement_id} and rpc("getbestblockhash") != block,
                "invalidating the block returns both transactions to the mempool")
        rpc("reconsiderblock", block)
        checked(rpc("getrawmempool") == [] and rpc("getbestblockhash") == block,
                "reconsidering the block restores the chain tip and confirmations")
        if args.report:
            transactions = []
            for role, tx, raw_hex, payment in (
                ("Original payment", parent, raw, plan),
                ("Higher-fee replacement", replacement_tx, replacement_raw, replacement),
                ("Child spending unconfirmed change", child_tx, child_raw, child),
            ):
                transactions.append({
                    "role": role, "txid": tx["txid"], "wtxid": tx["hash"], "weight": tx["weight"],
                    "vsize": tx["vsize"], "fee_sats": payment["fee_sats"], "hex": raw_hex,
                    "unsigned_psbt": payment["psbt"],
                })
            report = {
                "network": "regtest", "bitcoin_core": rpc("getnetworkinfo")["subversion"],
                "transactions": transactions, "block": {"hash": block, "height": rpc("getblockcount")},
                "checks": checks,
            }
            args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
        print("All Bitcoin Core regtest checks passed.", flush=True)
    finally:
        stop_node(process, lambda: rpc("stop", timeout=2))
