"""Run a bounded Bitcoin mainnet solo session through a local Bitcoin Core node."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from secrets import randbits
import sqlite3
import subprocess
from time import monotonic

from filter_regtest import read_template
from merkle_cache import MerklePathCache
from metal_engine import open_metal_worker
from miner import UINT32
from regtest import (
    NoQualifyingNonce, StaleJob, bitcoin_cli, mine_native, prepare_template, tip_guard,
)


def mine(call, scan, metal, payout_script, seconds):
    start = monotonic()
    deadline = start + seconds
    next_report = start + 5
    attempts = switches = accepted = 0
    extra_nonce = randbits(32)
    connection = sqlite3.connect(":memory:")
    try:
        cache = MerklePathCache(connection)
        with ThreadPoolExecutor(max_workers=1) as pool:
            while monotonic() < deadline:
                template = read_template(call)
                parent = template["previousblockhash"]
                check = tip_guard(call, parent)
                prepared = prepare_template(template, payout_script, path_cache=cache,
                                            extra_nonce=extra_nonce)
                extra_nonce = (extra_nonce + 1) % UINT32
                refresh = monotonic() + 30
                print(f"Mining height {template['height']} on {parent}", flush=True)
                nonce = 0
                try:
                    while nonce < UINT32 and monotonic() < min(refresh, deadline):
                        count = min(UINT32 - nonce, 8 * metal.batch_size if metal else 32768)
                        try:
                            block, block_id, done, _ = mine_native(
                                prepared, count, 32768, nonce, check, scan, pool,
                                0 if metal else 1, metal=metal, force_final_check=False)
                        except NoQualifyingNonce:
                            attempts += count
                            nonce += count
                        else:
                            attempts += done
                            check(0, force=True)
                            response = call("submitblock", stdin=block.hex() + "\n")
                            if response not in ("", "null"):
                                if call("getbestblockhash") != parent:
                                    raise StaleJob(0)
                                raise RuntimeError(f"Bitcoin Core rejected candidate {block_id}: {response}")
                            accepted += 1
                            print(f"Bitcoin Core accepted candidate {block_id}", flush=True)
                            break
                        now = monotonic()
                        if now >= next_report:
                            print(f"{attempts:,} hashes | {attempts / (now - start):,.0f} hashes/s",
                                  flush=True)
                            next_report = now + 5
                except StaleJob as stale:
                    attempts += stale.attempts
                    switches += 1
                    print("Tip changed; refreshing template", flush=True)
    finally:
        connection.close()
        elapsed = monotonic() - start
        print(f"Session: {attempts:,} hashes in {elapsed:.2f}s | "
              f"{switches:,} observed tip changes | {accepted:,} accepted blocks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payout-address", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("--seconds must be positive")
    try:
        call = bitcoin_cli(args.bitcoin_cli, args.datadir, args.rpc_port, chain="main")
        info = json.loads(call("getblockchaininfo"))
        if info["chain"] != "main" or info["initialblockdownload"] or info["blocks"] != info["headers"]:
            raise ValueError("A synced Bitcoin Core mainnet node is required")
        address = json.loads(call("validateaddress", args.payout_address))
        if not address["isvalid"]:
            raise ValueError("Provide a valid mainnet receiving address")
        payout_script = bytes.fromhex(address["scriptPubKey"])
        print(f"Payout: {args.payout_address}", flush=True)
        with open_metal_worker(262144) as metal:
            print(f"GPU: {metal.device}", flush=True)
            mine(call, None, metal, payout_script, args.seconds)
    except KeyboardInterrupt:
        parser.exit(130, "Stopped by user\n")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
