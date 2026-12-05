"""Rehearse switching a queue of candidate headers on an isolated regtest node."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import sqlite3
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from filter_regtest import read_template
from merkle_cache import MerklePathCache
from metal_engine import open_metal_worker
from native_bench import build_native
from regtest import StaleJob, bitcoin_cli, mine_native, prepare_template, tip_guard


def candidate_queue(template, cache):
    jobs = deque(prepare_template(template, path_cache=cache, extra_nonce=value)
                 for value in range(4))
    headers = [job[0] for job in jobs]
    if len({header.root for header in headers}) != len(jobs):
        raise RuntimeError("Coinbase variants must produce distinct Merkle roots")
    return jobs


def rehearse(call, scan, metal, cache):
    if json.loads(call("getblockchaininfo"))["chain"] != "regtest":
        raise ValueError("The queue rehearsal requires Bitcoin Core regtest")

    def search(job, parent, pool):
        return mine_native(job, 4096, 1024, 0, tip_guard(call, parent),
                           scan, pool, 0 if metal else 2, metal=metal)

    old = read_template(call)
    pending = candidate_queue(old, cache)
    with ThreadPoolExecutor(max_workers=2) as pool:
        _, stale_id, attempts, _ = search(pending.popleft(), old["previousblockhash"], pool)
        descriptor = json.loads(call("getdescriptorinfo", "raw(51)"))["descriptor"]
        new_tip, = json.loads(call("generatetodescriptor", "1", descriptor))
        if new_tip == stale_id or new_tip == old["previousblockhash"]:
            raise RuntimeError("The fixture failed to install a competing tip")

        # Model a tip change after a GPU result arrives but before submission.
        try:
            tip_guard(call, old["previousblockhash"])(attempts, force=True)
        except StaleJob:
            dropped = len(pending)
            pending.clear()
        else:
            raise RuntimeError("The pre-submission tip check accepted stale work")

        fresh = read_template(call)
        if fresh["previousblockhash"] != new_tip:
            raise RuntimeError("The replacement template does not extend the new tip")
        pending = candidate_queue(fresh, cache)
        block, block_id, fresh_attempts, _ = search(pending.popleft(), new_tip, pool)
        tip_guard(call, new_tip)(fresh_attempts, force=True)
        response = call("submitblock", stdin=block.hex() + "\n")
        if response not in ("", "null") or call("getblockhash", str(fresh["height"])) != block_id:
            raise RuntimeError(f"Bitcoin Core did not accept replacement block: {response}")
    print(f"Dropped {dropped} queued headers and withheld one stale qualifying result")
    print(f"Bitcoin Core accepted height {fresh['height']}: {block_id}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("cpu", "metal"), default="cpu")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    args = parser.parse_args()
    try:
        with ExitStack() as stack:
            directory = Path(stack.enter_context(TemporaryDirectory(prefix="btc-queue-")))
            connection = sqlite3.connect(":memory:")
            cache = MerklePathCache(connection)
            stack.callback(connection.close)
            metal = stack.enter_context(open_metal_worker(4096)) if args.engine == "metal" else None
            scan = None if metal else build_native(directory, "scan_range")
            rehearse(bitcoin_cli(args.bitcoin_cli, args.datadir, args.rpc_port), scan, metal, cache)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
