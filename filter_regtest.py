"""Exercise transaction, duplicate range, and stale job filters on Bitcoin Core regtest."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import Header, UINT32, coinbase_merkle_path, double_sha, stitch_merkle_root
from native_bench import build_native, select_ranges
from regtest import bitcoin_cli, coinbase


def read_template(call):
    return json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))


def make_header(template):
    txids = [bytes.fromhex(tx["txid"])[::-1] for tx in template["transactions"]]
    coinbase_id = double_sha(coinbase(template["height"], template["coinbasevalue"]))
    root = stitch_merkle_root(coinbase_id, coinbase_merkle_path(txids))
    return Header(
        template["version"] % UINT32, bytes.fromhex(template["previousblockhash"])[::-1],
        root, template["curtime"], int(template["bits"], 16),
    )


def plan(header, size, workers):
    stop = size * (workers + 4)
    proposals = [(header, 0, size * 2), (header, size, stop)]
    batches = [
        (job.prefix(), offset, min(end, offset + size) - offset)
        for job, start, end in select_ranges(proposals)
        for offset in range(start, end, size)
    ]
    duplicate = sum(end - start for _, start, end in proposals) - sum(row[2] for row in batches)
    return batches, duplicate


def exercise(call, native, workers, batch_size):
    info = json.loads(call("getblockchaininfo"))
    if info["chain"] != "regtest" or info["blocks"] != 0:
        raise ValueError("Use a fresh regtest node at height zero for this exercise")

    wallet = "filter-test"
    call("createwallet", wallet)

    def wallet_call(method, *args):
        return call(f"-rpcwallet={wallet}", method, *args)

    address = wallet_call("getnewaddress", "", "legacy")
    call("generatetoaddress", "101", address)
    confirmed_later = wallet_call("-named", "sendtoaddress", f"address={address}", "amount=1", "fee_rate=2")
    old_template = read_template(call)
    old_ids = {tx["txid"] for tx in old_template["transactions"]}
    if confirmed_later not in old_ids:
        raise RuntimeError("The pending test transaction did not appear in the old template")
    old_header = make_header(old_template)
    batches, skipped = plan(old_header, batch_size, workers)

    def hash_batch(batch):
        prefix, start, count = batch
        output = ctypes.create_string_buffer(count * 32)
        native(prefix, start, count, output)
        return count, perf_counter()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        # Keep an explicit pending queue and send only one wave to the workers.
        # The node changes tip while any already dispatched work can finish.
        in_flight = [pool.submit(hash_batch, batch) for batch in batches[:workers]]
        pending = batches[workers:]
        new_tip, = json.loads(call("generatetoaddress", "1", address))
        changed_at = perf_counter()
        stale_skipped = sum(count for _, _, count in pending)
        pending.clear()

        confirmed = set(json.loads(call("getblock", new_tip))["tx"])
        if confirmed_later not in confirmed:
            raise RuntimeError("The tip-change block did not confirm the test transaction")
        still_pending = wallet_call("-named", "sendtoaddress", f"address={address}", "amount=2", "fee_rate=2")
        template = read_template(call)
        eligible = {tx["txid"] for tx in template["transactions"]}
        candidates = old_ids | {still_pending}
        filtered = candidates - eligible
        if (template["previousblockhash"] != new_tip or confirmed_later not in filtered
                or still_pending not in eligible):
            raise RuntimeError("The new template did not demonstrate the expected eligibility change")
        new_header = make_header(template)
        new_batches, new_skipped = plan(new_header, batch_size, workers)
        if new_header.prefix() == old_header.prefix():
            raise RuntimeError("The new tip must use a fresh header prefix")

        # Every batch that starts from this point must belong to the new job.
        dispatched_at = perf_counter()
        for offset in range(0, len(new_batches), workers):
            for _ in pool.map(hash_batch, new_batches[offset:offset + workers]):
                pass
        fresh_elapsed = perf_counter() - dispatched_at
        old_completions = [future.result() for future in in_flight]

    fresh = sum(count for _, _, count in new_batches)
    late_batch_size = sum(count for count, finished in old_completions if finished > changed_at)
    print(f"Transactions filtered before Merkle stitching: {len(filtered):,}")
    print(f"Duplicate nonce attempts skipped across both plans: {skipped + new_skipped:,}")
    print(f"Queued stale nonce attempts dropped at tip change: {stale_skipped:,}")
    print(f"Attempts in old batches that finished after tip observation: {late_batch_size:,}")
    print(f"Tip observed to fresh dispatch (including fixture RPCs): "
          f"{(dispatched_at - changed_at) * 1000:,.2f} ms")
    print(f"Fresh hashes completed: {fresh:,} ({fresh / fresh_elapsed:,.0f} hashes/s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--batch-size", type=int, default=32_768)
    args = parser.parse_args()
    if args.workers < 1 or args.batch_size < 1 or args.batch_size * (args.workers + 4) > UINT32:
        parser.error("workers and batch size must form valid, nonempty 32-bit nonce ranges")
    try:
        with TemporaryDirectory(prefix="btc-filter-") as directory:
            native = build_native(directory)
            exercise(bitcoin_cli(args.bitcoin_cli, args.datadir, args.rpc_port),
                     native, args.workers, args.batch_size)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
