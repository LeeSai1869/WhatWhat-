"""Build, mine, and submit template blocks to a Bitcoin Core regtest node."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import ctypes
from functools import lru_cache
import json
import sqlite3
from math import isfinite
import subprocess
from pathlib import Path
from struct import pack
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter, sleep

from compact_checkpoint import CHECKPOINT_WAVES, open_checkpoint
from merkle_cache import MerklePathCache
from metal_engine import open_metal_worker
from miner import (
    Header, HeaderStitcher, UINT32, coinbase_merkle_path, double_sha,
    stitch_merkle_root, target_from_bits,
)
from native_bench import build_native
from nonce_ledger import NonceLedger
from mining_odds import attempts_for_chance, per_hash_probability


def compact_size(value):
    if value < 253:
        return bytes([value])
    if value < 1 << 16:
        return b"\xfd" + pack("<H", value)
    if value < UINT32:
        return b"\xfe" + pack("<I", value)
    return b"\xff" + pack("<Q", value)


def coinbase(height, reward, payout_script=b"\x51", witness_commitment=None, *, extra_nonce=None):
    if 1 <= height <= 16:
        height_script = bytes([0x50 + height])
    else:
        encoded = height.to_bytes((height.bit_length() + 8) // 8, "little")
        height_script = bytes([len(encoded)]) + encoded
    script_sig = height_script + b"\x00"
    if extra_nonce is not None:
        script_sig += b"\x04" + pack("<I", extra_nonce)

    # OP_TRUE is the default for tests that do not use a wallet.
    outputs = pack("<Q", reward) + compact_size(len(payout_script)) + payout_script
    if witness_commitment is not None:
        outputs += bytes(8) + compact_size(len(witness_commitment)) + witness_commitment
    return (
        pack("<I", 1) + b"\x01" + bytes(32) + b"\xff" * 4
        + bytes([len(script_sig)]) + script_sig + b"\xff" * 4
        + compact_size(1 + (witness_commitment is not None)) + outputs + bytes(4)
    )


class NoQualifyingNonce(ValueError):
    pass


class StaleJob(Exception):
    def __init__(self, attempts):
        self.attempts = attempts


def tip_guard(call, parent):
    next_poll = 0.0

    def check(attempts, *, force=False):
        nonlocal next_poll
        if force or perf_counter() >= next_poll:
            if call("getbestblockhash") != parent:
                raise StaleJob(attempts)
            next_poll = perf_counter() + 0.2
            return True
        return False

    return check


def prepare_template(template, payout_script=b"\x51", hash_pair=double_sha, path_cache=None,
                     *, extra_nonce=None):
    # Reject invalid fixed fields before touching transaction data or the path cache.
    parent = bytes.fromhex(template["previousblockhash"])
    if len(parent) != 32:
        raise ValueError("Node template parent must be a 32-byte block hash")
    timestamp = template["curtime"]
    if not 0 <= timestamp < UINT32 or timestamp < template.get("mintime", 0):
        raise ValueError("Node template time is outside the allowed timestamp range")
    bits = int(template["bits"], 16)
    if not 0 <= bits < UINT32:
        raise ValueError("Node template nBits must fit in four bytes")
    target = target_from_bits(bits)
    if target != int(template["target"], 16):
        raise ValueError("Node template target differs from nBits")

    transactions = template["transactions"]
    txids = [bytes.fromhex(tx["txid"])[::-1] for tx in transactions]
    wtxids = [bytes.fromhex(tx["hash"])[::-1] for tx in transactions]
    if any(len(identifier) != 32 for ids in (txids, wtxids) for identifier in ids):
        raise ValueError("Node template contains a transaction ID of the wrong length")
    if len(set(txids)) != len(txids):
        raise ValueError("Bitcoin Core template contains duplicate transaction IDs")

    def find_path(ids):
        if path_cache is not None:
            return path_cache.path(ids, hash_pair)
        return coinbase_merkle_path(ids, hash_pair)

    reserved = bytes(32)
    commitment = None
    if transactions and "default_witness_commitment" in template:
        witness_path = find_path(wtxids)
        witness_root = stitch_merkle_root(bytes(32), witness_path)
        commitment = bytes.fromhex("6a24aa21a9ed") + double_sha(witness_root + reserved)
        if commitment != bytes.fromhex(template["default_witness_commitment"]):
            raise ValueError("Witness commitment disagrees with Bitcoin Core's template")
    elif txids != wtxids:
        raise ValueError("Template includes witness transactions without a witness commitment")

    tx = coinbase(template["height"], template["coinbasevalue"], payout_script, commitment,
                  extra_nonce=extra_nonce)
    path = find_path(txids)
    root = stitch_merkle_root(double_sha(tx), path)
    if commitment is not None:
        # The coinbase txid above excludes the witness marker, flag, and stack.
        tx = tx[:4] + b"\x00\x01" + tx[4:-4] + b"\x01\x20" + reserved + tx[-4:]
    body = compact_size(1 + len(transactions)) + tx + b"".join(
        bytes.fromhex(transaction["data"]) for transaction in transactions
    )
    header = Header(
        template["version"] % UINT32,
        parent[::-1],
        root,
        timestamp,
        bits,
    )
    return header, body, target


def mine_prepared(prepared, budget, batch_size, first_nonce=0, check=None, progress=None):
    header, body, target = prepared
    stitcher = HeaderStitcher(header)
    start = perf_counter()
    for offset in range(0, budget, batch_size):
        if check is not None:
            check(offset)
        batch = [
            pack("<I", (first_nonce + nonce) % UINT32)
            for nonce in range(offset, min(offset + batch_size, budget))
        ]
        for attempt, encoded in enumerate(batch, offset + 1):
            digest = stitcher.hash_encoded(encoded)
            if int.from_bytes(digest, "little") <= target:
                block = header.prefix() + encoded + body
                return block, digest[::-1].hex(), attempt, perf_counter() - start
        if progress is not None:
            progress(min(offset + batch_size, budget))
    if check is not None:
        check(budget, force=True)
    raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} attempts")


def mine_native(prepared, budget, batch_size, first_nonce, check, scan, pool, workers,
                progress=None, metal=None, *, force_final_check=True):
    header, body, target = prepared
    prefix = header.prefix()
    target_bytes = target.to_bytes(32, "little")

    def scan_batch(batch):
        offset, count, on_gpu = batch
        nonce = (first_nonce + offset) % UINT32
        if on_gpu:
            hit = metal.scan(prefix, nonce, count, target_bytes)
            digest = double_sha(prefix + pack("<I", (nonce + hit - 1) % UINT32)) if hit else None
            return offset, hit, count, digest
        digest = ctypes.create_string_buffer(32)
        hit = scan(prefix, nonce, count, target_bytes, digest)
        return offset, hit, hit or count, digest.raw

    start = perf_counter()
    attempts = 0
    gpu_size = metal.batch_size if metal is not None else 0
    stride = batch_size * workers + gpu_size
    for wave in range(0, budget, stride):
        check(attempts)
        end = min(wave + stride, budget)
        gpu_count = min(gpu_size, end - wave)
        if gpu_count == end - wave and workers and end - wave > 1:
            gpu_count = (end - wave) // 2
        batches = [(wave, gpu_count, True)] if gpu_count else []
        if workers:
            batches.extend((offset, min(batch_size, end - offset), False)
                           for offset in range(wave + gpu_count, end, batch_size))
        results = list(pool.map(scan_batch, batches))
        attempts += sum(result[2] for result in results)
        if progress is not None and all(not result[1] for result in results):
            progress(attempts)
        check(attempts)
        for offset, hit, _, digest in results:
            if hit:
                encoded = pack("<I", (first_nonce + offset + hit - 1) % UINT32)
                if double_sha(prefix + encoded) != digest or int.from_bytes(digest, "little") > target:
                    raise RuntimeError("Native worker returned an invalid proof of work")
                return prefix + encoded + body, digest[::-1].hex(), attempts, perf_counter() - start
    if force_final_check:
        check(attempts, force=True)
    raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} attempts")


def mine_checkpointed(prepared, budget, batch_size, check, scan, pool, workers, ledger):
    header, body, target = prepared
    prefix = header.prefix()
    stitcher = HeaderStitcher(header)
    target_bytes = target.to_bytes(32, "little")
    start = perf_counter()
    attempts = 0
    prior = ledger.completed(prefix, budget)
    if prior:
        print(f"Nonce ledger: skipping {prior:,} completed attempts for this header", flush=True)

    def scan_lease(lease):
        size = lease.stop - lease.start
        if scan is not None:
            digest = ctypes.create_string_buffer(32)
            offset = scan(prefix, lease.start, size, target_bytes, digest)
            if offset:
                nonce = lease.start + offset - 1
                if (stitcher.hash(nonce) != digest.raw
                        or int.from_bytes(digest.raw, "little") > target):
                    raise RuntimeError("Native worker returned an invalid proof of work")
                return lease, offset, nonce
        else:
            for nonce in range(lease.start, lease.stop):
                if int.from_bytes(stitcher.hash(nonce), "little") <= target:
                    return lease, nonce - lease.start + 1, nonce
        return lease, size, None

    while True:
        check(attempts)
        nonce = ledger.winner(prefix, budget)
        if nonce is not None:
            digest = stitcher.hash(nonce)
            if int.from_bytes(digest, "little") > target:
                raise ValueError("Saved nonce does not satisfy the current target")
            return prefix + pack("<I", nonce) + body, digest[::-1].hex(), attempts, perf_counter() - start
        # Bound the time represented by one lease even with a large CLI batch.
        leases, busy = ledger.claim(prefix, budget, min(batch_size, 32_768), workers)
        if leases:
            results = list(pool.map(scan_lease, leases)) if pool else list(map(scan_lease, leases))
            attempts += sum(result[1] for result in results)
            ledger.finish(prefix, results)
        elif busy:
            sleep(0.2)
        else:
            check(attempts, force=True)
            if ledger.winner(prefix, budget) is None:
                raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} completed attempts")


def mine_compact(prepared, budget, batch_size, check, scan, pool, workers, checkpoint, metal=None):
    header, body, target = prepared
    prefix = header.prefix()
    start = perf_counter()
    next_nonce, winner = checkpoint.load(prefix)
    if next_nonce:
        print(f"Compact checkpoint: skipping {min(next_nonce, budget):,} completed attempts", flush=True)
    if winner is not None and winner < budget:
        encoded = pack("<I", winner)
        digest = double_sha(prefix + encoded)
        if int.from_bytes(digest, "little") > target:
            raise ValueError("Saved nonce does not satisfy the current target")
        check(0, force=True)
        return prefix + encoded + body, digest[::-1].hex(), 0, perf_counter() - start
    if next_nonce >= budget:
        check(0, force=True)
        raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} completed attempts")

    latest = saved = next_nonce
    waves = 0

    def progress(completed):
        nonlocal latest, saved, waves
        latest = next_nonce + completed
        waves += 1
        if waves == CHECKPOINT_WAVES:
            checkpoint.save(prefix, latest)
            saved = latest
            waves = 0

    try:
        if scan is None and metal is None:
            result = mine_prepared(prepared, budget - next_nonce, batch_size, next_nonce, check, progress)
        else:
            result = mine_native(prepared, budget - next_nonce, batch_size, next_nonce,
                                 check, scan, pool, workers, progress, metal)
    finally:
        if latest != saved:
            checkpoint.save(prefix, latest)
    winner = int.from_bytes(result[0][76:80], "little")
    checkpoint.save(prefix, winner + 1, winner)
    return result


def bitcoin_cli(executable, datadir, rpc_port=None, *, chain="regtest"):
    command = [executable, f"-chain={chain}"]
    if datadir is not None:
        command.append(f"-datadir={datadir}")
    if rpc_port is not None:
        command.append(f"-rpcport={rpc_port}")

    def call(method, *args, stdin=None):
        invocation = [*command, method, *args]
        if stdin is not None:
            invocation = [*command, "-stdin", method, *args]
        result = subprocess.run(invocation, input=stdin, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise ValueError(result.stderr.strip() or f"{method} failed")
        return result.stdout.strip()

    return call


def run_miner(call, args, payout_script, scan, pool, workers, path_cache=None, ledger=None,
              checkpoint=None, metal=None):
    report_odds = getattr(args, "report_odds", False)
    wins = {"Zero": 0, "Previous": 0, "Tie": 0, "Neither": 0}
    hash_pair = lru_cache(maxsize=16_384)(double_sha)
    accepted = 0
    switches = 0
    discarded_hashes = 0
    fresh_hashes = 0
    mining_seconds = 0.0
    refresh_started = None
    started_at = perf_counter()
    first_acceptance = None
    first_report = None
    sample_attempts = []
    sample_seconds = []
    while accepted < args.blocks:
        template = json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))
        parent = template["previousblockhash"]
        check = tip_guard(call, parent)
        completed = 0

        def search(first_nonce=0):
            def check_search(attempts, *, force=False):
                check(completed + attempts, force=force)

            if checkpoint is not None:
                return mine_compact(prepared, args.attempts, args.batch_size, check_search,
                                    scan, pool, workers, checkpoint, metal)
            if ledger is not None:
                return mine_checkpointed(prepared, args.attempts, args.batch_size, check_search,
                                         scan, pool, workers if scan is not None else 1, ledger)
            if scan is None and metal is None:
                return mine_prepared(prepared, args.attempts, args.batch_size, first_nonce, check_search)
            return mine_native(prepared, args.attempts, args.batch_size, first_nonce,
                               check_search, scan, pool, workers, metal=metal)

        try:
            check(0)
            before = hash_pair.cache_info().hits
            prepared = prepare_template(template, payout_script, hash_pair, path_cache)
            prepared_at = perf_counter()
            if refresh_started is not None:
                print(f"Replacement job prepared in {(perf_counter() - refresh_started) * 1000:,.1f} ms")
                refresh_started = None
            reused = hash_pair.cache_info().hits - before
            if args.compare_starts:
                parent_header = json.loads(call("getblockheader", parent))
                candidates = []
                for first_nonce in (0, parent_header["nonce"]):
                    try:
                        result = search(first_nonce)
                    except NoQualifyingNonce:
                        result = None
                    candidates.append(result)
                    completed += result[2] if result else args.attempts
                counts = [item[2] if item else args.attempts + 1 for item in candidates]
                if counts[0] == counts[1]:
                    winner = "Tie" if candidates[0] else "Neither"
                else:
                    winner = "Zero" if counts[0] < counts[1] else "Previous"
                candidate = candidates[0] or candidates[1]
                if candidate is None:
                    wins[winner] += 1
                    break
            else:
                candidate = search()
            block, block_id, attempts, seconds = candidate
            found_at = perf_counter()
            check(completed or attempts, force=True)
            response = call("submitblock", stdin=block.hex() + "\n")
            if response and response != "null":
                # A competing block can arrive between the preflight and submission.
                check(completed or attempts, force=True)
                raise ValueError(f"Bitcoin Core rejected block {block_id}: {response}")
            if call("getblockhash", str(template["height"])) != block_id:
                check(completed or attempts, force=True)
                raise ValueError(f"Block {block_id} was not confirmed at the expected height")
        except StaleJob as stale:
            switches += 1
            discarded_hashes += stale.attempts
            refresh_started = perf_counter()
            print(f"Tip changed; discarded old job after {stale.attempts:,} hashes. Refreshing template.",
                  flush=True)
            continue
        accepted += 1
        if first_acceptance is None:
            first_acceptance = perf_counter() - started_at
            if report_odds:
                first_report = prepared_at - started_at, found_at - started_at, attempts, prepared[2]
        if report_odds:
            sample_attempts.append(attempts)
            sample_seconds.append(seconds)
        fresh_hashes += attempts
        mining_seconds += seconds
        if args.compare_starts:
            wins[winner] += 1
            values = [str(item[2]) if item else "no hit" for item in candidates]
            print(f"Height {template['height']} attempts: zero={values[0]}, "
                  f"parent nonce={values[1]} ({winner})")
        print(f"Accepted height {template['height']}: {block_id} "
              f"({attempts:,} hashes in {seconds:.4f} s)", flush=True)
        if template["transactions"]:
            print(f"  Included {len(template['transactions']):,} template transactions | "
                  f"reused {reused:,} Merkle pair hashes")
    if args.compare_starts:
        print("Paired regtest results: " + ", ".join(f"{key}={value}" for key, value in wins.items()))
    if fresh_hashes:
        print(f"Accepted-job search, including tip checks: {fresh_hashes:,} hashes "
              f"at {fresh_hashes / mining_seconds:,.0f} hashes/s")
        print(f"First regtest block accepted in {first_acceptance:.3f} s "
              f"(including template preparation and submission)")
    print(f"Tip switches: {switches:,} | hashes on discarded jobs: {discarded_hashes:,}")
    if path_cache is not None:
        print(f"Persistent Merkle paths: {path_cache.hits:,} hits, {path_cache.misses:,} misses")
    if first_report is not None:
        prepared_after, found_after, attempts, target = first_report
        probability = per_hash_probability(target)
        print(f"First accepted job ready after {prepared_after:.3f} s; qualifying result returned "
              f"after {found_after:.3f} s and {attempts:,} search hashes")
        print(f"First job target: {probability:.2%} per fresh hash | "
              f"expected {1 / probability:.2f} hashes | "
              f"95% chance within {attempts_for_chance(probability, 0.95):,} hashes")
        print(f"Across {len(sample_attempts):,} accepted jobs: "
              f"median {median(sample_attempts):g} completed hashes and "
              f"{median(sample_seconds) * 1000:,.2f} ms per search")


class BenchmarkFinished(Exception):
    pass


def sustained_load(call, args, payout_script, scan, pool, workers, path_cache=None, ledger=None,
                   checkpoint=None, metal=None):
    stop = Event()
    hash_pair = lru_cache(maxsize=16_384)(double_sha)
    forced_blocks = 0
    if args.force_tip_every:
        descriptor = json.loads(call("getdescriptorinfo", "raw(51)"))["descriptor"]

    def advance_tip():
        nonlocal forced_blocks
        while not stop.wait(args.force_tip_every):
            call("generatetodescriptor", "1", descriptor)
            forced_blocks += 1

    start = perf_counter()
    deadline = start + args.benchmark_seconds
    total = fresh = possibly_stale = switches = 0
    refresh_started = None
    refresh_times = []
    with ThreadPoolExecutor(max_workers=1) as changes:
        forcing = changes.submit(advance_tip) if args.force_tip_every else None
        try:
            while perf_counter() < deadline:
                if forcing is not None and forcing.done():
                    forcing.result()
                template = json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))
                check_tip = tip_guard(call, template["previousblockhash"])
                verified = 0

                def check(attempts, *, force=False):
                    nonlocal verified
                    expired = perf_counter() >= deadline
                    if check_tip(attempts, force=force or expired):
                        verified = attempts
                    if expired:
                        raise BenchmarkFinished

                # The zero target lets the regular loop run without stopping on
                # regtest's easy target. Nothing from this phase is submitted.
                try:
                    check_tip(0)
                    header, body, _ = prepare_template(template, payout_script, hash_pair, path_cache)
                    if refresh_started is not None:
                        refresh_times.append(perf_counter() - refresh_started)
                        refresh_started = None
                    prepared = (header, body, 0)
                    if checkpoint is not None:
                        mine_compact(prepared, UINT32, args.batch_size, check, scan, pool,
                                     workers, checkpoint, metal)
                    elif ledger is not None:
                        mine_checkpointed(prepared, UINT32, args.batch_size, check, scan, pool,
                                           workers if scan is not None else 1, ledger)
                    elif scan is None and metal is None:
                        mine_prepared(prepared, UINT32, args.batch_size, check=check)
                    else:
                        mine_native(prepared, UINT32, args.batch_size, 0, check, scan, pool, workers,
                                    metal=metal)
                except BenchmarkFinished:
                    total += verified
                    fresh += verified
                    break
                except StaleJob as stale:
                    switches += 1
                    total += stale.attempts
                    fresh += verified
                    possibly_stale += stale.attempts - verified
                    refresh_started = perf_counter()
                    continue
                except NoQualifyingNonce:
                    total += verified
                    fresh += verified
                    print("Sustained test finished early: exhausted the nonce space for the current prefix.")
                    break
                raise RuntimeError("Unexpected zero-target result in sustained load test")
        finally:
            elapsed = perf_counter() - start
            stop.set()
            if forcing is not None:
                forcing.result()

    print(f"Sustained run: {total:,} hashes in {elapsed:.2f} s "
          f"({total / elapsed:,.0f} hashes/s)")
    print(f"Fresh at tip checks: {fresh:,} ({fresh / elapsed:,.0f} hashes/s) | "
          f"possibly stale between checks: {possibly_stale:,}")
    print(f"Observed tip switches: {switches:,} | forced regtest blocks: {forced_blocks:,} | "
          f"Merkle cache hits: {hash_pair.cache_info().hits:,}")
    if refresh_times:
        print(f"Slowest observed tip switch to fresh job: {max(refresh_times) * 1000:,.1f} ms")
    if path_cache is not None:
        print(f"Persistent Merkle paths: {path_cache.hits:,} hits, {path_cache.misses:,} misses")
    return fresh / elapsed, total, switches


def compare_work_log(call, args, payout_script, scan, pool, workers):
    tip = call("getbestblockhash")
    print("\nWithout a work log", flush=True)
    baseline, _, switches = sustained_load(call, args, payout_script, scan, pool, workers)
    if switches or call("getbestblockhash") != tip:
        raise ValueError("The tip changed during the baseline; rerun on a steady regtest tip")
    print("\nWith a temporary SQLite work log", flush=True)
    with TemporaryDirectory(prefix="btc-work-log-bench-") as directory:
        with closing(sqlite3.connect(Path(directory) / "work.sqlite3")) as connection:
            ledger = NonceLedger(connection)
            checkpointed, total, switches = sustained_load(
                call, args, payout_script, scan, pool, workers, ledger=ledger
            )
            saved = ledger.total_completed()
    if switches or call("getbestblockhash") != tip:
        raise ValueError("The tip changed during the checkpointed run; rerun on a steady regtest tip")
    if saved != total:
        raise RuntimeError(f"Work log saved {saved:,} of {total:,} measured hashes")
    if baseline <= 0 or checkpointed <= 0:
        raise ValueError("Benchmark too short to compare throughput; use a longer duration")
    difference = (checkpointed / baseline - 1) * 100
    print(f"\nVerified {saved:,} completed hashes in the temporary log")
    print(f"Throughput change with checkpointing: {difference:+.1f}%")
    if args.compare_compact:
        print("\nWith a temporary compact checkpoint", flush=True)
        with TemporaryDirectory(prefix="btc-compact-bench-") as directory:
            with open_checkpoint(Path(directory) / "checkpoint.sqlite3") as checkpoint:
                compact, total, switches = sustained_load(
                    call, args, payout_script, scan, pool, workers, checkpoint=checkpoint
                )
                saved = checkpoint.total_completed()
                writes = checkpoint.writes
        if switches or call("getbestblockhash") != tip:
            raise ValueError("The tip changed during the compact run; rerun on a steady regtest tip")
        if saved != total:
            raise RuntimeError(f"Compact checkpoint saved {saved:,} of {total:,} measured hashes")
        print(f"Verified {saved:,} completed hashes in {writes:,} checkpoint writes")
        print(f"Throughput change with compact checkpoints: {(compact / baseline - 1) * 100:+.1f}%")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="path to Bitcoin Core's bitcoin-cli")
    parser.add_argument("--datadir", type=Path, help="Bitcoin Core data directory")
    parser.add_argument("--blocks", type=int, default=3)
    parser.add_argument("--attempts", type=int, default=10_000, help="maximum hashes per block")
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--engine", choices=("auto", "native", "python", "metal", "hybrid"), default="auto")
    parser.add_argument("--gpu-batch-size", type=int, default=262_144, help="nonces per Metal dispatch")
    parser.add_argument("--workers", type=int, default=4, help="number of native workers")
    parser.add_argument("--benchmark-seconds", type=float, default=0,
                        help="measure sustained load on live regtest templates before mining")
    parser.add_argument("--benchmark-only", action="store_true",
                        help="stop after the sustained measurement")
    parser.add_argument("--compare-work-log", action="store_true",
                        help="compare sustained hashing with and without a temporary work log")
    parser.add_argument("--compare-compact", action="store_true",
                        help="also measure the compact checkpoint in the work-log comparison")
    parser.add_argument("--force-tip-every", type=float, default=0,
                        help="during measurement, generate a regtest block at this interval in seconds")
    parser.add_argument("--payout-address", help="Bitcoin Core regtest address for block rewards")
    parser.add_argument("--merkle-cache", type=Path, help="local SQLite file for reusable Merkle paths")
    parser.add_argument("--work-log", type=Path, help="local SQLite file for completed nonce ranges")
    parser.add_argument("--checkpoint-log", type=Path,
                        help="local SQLite file for compact single-miner checkpoints")
    parser.add_argument("--compare-starts", action="store_true",
                        help="compare zero with the previous block's nonce on each regtest template")
    parser.add_argument("--report-odds", action="store_true",
                        help="report first-result timings and the target's theoretical odds")
    args = parser.parse_args()
    if min(args.blocks, args.batch_size, args.workers) < 1 or not 1 <= args.attempts <= UINT32:
        parser.error("blocks, batch size and workers must be positive and attempts must be between 1 and 2^32")
    durations = (args.benchmark_seconds, args.force_tip_every)
    if any(not isfinite(value) or value < 0 for value in durations):
        parser.error("benchmark and tip intervals must be nonnegative finite values")
    if args.force_tip_every and args.force_tip_every >= args.benchmark_seconds:
        parser.error("the forced tip interval must be shorter than the sustained benchmark")
    if args.benchmark_only and not args.benchmark_seconds:
        parser.error("--benchmark-only requires --benchmark-seconds")
    if args.compare_work_log and (
        not args.benchmark_only or args.force_tip_every or args.compare_starts
        or args.merkle_cache is not None or args.batch_size > 32_768
    ):
        parser.error("--compare-work-log requires --benchmark-only, a steady tip, "
                     "and batches of at most 32768 without other experiments")
    if args.work_log is not None and (args.compare_starts or args.benchmark_only):
        parser.error("--work-log applies only to ordinary block searches")
    if args.compare_compact and not args.compare_work_log:
        parser.error("--compare-compact requires --compare-work-log")
    if args.checkpoint_log is not None and (
        args.work_log is not None or args.compare_starts or args.benchmark_only
    ):
        parser.error("--checkpoint-log applies only to ordinary block searches without --work-log")
    if args.report_odds and (args.benchmark_only or args.compare_starts):
        parser.error("--report-odds applies only to ordinary block searches")
    uses_metal = args.engine in ("metal", "hybrid")
    if uses_metal and (
        not 1 <= args.gpu_batch_size < UINT32
        or args.work_log is not None or args.compare_work_log or args.compare_starts
    ):
        parser.error("Metal uses a positive 32-bit GPU batch and does not support range leases or paired search tests")

    call = bitcoin_cli(args.bitcoin_cli, args.datadir)
    try:
        if json.loads(call("getblockchaininfo"))["chain"] != "regtest":
            raise ValueError("The connected node must be on regtest")
        payout_script = b"\x51"
        if args.payout_address is not None:
            address = json.loads(call("validateaddress", args.payout_address))
            if not address["isvalid"]:
                raise ValueError("Bitcoin Core rejected the payout address for regtest")
            payout_script = bytes.fromhex(address["scriptPubKey"])
            print(f"Regtest payout address: {address['address']}", flush=True)
        workers = 0 if args.engine == "metal" else (1 if args.compare_starts else args.workers)
        with ExitStack() as stack:
            path_cache = None
            ledger = None
            checkpoint = None
            if args.merkle_cache is not None:
                connection = stack.enter_context(closing(sqlite3.connect(args.merkle_cache)))
                path_cache = MerklePathCache(connection)
            if args.work_log is not None:
                connection = stack.enter_context(closing(sqlite3.connect(args.work_log)))
                ledger = NonceLedger(connection)
            if args.checkpoint_log is not None:
                checkpoint = stack.enter_context(open_checkpoint(args.checkpoint_log))
            scan = None
            pool = None
            metal = stack.enter_context(open_metal_worker(args.gpu_batch_size)) if uses_metal else None
            if args.engine not in ("python", "metal"):
                directory = stack.enter_context(TemporaryDirectory(prefix="btc-regtest-native-"))
                try:
                    scan = build_native(directory, "scan_range")
                except (OSError, subprocess.CalledProcessError) as error:
                    if args.engine in ("native", "hybrid"):
                        raise ValueError(f"Cannot build native engine: {error}") from error
                    print(f"Native engine unavailable; using Python ({error})")
            if scan is not None or metal is not None:
                pool = stack.enter_context(ThreadPoolExecutor(max_workers=workers + int(uses_metal)))
            label = "Python"
            if scan is not None:
                unit = "worker" if workers == 1 else "workers"
                label = f"native ({workers} {unit})"
            if metal is not None:
                label = f"Metal ({metal.device})" + (f" + {label}" if scan is not None else "")
            print(f"Regtest engine: {label}", flush=True)
            if args.compare_work_log:
                compare_work_log(call, args, payout_script, scan, pool, workers)
            elif args.benchmark_seconds:
                sustained_load(call, args, payout_script, scan, pool, workers, path_cache, metal=metal)
            if not args.benchmark_only:
                run_miner(call, args, payout_script, scan, pool, workers, path_cache, ledger,
                          checkpoint, metal)
    except FileNotFoundError:
        parser.exit(1, "Bitcoin Core bitcoin-cli not found. Install it or pass --bitcoin-cli PATH.\n")
    except (OSError, ValueError, RuntimeError, sqlite3.DatabaseError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
