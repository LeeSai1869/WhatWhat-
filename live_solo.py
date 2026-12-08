"""Run a bounded Bitcoin mainnet solo session through a local Bitcoin Core node."""
import argparse
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from secrets import randbits
from struct import pack
import sqlite3
import subprocess
from time import monotonic

from filter_regtest import read_template
from merkle_cache import MerklePathCache
from metal_engine import open_metal_worker
from miner import UINT32, double_sha
from regtest import (
    NoQualifyingNonce, StaleJob, bitcoin_cli, mine_native, prepare_template, tip_guard,
)


class LoggedScan:
    """Collect low hashes with the existing Metal target kernel."""

    def __init__(self, metal, record, threshold):
        self.metal = metal
        self.batch_size = metal.batch_size
        self.record = record
        self.threshold = threshold
        self.logged = 0
        self.best = None
        self.interval_best = None

    def scan(self, prefix, first, count, target):
        network_target = int.from_bytes(target, "little")
        cutoff = max(network_target, self.threshold)
        encoded_cutoff = cutoff.to_bytes(32, "little")
        offset = 0
        while offset < count:
            hit = self.metal.scan(prefix, first + offset, count - offset, encoded_cutoff)
            if not hit:
                break
            offset += hit
            nonce = first + offset - 1
            digest = double_sha(prefix + pack("<I", nonce))
            value = int.from_bytes(digest, "little")
            if value > cutoff:
                raise RuntimeError("GPU diagnostic hash failed CPU verification")
            if value <= self.threshold:
                self.logged += 1
                if self.best is None or value < self.best:
                    self.best = value
                if self.interval_best is None or value < self.interval_best:
                    self.interval_best = value
                self.record("low_hash", prefix=prefix.hex(), nonce=nonce, hash=digest[::-1].hex(),
                            hash_to_network_target=value / network_target,
                            meets_network_target=value <= network_target)
            if value <= network_target:
                return offset
        return 0


def mine(call, scan, metal, payout_script, seconds, record=None, log_bits=35, report_seconds=300):
    if record:
        metal = LoggedScan(metal, record, (1 << (256 - log_bits)) - 1)
        record("start", log_zero_bits=log_bits, seconds=seconds,
               report_seconds=report_seconds)
    start = monotonic()
    deadline = start + seconds
    report_start = start
    attempts = switches = accepted = 0
    previous_attempts = previous_hits = previous_switches = previous_accepted = 0

    def report(now, *, final=False):
        nonlocal report_start, previous_attempts, previous_hits, previous_switches, previous_accepted
        duration = now - report_start
        if duration <= 0 or (not final and duration < report_seconds):
            return
        hashes = attempts - previous_attempts
        rate = hashes / duration
        if record:
            best = metal.interval_best
            hits = metal.logged - previous_hits
            record("interval", elapsed_seconds=now - start, duration_seconds=duration,
                   distinct_hashes=hashes, hashes_per_second=rate, logged_hashes=hits,
                   best_logged_hash=None if best is None else f"{best:064x}",
                   tip_changes=switches - previous_switches,
                   accepted_blocks=accepted - previous_accepted, partial=duration < report_seconds)
            metal.interval_best = None
            previous_hits = metal.logged
        print(f"Interval: {hashes:,} hashes in {duration:.2f}s | {rate:,.0f} hashes/s",
              flush=True)
        report_start = now
        previous_attempts, previous_switches, previous_accepted = attempts, switches, accepted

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
                template_start = attempts
                if record:
                    header, _, target = prepared
                    record("template", height=template["height"], parent=parent,
                           prefix=header.prefix().hex(), version=header.version,
                           timestamp=header.timestamp, merkle_root=header.root[::-1].hex(),
                           bits=f"{header.bits:08x}", network_target=f"{target:064x}")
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
                        report(monotonic())
                except StaleJob as stale:
                    attempts += stale.attempts
                    switches += 1
                    print("Tip changed; refreshing template", flush=True)
                finally:
                    if record:
                        record("coverage", prefix=header.prefix().hex(),
                               attempted_from_nonce=0, distinct_hashes=attempts - template_start)
                    report(monotonic())
    finally:
        connection.close()
        ended = monotonic()
        if record:
            report(ended, final=True)
        elapsed = ended - start
        if record:
            record("summary", distinct_hashes=attempts, elapsed_seconds=elapsed,
                   tip_changes=switches, accepted_blocks=accepted, logged_hashes=metal.logged,
                   best_logged_hash=None if metal.best is None else f"{metal.best:064x}")
            print(f"Logged {metal.logged:,} hashes with at least {log_bits} leading zero bits",
                  flush=True)
            if metal.best is not None:
                print(f"Lowest hash: {metal.best:064x}", flush=True)
        print(f"Session: {attempts:,} hashes in {elapsed:.2f}s | "
              f"{switches:,} observed tip changes | {accepted:,} accepted blocks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payout-address", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    parser.add_argument("--log", type=Path, help="write sampled low hashes and template coverage to a new JSONL file")
    parser.add_argument("--log-bits", type=int, default=35, help="leading zero bits required for a logged hash")
    parser.add_argument("--report-seconds", type=int, help="seconds between progress summaries")
    args = parser.parse_args()
    if args.report_seconds is not None and args.report_seconds < 1:
        parser.error("--report-seconds must be positive")
    if not 24 <= args.log_bits <= 255:
        parser.error("--log-bits must be between 24 and 255")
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
        with ExitStack() as stack:
            metal = stack.enter_context(open_metal_worker(262144))
            print(f"GPU: {metal.device}", flush=True)
            record = None
            if args.log:
                log = stack.enter_context(args.log.open("x", encoding="utf-8", buffering=1))

                def record(event, **fields):
                    print(json.dumps({"event": event, **fields}), file=log)

            mine(call, None, metal, payout_script, args.seconds, record, args.log_bits,
                 args.report_seconds or (300 if record else 5))
    except KeyboardInterrupt:
        parser.exit(130, "Stopped by user\n")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
