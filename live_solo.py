"""Run a bounded Bitcoin mainnet solo session through a local Bitcoin Core node."""
import argparse
from contextlib import ExitStack
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from random import Random
from secrets import randbits
from struct import pack
import sqlite3
import subprocess
from time import monotonic

from adaptive_search import FIELDS, PairHistory, candidates, hash_candidate, search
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
        self.batch_best = None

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
                if self.batch_best is None or value < self.batch_best[0]:
                    self.batch_best = value, nonce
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


def explore(template, base, alternates, anchor_nonce, anchor_hash, check, deadline, history=None):
    base_header, _, target = base
    bodies = {job[0].root: job for job in (base, *alternates)}
    reserved = set(template.get("vbavailable", {}).values())
    required = template.get("vbrequired", 0)
    versions = [base_header.version]
    for bit in range(13, 29):
        if bit not in reserved and not required & (1 << bit):
            versions.append(base_header.version ^ (1 << bit))
            break
    values = versions, range(base_header.timestamp, min(base_header.timestamp + 8, UINT32)), bodies
    anchor = base_header.version, base_header.timestamp, base_header.root, anchor_nonce
    rng = Random(anchor_hash)
    winner = None
    evaluated = set()

    def domain(current, fixed):
        return candidates(values, current, fixed, rng, anchor[:3])

    def evaluate(candidate):
        nonlocal winner
        if winner is not None or monotonic() >= deadline:
            return None
        version, timestamp, root, nonce = candidate
        header, body, _ = bodies[root]
        header = replace(header, version=version, timestamp=timestamp)
        value = hash_candidate(header, nonce)
        evaluated.add(candidate)
        if value <= target:
            winner = (header.prefix() + pack("<I", nonce) + body, f"{value:064x}")
        return value

    check(0)
    best, value, attempts, phases = search(anchor, anchor_hash, domain, evaluate, budget=512, history=history)
    control_count = 0
    control_best = None
    if winner is None and attempts:
        for candidate in domain(anchor, ()):
            if candidate in evaluated:
                continue
            score = evaluate(candidate)
            if score is None:
                break
            control_best = score if control_best is None else min(control_best, score)
            control_count += 1
            if winner is not None or control_count == attempts:
                break
    version, timestamp, root, nonce = best
    return winner, attempts + control_count, {
        "adaptive_hashes": attempts, "control_hashes": control_count,
        "control_best_hash": None if control_best is None else f"{control_best:064x}",
        "anchor_nonce": anchor_nonce, "anchor_hash": f"{anchor_hash:064x}",
                              "best_hash": f"{value:064x}", "version": version,
                              "timestamp": timestamp, "merkle_root": root[::-1].hex(),
                              "nonce": nonce, "phases": phases}


def mine(call, scan, metal, payout_script, seconds, record=None, log_bits=35, report_seconds=300, adaptive=False):
    if record:
        metal = LoggedScan(metal, record, (1 << (256 - log_bits)) - 1)
        record("start", log_zero_bits=log_bits, seconds=seconds,
               report_seconds=report_seconds, adaptive=adaptive)
    start = monotonic()
    deadline = start + seconds
    report_start = start
    attempts = switches = accepted = adaptive_attempts = 0
    previous_adaptive = 0
    previous_attempts = previous_hits = previous_switches = previous_accepted = 0

    def report(now, *, final=False):
        nonlocal report_start, previous_attempts, previous_hits, previous_switches, previous_accepted
        nonlocal previous_adaptive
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
                   accepted_blocks=accepted - previous_accepted, partial=duration < report_seconds,
                   adaptive_hashes=adaptive_attempts - previous_adaptive)
            previous_adaptive = adaptive_attempts
            metal.interval_best = None
            previous_hits = metal.logged
        print(f"Interval: {hashes:,} hashes in {duration:.2f}s | {rate:,.0f} hashes/s",
              flush=True)
        report_start = now
        previous_attempts, previous_switches, previous_accepted = attempts, switches, accepted

    extra_nonce = randbits(32)
    adaptive_parent = None
    parent_best = None
    parent_record = None
    history = None
    connection = sqlite3.connect(":memory:")
    try:
        cache = MerklePathCache(connection)
        with ThreadPoolExecutor(max_workers=1) as pool:
            while monotonic() < deadline:
                template = read_template(call)
                parent = template["previousblockhash"]
                check = tip_guard(call, parent)
                if parent != adaptive_parent:
                    adaptive_parent, parent_best, parent_record = parent, None, None
                    history = PairHistory() if adaptive else None
                prepared = prepare_template(template, payout_script, path_cache=cache,
                                            extra_nonce=extra_nonce)
                extra_nonce = (extra_nonce + 1) % UINT32
                refresh = monotonic() + 30
                print(f"Mining height {template['height']} on {parent}", flush=True)
                nonce = 0
                template_start = attempts - adaptive_attempts
                if record:
                    header, _, target = prepared
                    record("template", height=template["height"], parent=parent,
                           prefix=header.prefix().hex(), version=header.version,
                           timestamp=header.timestamp, merkle_root=header.root[::-1].hex(),
                           bits=f"{header.bits:08x}", network_target=f"{target:064x}")
                try:
                    while nonce < UINT32 and monotonic() < min(refresh, deadline):
                        count = min(UINT32 - nonce, 8 * metal.batch_size if metal else 32768)
                        if adaptive:
                            metal.batch_best = None
                        candidate = None
                        try:
                            block, block_id, done, _ = mine_native(
                                prepared, count, 32768, nonce, check, scan, pool,
                                0 if metal else 1, metal=metal, force_final_check=False)
                        except NoQualifyingNonce:
                            attempts += count
                            nonce += count
                            if adaptive and metal.batch_best is not None:
                                value, anchor_nonce = metal.batch_best
                                if parent_best is None or value < parent_best:
                                    anchor_fields = (header.version, header.timestamp, header.root, anchor_nonce)
                                    shared = [field for field, current, prior
                                              in zip(FIELDS, anchor_fields, parent_record or ())
                                              if current == prior]
                                    alternates = [
                                        prepare_template(template, payout_script, path_cache=cache,
                                                         extra_nonce=(extra_nonce + i) % UINT32)
                                        for i in range(3)
                                    ]
                                    extra_nonce = (extra_nonce + len(alternates)) % UINT32
                                    check(0)
                                    history.remember(shared)
                                    candidate, used, details = explore(
                                        template, prepared, alternates, anchor_nonce, value, check, deadline,
                                        history)
                                    adaptive_attempts += used
                                    attempts += used
                                    parent_best = int(details["best_hash"], 16)
                                    parent_record = (details["version"], details["timestamp"],
                                                     bytes.fromhex(details["merkle_root"])[::-1],
                                                     details["nonce"])
                                    record("adaptive_trial", prefix=header.prefix().hex(),
                                           parent=parent, anchor_shared=shared,
                                           distinct_hashes=used, **details)
                        else:
                            attempts += done
                            candidate = block, block_id
                        if candidate is not None:
                            block, block_id = candidate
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
                               attempted_from_nonce=0, distinct_hashes=attempts - adaptive_attempts - template_start)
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
                   adaptive_hashes=adaptive_attempts,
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
    parser.add_argument("--adaptive", action="store_true", help="probe four header fields after a new low for the current tip")
    args = parser.parse_args()
    if args.adaptive and not args.log:
        parser.error("--adaptive requires --log to record the experiment")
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
                 args.report_seconds or (300 if record else 5), adaptive=args.adaptive)
    except KeyboardInterrupt:
        parser.exit(130, "Stopped by user\n")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
