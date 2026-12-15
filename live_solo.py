"""Run a bounded Bitcoin mainnet solo session through a local Bitcoin Core node."""
import argparse
from contextlib import ExitStack, closing
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from random import Random
from secrets import randbits
from struct import pack
import sqlite3
import subprocess
from time import monotonic, time

from adaptive_search import FIELDS, PairHistory, candidates, hash_candidate, search
from filter_regtest import read_template
from live_digits import VERSION_MASK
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

    def scan(self, prefix, first, count, target, *, stop_on_target=True):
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
            if stop_on_target and value <= network_target:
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


def mine(call, scan, metal, payout_script, seconds, record=None, log_bits=35, report_seconds=300, adaptive=False,
         fixed_version=None):
    if record:
        metal = LoggedScan(metal, record, (1 << (256 - log_bits)) - 1)
        record("start", log_zero_bits=log_bits, seconds=seconds,
               report_seconds=report_seconds, adaptive=adaptive, fixed_version=fixed_version)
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
                if fixed_version is not None:
                    header, body, target = prepared
                    allowed = VERSION_MASK & ~int(template.get("vbrequired", 0))
                    if (fixed_version ^ header.version) & ~allowed:
                        raise ValueError("Fixed version is incompatible with the node template")
                    prepared = replace(header, version=fixed_version), body, target
                    refresh = deadline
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
                               attempted_from_nonce=0, distinct_hashes=attempts - adaptive_attempts - template_start,
                               full_sweep=nonce == UINT32)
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


WINDOW_LADDER = (1, 900, 1800, 2700, 4500, 5400, 6300, 7200)


def window_timestamps(header, minimum, now, step):
    """Match wall-clock time to a distinct valid ladder point within the experiment."""
    median_time = minimum - 1
    if not minimum <= now <= median_time + 3600:
        return header.timestamp, None
    for index in range(len(WINDOW_LADDER)):
        candidate = median_time + WINDOW_LADDER[(step + index) % len(WINDOW_LADDER)]
        if candidate != now and minimum <= candidate <= now + 7200:
            return now, candidate
    return now, None


def compare_timestamps(call, metal, payout_script, seconds, record, log_bits, report_seconds,
                       batch_count=1 << 26, *, window=False):
    """Run matched GPU sweeps with a timestamp taken from a low hash on this tip."""
    threshold = (1 << (256 - log_bits)) - 1
    scanner = LoggedScan(metal, lambda *_args, **_fields: None, threshold)
    started = last_report = monotonic()
    deadline = started + seconds if seconds else float("inf")
    next_template = started
    parent = anchor = template = check = None
    extra_nonce = randbits(32)
    attempts = accepted = tip_changes = pairs = 0
    comparison = "ladder" if window else "locked"
    hits = {"current": 0, comparison: 0}
    matched_best = dict.fromkeys(hits)
    window_counts = {"inside": 0, "outside": 0}
    last_attempts = last_pairs = 0
    last_hits = hits.copy()
    record("start", mode="timestamp_window" if window else "timestamp_comparison", seconds=seconds, log_zero_bits=log_bits,
           report_seconds=report_seconds, nonces_per_arm=batch_count)

    def report(event, now):
        duration = now - last_report
        completed = pairs - last_pairs
        record(event, elapsed_seconds=now - started, duration_seconds=duration,
               distinct_hashes=attempts if event == "summary" else attempts - last_attempts,
               pairs=pairs if event == "summary" else completed,
               hits=hits if event == "summary" else {arm: hits[arm] - last_hits[arm] for arm in hits},
               best_hash_to_target=matched_best, accepted_blocks=accepted, tip_changes=tip_changes,
               **({"window": window_counts.copy()} if window else {}))
        print(f"{event.capitalize()}: {pairs:,} matched pairs | current {hits['current']:,} hits | "
              f"{comparison} {hits[comparison]:,} hits | {attempts / max(now - started, 1e-6):,.0f} hashes/s",
              flush=True)

    try:
        with closing(sqlite3.connect(":memory:")) as connection:
            cache = MerklePathCache(connection)
            while monotonic() < deadline:
                now = monotonic()
                if template is None or now >= next_template:
                    template = read_template(call)
                    new_parent = template["previousblockhash"]
                    if new_parent != parent:
                        tip_changes += parent is not None
                        parent, anchor = new_parent, None
                        check = tip_guard(call, parent)
                        record("parent", parent=parent, height=template["height"])
                    next_template = now + 2
                if anchor is not None and anchor < template["mintime"]:
                    record("anchor_expired", parent=parent, timestamp=anchor,
                           minimum_timestamp=template["mintime"])
                    anchor = None

                header, body, target = prepare_template(
                    template, payout_script, path_cache=cache, extra_nonce=extra_nonce)
                extra_nonce = (extra_nonce + 1) % UINT32
                if window:
                    wall_clock = int(time())
                    current, alternative = window_timestamps(header, template["mintime"], wall_clock, pairs)
                    inside = template["mintime"] <= wall_clock < template["mintime"] + 3600
                    window_counts["inside" if inside else "outside"] += 1
                    header = replace(header, timestamp=current)
                else:
                    alternative = anchor
                paired = alternative is not None and alternative != header.timestamp
                arms = [("current", header)]
                if paired:
                    arms.append((comparison, replace(header, timestamp=alternative)))
                    if pairs % 2:
                        arms.reverse()
                results = {}
                height = template["height"]
                try:
                    for arm, candidate in arms:
                        if monotonic() >= deadline:
                            break
                        check(0)
                        scanner.batch_best = None
                        before = scanner.logged
                        prefix = candidate.prefix()
                        hit = scanner.scan(prefix, 0, batch_count, target.to_bytes(32, "little"))
                        attempts += hit or batch_count
                        result = {"hashes": hit or batch_count, "hits": scanner.logged - before,
                                  "timestamp": candidate.timestamp}
                        if scanner.batch_best is not None:
                            value, nonce = scanner.batch_best
                            result.update(best_hash=f"{value:064x}", nonce=nonce,
                                          best_hash_to_target=value / target)
                        results[arm] = result
                        if hit:
                            check(0, force=True)
                            block = prefix + pack("<I", hit - 1) + body
                            response = call("submitblock", stdin=block.hex() + "\n")
                            if response not in ("", "null"):
                                if call("getbestblockhash") != parent:
                                    raise StaleJob(0)
                                raise RuntimeError(f"Bitcoin Core rejected timestamp candidate: {response}")
                            accepted += 1
                            record("accepted", parent=parent, height=template["height"],
                                   arm=arm, hash=double_sha(block[:80])[::-1].hex())
                            template = None
                            break
                        check(0)
                except StaleJob:
                    template = None

                if paired and len(results) == 2 and template is not None:
                    pairs += 1
                    for arm, result in results.items():
                        hits[arm] += result["hits"]
                        value = result.get("best_hash_to_target")
                        if value is not None and (matched_best[arm] is None or value < matched_best[arm]):
                            matched_best[arm] = value
                    record("timestamp_pair", parent=parent, height=height,
                           merkle_root=header.root[::-1].hex(), version=header.version,
                           bits=f"{header.bits:08x}", nonce_start=0,
                           **({"median_time": template["mintime"] - 1} if window else {}), **results)
                elif results:
                    record("unpaired", parent=parent, **results)
                    if not window and anchor is None and "best_hash" in results["current"] and template is not None:
                        anchor = header.timestamp
                        record("anchor", parent=parent, timestamp=anchor, **{
                            key: results["current"][key] for key in ("best_hash", "nonce", "best_hash_to_target")
                        })
                        next_template = monotonic()

                now = monotonic()
                if now - last_report >= report_seconds:
                    report("interval", now)
                    last_report, last_attempts, last_pairs = now, attempts, pairs
                    last_hits = hits.copy()
    finally:
        report("summary", monotonic())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payout-address", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    parser.add_argument("--log", type=Path, help="write sampled low hashes and template coverage to a new JSONL file")
    parser.add_argument("--log-bits", type=int, help="leading zero bits required for a logged hash")
    parser.add_argument("--report-seconds", type=int, help="seconds between progress summaries")
    parser.add_argument("--reuse-rounds", action="store_true", help="reuse the three rounds before the nonce in Metal")
    parser.add_argument("--round61", action="store_true", help="use experimental round-61 rejection in the plain Metal scan")
    parser.add_argument("--adaptive", action="store_true", help="probe four header fields after a new low for the current tip")
    timestamp_modes = parser.add_mutually_exclusive_group()
    timestamp_modes.add_argument("--timestamp-compare", action="store_true",
                        help="compare a locked record timestamp against the current template on the GPU")
    timestamp_modes.add_argument("--timestamp-window-compare", action="store_true",
                                 help="compare the mining clock within 60 minutes above MTP to a timestamp ladder")
    digit_modes = parser.add_mutually_exclusive_group()
    digit_modes.add_argument("--digit-search", dest="digit_search", action="store_const", const="all",
                             help="start with all 16 first digits")
    digit_modes.add_argument("--digit-search-masked", dest="digit_search", action="store_const", const="masked",
                             help="start with first digits permitted by the job mask")
    digit_modes.add_argument("--digit-search-combined", dest="digit_search", action="store_const",
                             const="combined", help="compare both digit strategies with shared sweeps")
    digit_modes.add_argument("--digit-search-fast", dest="digit_search", action="store_const", const="fast",
                             help="start at digit two with submission-eligible version families")
    digit_modes.add_argument("--version-first-pass", dest="digit_search", action="store_const",
                             const="version-pass", help="rank every allowed version before sweeping finalists")
    digit_modes.add_argument("--version-ranked-branches", dest="digit_search", action="store_const",
                             const="version-branches", help="sweep ranked version branches with backtracking")
    digit_modes.add_argument("--version-sweep-2000", dest="digit_search", action="store_const",
                             const="version-2000", help="fully sweep eligible versions starting with 2000")
    digit_modes.add_argument("--version-hybrid", dest="digit_search", action="store_const",
                             const="version-hybrid", help="compare a probed version with a control")
    digit_modes.add_argument("--version-tip-rotation", dest="digit_search", action="store_const",
                             const="version-rotation", help="rotate three ranked policies by chain tip")
    parser.add_argument("--repeat-2000", action="store_true",
                        help="repeat completed 2000 sweeps on fresh templates until the run ends")
    parser.add_argument("--digit-timestamps", type=int, metavar="COUNT",
                        help="matched timestamps per round for --digit-search-fast (default: 2)")
    parser.add_argument("--version-probe-nonces", type=int, metavar="COUNT",
                        help="first-pass nonces per version (default: 5,000,000)")
    parser.add_argument("--fixed-version", type=lambda value: int(value, 16), metavar="HEX",
                        help="fully sweep one version before refreshing the root and timestamp")
    args = parser.parse_args()
    if args.fixed_version is not None:
        if not 0 <= args.fixed_version < UINT32:
            parser.error("--fixed-version must fit in 32 bits")
        if args.digit_search or args.adaptive or args.timestamp_compare or args.timestamp_window_compare:
            parser.error("--fixed-version requires the plain live scan")
    if args.repeat_2000 and args.digit_search != "version-2000":
        parser.error("--repeat-2000 requires --version-sweep-2000")
    if args.version_probe_nonces is not None and args.digit_search not in ("version-pass", "version-hybrid"):
        parser.error("--version-probe-nonces requires --version-first-pass or --version-hybrid")
    timestamp_test = args.timestamp_compare or args.timestamp_window_compare
    if args.round61 and (args.digit_search or args.adaptive or timestamp_test or args.reuse_rounds):
        parser.error("--round61 is for the plain live scan; ranked modes require full hash statistics")
    if args.digit_timestamps is not None and (args.digit_search != "fast" or args.digit_timestamps < 1):
        parser.error("--digit-timestamps requires --digit-search-fast and a positive count")
    if args.digit_search and (not args.log or args.adaptive or timestamp_test):
        parser.error("Digit search requires --log and its own session")
    if timestamp_test and (not args.log or args.adaptive):
        parser.error("Timestamp comparison requires --log and cannot be combined with --adaptive")
    log_bits = args.log_bits if args.log_bits is not None else (28 if timestamp_test else 35)
    if args.adaptive and not args.log:
        parser.error("--adaptive requires --log to record the experiment")
    if args.report_seconds is not None and args.report_seconds < 1:
        parser.error("--report-seconds must be positive")
    if not 24 <= log_bits <= 255:
        parser.error("--log-bits must be between 24 and 255")
    if args.seconds < 0 or (args.seconds == 0 and not (timestamp_test or args.digit_search)):
        parser.error("--seconds must be positive, or 0 for continuous timestamp comparison or digit search")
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
            metal = stack.enter_context(open_metal_worker(262144, round61=args.round61, reuse=args.reuse_rounds))
            variant = " | round-61 scan" if args.round61 else " | reuse first three rounds" if args.reuse_rounds else ""
            print(f"GPU: {metal.device}{variant}", flush=True)
            record = None
            if args.log:
                log = stack.enter_context(args.log.open("x", encoding="utf-8", buffering=1))

                def record(event, **fields):
                    print(json.dumps({"event": event, **fields}), file=log)

            if args.digit_search in ("version-pass", "version-branches", "version-2000", "version-hybrid", "version-rotation"):
                from live_version_pass import DEFAULT_FIRST_NONCES, run_version_pass

                first_nonces = (DEFAULT_FIRST_NONCES if args.version_probe_nonces is None
                                else args.version_probe_nonces)
                run_version_pass(call, metal, payout_script, args.seconds, record,
                                 first_nonces=first_nonces,
                                 branch_search=args.digit_search in ("version-branches", "version-rotation"),
                                 prefix_2000=args.digit_search == "version-2000",
                                 repeat_2000=args.repeat_2000,
                                 hybrid=args.digit_search == "version-hybrid",
                                 rotate_tips=args.digit_search == "version-rotation")
            elif args.digit_search:
                from live_digits import run_digits

                run_digits(call, metal, payout_script, args.seconds, record, LoggedScan,
                           all_first_digits=args.digit_search == "all",
                           compare_strategies=args.digit_search == "combined",
                           start_at_second=args.digit_search == "fast",
                           timestamps_per_round=(args.digit_timestamps or 2)
                           if args.digit_search == "fast" else 4)
            elif timestamp_test:
                compare_timestamps(call, metal, payout_script, args.seconds, record,
                                   log_bits, args.report_seconds or 300, window=args.timestamp_window_compare)
            else:
                mine(call, None, metal, payout_script, args.seconds, record, log_bits,
                     args.report_seconds or (300 if record else 5), adaptive=args.adaptive,
                     fixed_version=args.fixed_version)
    except KeyboardInterrupt:
        parser.exit(130, "Stopped by user\n")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
