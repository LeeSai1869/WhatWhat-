"""Compare a ranked version/timestamp queue with fixed order."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
import json
from pathlib import Path
from statistics import median
from struct import pack
import subprocess
from time import perf_counter

from miner import HeaderStitcher, PermanentMemory, UINT32, double_sha, prepare_job
from mining_odds import chance_within, per_hash_probability
from regtest import bitcoin_cli, mine_prepared, prepare_template

TIMESTAMPS = 3
VERSIONS = 2
OPTIONS = TIMESTAMPS * VERSIONS


@dataclass
class Result:
    attempts: int
    seconds: float
    rows: list[int]
    winner: tuple[int, int] | None = None


def compare(headers, target, probes, batch):
    probe_start = perf_counter()
    stitchers = [HeaderStitcher(header) for header in headers]
    scores = []
    rows = [0] * OPTIONS
    probe_attempts = 0
    for index, stitcher in enumerate(stitchers):
        best = 1 << 256
        for nonce in range(probes):
            probe_attempts += 1
            rows[index] += 1
            value = int.from_bytes(stitcher.hash(nonce), "little")
            best = min(best, value)
            if value <= target:
                # Both strategies share the probes and stop on the same winner.
                result = Result(probe_attempts, perf_counter() - probe_start, rows, (index, nonce))
                return result, result, True
        scores.append(best)
    probe_time = perf_counter() - probe_start

    rank_started = perf_counter()
    groups = [range(start, start + TIMESTAMPS) for start in range(0, OPTIONS, TIMESTAMPS)]
    ranked = [index for group in sorted(groups, key=lambda group: min(scores[i] for i in group))
              for index in sorted(group, key=scores.__getitem__)]
    ranking_seconds = perf_counter() - rank_started

    def sweep(order, overhead=0.0):
        start = perf_counter()
        rows = [probes] * OPTIONS
        attempts = probe_attempts
        for index in order:
            for nonce in range(probes, probes + batch):
                rows[index] += 1
                attempts += 1
                if int.from_bytes(stitchers[index].hash(nonce), "little") <= target:
                    return Result(attempts, overhead + probe_time + perf_counter() - start,
                                  rows, (index, nonce))
        return Result(attempts, overhead + probe_time + perf_counter() - start, rows)

    return sweep(range(OPTIONS)), sweep(ranked, ranking_seconds), False


def live_versions(template):
    reserved = set(template.get("vbavailable", {}).values())
    required = template.get("vbrequired", 0)
    for bit in range(13, 29):
        if bit not in reserved and not required & (1 << bit):
            version = template["version"] % UINT32
            return version, version ^ (1 << bit)
    raise ValueError("No free version bit in the regtest template")


def advance_regtest(call, template, prepared, headers, result, target):
    _, body, _ = prepared
    found = result.winner
    if found is not None:
        index, nonce = found
        encoded = headers[index].prefix() + pack("<I", nonce)
        digest = double_sha(encoded)
        if int.from_bytes(digest, "little") > target:
            raise RuntimeError("Selected block missed the experiment target")
        block, block_id = encoded + body, digest[::-1].hex()
    else:
        # Keep consecutive templates available after a capped experiment miss.
        block, block_id, _, _ = mine_prepared(prepared, 10_000, 256)
    if call("getbestblockhash") != template["previousblockhash"]:
        raise ValueError("Regtest tip changed during the comparison; rerun on a quiet node")
    response = call("submitblock", stdin=block.hex() + "\n")
    if response not in ("", "null") or call("getblockhash", str(template["height"])) != block_id:
        raise ValueError(f"Bitcoin Core did not accept experiment block: {response}")
    return found is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=200)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--probes", type=int, default=8, help="probe nonces per header")
    parser.add_argument("--batch-size", type=int, default=4096, help="fresh nonces per header")
    parser.add_argument("--target-bits", type=int, default=13,
                        help="require this many zero high bits; use 0 for the actual regtest target")
    parser.add_argument("--regtest", action="store_true", help="mine and submit one local test block per job")
    parser.add_argument("--show-rows", action="store_true", help="show coverage rows for the first job")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    args = parser.parse_args()
    if not 0 <= args.seed < UINT32 or not 1 <= args.jobs <= UINT32 - args.seed:
        parser.error("job seeds must fit in the unsigned 32-bit range")
    if min(args.probes, args.batch_size) < 1 or args.probes + args.batch_size > UINT32:
        parser.error("probe and fresh batches must fit in the nonce range")
    if not 0 <= args.target_bits <= 255 or (args.target_bits == 0 and not args.regtest):
        parser.error("use 1–255 target bits, or 0 for the actual regtest target")

    experiment_target = (1 << (256 - args.target_bits)) - 1
    cap = OPTIONS * (args.probes + args.batch_size)
    wins = Counter()
    hits = Counter()
    totals = Counter()
    durations = {"Fixed": [], "Ranked": []}
    target_odds = []
    probe_wins = selected_blocks = 0
    try:
        if args.regtest:
            call = bitcoin_cli(args.bitcoin_cli, args.datadir)
            if json.loads(call("getblockchaininfo"))["chain"] != "regtest":
                raise ValueError("The block-submission experiment requires a regtest node")
        for seed in range(args.seed, args.seed + args.jobs):
            if args.regtest:
                template = json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))
                prepared = prepare_template(template)
                base, _, consensus_target = prepared
                versions = live_versions(template)
                target = min(experiment_target, consensus_target)
            else:
                job = prepare_job(seed, PermanentMemory())
                base = job.header
                versions = sorted(job.allowed_versions)[:VERSIONS]
                target = experiment_target
            headers = [
                replace(base, version=version, timestamp=base.timestamp + offset)
                for version in versions for offset in range(TIMESTAMPS)
            ]
            if seed == args.seed:
                print(f"{OPTIONS} headers per job | {OPTIONS * args.probes:,} shared probe hashes | "
                      f"{cap:,} maximum hashes per strategy")
            fixed, ranked, probe_hit = compare(headers, target, args.probes, args.batch_size)
            if args.show_rows and seed == args.seed:
                print("First job coverage (tested / planned for each exact prefix)")
                for index, header in enumerate(headers):
                    print(f"  {header.version:08x} @ {header.timestamp}: "
                          f"fixed {fixed.rows[index]:,}, ranked {ranked.rows[index]:,} "
                          f"/ {args.probes + args.batch_size:,}")
            probe_wins += probe_hit
            pair = []
            for label, result in (("Fixed", fixed), ("Ranked", ranked)):
                hits[label] += result.winner is not None
                totals[label] += result.attempts
                durations[label].append(result.seconds)
                pair.append(result.attempts if result.winner else cap + 1)
            if pair[0] == pair[1]:
                wins["Tie" if fixed.winner else "Neither"] += 1
            else:
                wins["Fixed" if pair[0] < pair[1] else "Ranked"] += 1
            target_odds.append(chance_within(per_hash_probability(target), cap))
            if args.regtest:
                candidate = ranked if ranked.winner else fixed
                selected_blocks += advance_regtest(call, template, prepared, headers, candidate, target)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")

    print(f"Mode: {'live regtest templates' if args.regtest else 'synthetic templates'} | "
          f"modeled chance of a hit by the cap: {sum(target_odds) / args.jobs:.2%}")
    print(f"Common probes found a qualifying hash in {probe_wins:,} jobs")
    for label in ("Fixed", "Ranked"):
        print(f"{label}: {hits[label]:,}/{args.jobs:,} jobs hit | {wins[label]:,} first | "
              f"{totals[label] / args.jobs:,.1f} mean hashes to hit or cap | "
              f"{median(durations[label]) * 1000:,.2f} ms median")
    print(f"Ties: {wins['Tie']:,} | Neither hit: {wins['Neither']:,}")
    if args.regtest:
        print(f"Bitcoin Core accepted {args.jobs:,} blocks: {selected_blocks:,} experiment wins, "
              f"{args.jobs - selected_blocks:,} consensus-target fallback blocks")


if __name__ == "__main__":
    main()
