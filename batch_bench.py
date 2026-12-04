"""Compare nonce-batch rankings on the same synthetic Bitcoin jobs."""
import argparse
from collections import Counter
from dataclasses import replace
from itertools import islice
import json
from pathlib import Path

from miner import HeaderStitcher, PermanentMemory, TemporaryMemory, UINT32, analyze, prepare_job
from native_bench import select_ranges


def display_id(value):
    if not isinstance(value, str) or len(value) != 64 or any(
        char not in "0123456789abcdefABCDEF" for char in value
    ):
        raise ValueError("Expected a 64-character parent hash or transaction ID")
    return bytes.fromhex(value)[::-1]


def load_parent_exclusions(path):
    tags = {}
    if path is not None:
        for tag in json.loads(path.read_text()):
            tags.setdefault(display_id(tag["parent"]), set()).add(display_id(tag["txid"]))
    return tags


def load_batches(directory):
    if directory is None:
        return [(index * 4096, (index + 1) * 4096) for index in range(32)]
    batches = [json.loads(path.read_text()) for path in sorted(directory.glob("*.json"))]
    return [(batch["start"], batch["stop"]) for batch in batches]


def compare_batches(job, seed, ranges, budget, completed):
    common = TemporaryMemory()
    header = analyze(job, seed, common)
    stitcher = HeaderStitcher(header)
    # Clip off nonce zero, already checked by the layered analyzer.
    proposals = [(header, max(start, 1), stop) for start, stop in ranges if stop > 1]
    planned = [(start, stop) for _, start, stop in select_ranges(proposals)]
    # Completed batch tags are tied to the full header prefix, including its parent.
    for done_start, done_stop in completed.get(header.prefix(), ()):
        planned = [
            (left, right)
            for start, stop in planned
            for left, right in ((start, min(stop, done_start)), (max(start, done_stop), stop))
            if left < right
        ]
    if common.attempts + len(planned) > budget:
        raise ValueError("Budget too small for the analyzer and one probe per selected range")
    if common.attempts + sum(stop - start for start, stop in planned) < budget:
        raise ValueError("Batch files contain too few unique candidates for the requested budget")

    scores = {}
    for start, stop in planned:
        probe = (start + stop - 1) // 2
        scores[start, stop] = common.record(stitcher.hash(probe), probe, header, job.target)

    for order in (planned, sorted(planned, key=scores.__getitem__)):
        result = replace(common)
        remaining = budget - common.attempts
        fresh = (
            nonce for start, stop in order for nonce in range(start, stop)
            if nonce != (start + stop - 1) // 2
        )
        for nonce in islice(fresh, remaining):
            result.record(stitcher.hash(nonce), nonce, header, job.target)
        yield result.first_hit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=100)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--attempts", type=int, default=100_000)
    parser.add_argument("--batch-dir", type=Path, help="directory with one JSON file per nonce range")
    parser.add_argument("--exclude-file", type=Path, help="persistent local transaction exclusions")
    parser.add_argument("--parent-exclusions", type=Path, help="JSON list of parent-scoped exclusions")
    parser.add_argument("--completed-ranges", type=Path, help="JSON list of completed ranges keyed by header prefix")
    args = parser.parse_args()
    if not 0 <= args.seed < UINT32 or not 1 <= args.jobs <= UINT32 - args.seed:
        parser.error("job seeds must fit in the unsigned 32-bit range")
    if not 10 <= args.attempts <= UINT32:
        parser.error("attempts must be between 10 and 2^32")
    try:
        ranges = load_batches(args.batch_dir)
        if not ranges or any(type(start) is not int or type(stop) is not int
                             or not 0 <= start < stop <= UINT32 for start, stop in ranges):
            raise ValueError("Supply nonempty integer batch ranges within the 32-bit nonce space")
        permanent = PermanentMemory.load(args.exclude_file)
        scoped = load_parent_exclusions(args.parent_exclusions)
        completed = {}
        if args.completed_ranges is not None:
            for entry in json.loads(args.completed_ranges.read_text()):
                prefix = bytes.fromhex(entry["prefix"])
                start, stop = entry["start"], entry["stop"]
                if (len(prefix) != 76 or type(start) is not int or type(stop) is not int
                        or not 1 <= start < stop <= UINT32):
                    raise ValueError("Completed ranges require a 76-byte prefix and 1 <= start < stop <= 2^32")
                completed.setdefault(prefix, []).append((start, stop))
        hits = [0, 0]
        capped_attempts = [0, 0]
        wins = Counter()
        filtered = 0
        for seed in range(args.seed, args.seed + args.jobs):
            job = prepare_job(seed, permanent, scoped)
            filtered += job.filtered_count
            results = tuple(compare_batches(job, seed, ranges, args.attempts, completed))
            for i, hit in enumerate(results):
                hits[i] += hit is not None
                capped_attempts[i] += hit if hit is not None else args.attempts
            baseline, ranked = (hit if hit is not None else args.attempts + 1 for hit in results)
            if baseline < ranked:
                wins["Range order"] += 1
            elif ranked < baseline:
                wins["Probe-ranked"] += 1
            else:
                wins["Neither hit" if results[0] is None else "Tie"] += 1
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"{error}\n")

    print(f"{args.jobs:,} synthetic jobs | {args.attempts:,} hashes per strategy per job")
    print(f"{filtered:,} synthetic transaction entries filtered before building Merkle roots")
    for i, label in enumerate(("Range order", "Probe-ranked")):
        print(f"{label}: {hits[i]:,} jobs hit | {wins[label]:,} first | "
              f"{capped_attempts[i] / args.jobs:,.1f} mean attempts to hit or cap")
    print(f"Ties: {wins['Tie']:,} | Neither hit: {wins['Neither hit']:,}")


if __name__ == "__main__":
    main()
