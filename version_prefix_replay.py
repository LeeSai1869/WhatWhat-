"""Select version digits by diagnostic hit count on fresh recorded templates."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import gzip
from itertools import islice
import json
from pathlib import Path

from miner import Header, HeaderStitcher


def setups(path, height, after):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as log:
        parent = None
        timestamp = after
        for line in log:
            row = json.loads(line)
            if row["event"] != "timestamp_pair" or row["height"] != height:
                continue
            if parent is None:
                parent = row["parent"]
            current = row["current"]["timestamp"]
            if row["parent"] == parent and current > timestamp:
                timestamp = current
                yield row, timestamp


def count_hits(versions, rows, nonces, target):
    hits = Counter()
    for row, timestamp in rows:
        parent = bytes.fromhex(row["parent"])[::-1]
        root = bytes.fromhex(row["merkle_root"])[::-1]
        bits = int(row["bits"], 16)
        for version in versions:
            # Restrict version experiments to an offline replay of recorded headers.
            worker = HeaderStitcher(Header(version, parent, root, timestamp, bits))
            for nonce in range(1 << 30, (1 << 30) + nonces):
                hits[version] += int.from_bytes(worker.hash(nonce), "little") <= target
    return hits


def replay(rows, templates_per_stage, budget, target):
    versions = [0x20000000 | index << 13 for index in range(65536)]
    for digit in range(8):
        groups = defaultdict(list)
        for version in versions:
            groups[f"{version:08x}"[:digit + 1]].append(version)
        if len(groups) == 1:
            print(f"Digit {digit + 1}: {next(iter(groups))} (already determined)")
            continue
        batch = list(islice(rows, templates_per_stage))
        if len(batch) != templates_per_stage:
            raise ValueError("Too few fresh recorded timestamps for this stage")
        nonces = max(1, budget // (len(versions) * len(batch)))
        hits = count_hits(versions, batch, nonces, target)
        scores = {prefix: sum(hits[version] for version in candidates)
                  for prefix, candidates in groups.items()}
        best = max(scores.values())
        # Groups have equal cardinality for the fixed 16-bit mask.
        leaders = [prefix for prefix, score in scores.items() if score == best]
        selected = min(leaders)
        print(f"Digit {digit + 1}: {len(versions):,} versions, "
              f"{len(versions) * len(batch) * nonces:,} hashes, "
              f"timestamps {batch[0][1]}–{batch[-1][1]}")
        print("  " + " | ".join(f"{prefix}={score}" for prefix, score in scores.items()))
        print(f"  Selected {selected} ({best} hits, {len(groups[selected]):,} versions)"
              + ("; tie resolved by lowest prefix" if len(leaders) > 1 else ""))
        versions = groups[selected]

    selected, = versions
    batch = list(islice(rows, templates_per_stage))
    if len(batch) != templates_per_stage:
        raise ValueError("Too few fresh recorded timestamps for the final comparison")
    baseline = 0x20000000
    candidates = list(dict.fromkeys((baseline, selected)))
    nonces = max(1, budget // (2 * len(batch)))
    hits = count_hits(candidates, batch, nonces, target)
    print(f"Selected version: 0x{selected:08x}")
    print(f"Held-out comparison: {nonces * len(batch):,} hashes per version, "
          f"timestamps {batch[0][1]}–{batch[-1][1]}")
    for version in candidates:
        print(f"  0x{version:08x}: {hits[version]} diagnostic hits")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--height", type=int, required=True)
    parser.add_argument("--after", type=int, default=0, help="exclude timestamps at or below this value")
    parser.add_argument("--templates-per-stage", type=int, default=8)
    parser.add_argument("--budget", type=int, default=524288, help="approximate hashes per selection stage")
    parser.add_argument("--target-bits", type=int, default=12)
    args = parser.parse_args()
    if not 1 <= args.budget <= 1 << 30 or args.templates_per_stage < 1 or not 1 <= args.target_bits <= 255:
        parser.error("use a positive template count, a budget of 1–2^30, and 1–255 target bits")
    try:
        with closing(setups(args.log, args.height, args.after)) as rows:
            replay(rows, args.templates_per_stage, args.budget, (1 << (256 - args.target_bits)) - 1)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
