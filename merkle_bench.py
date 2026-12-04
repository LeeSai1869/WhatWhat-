"""Test whether a root's probe score predicts fresh-nonce results."""
import argparse
from collections import Counter
from dataclasses import replace

from miner import (
    HeaderStitcher, PermanentMemory, UINT32, demo_coinbase_id, prepare_job, stitch_merkle_root,
)


def compare_roots(seed, roots, probes, budget):
    job = prepare_job(seed, PermanentMemory())
    stitchers = []
    for extra_nonce in range(roots):
        root = stitch_merkle_root(demo_coinbase_id(seed, extra_nonce), job.merkle_path)
        stitchers.append(HeaderStitcher(replace(job.header, root=root)))

    # Root zero is designated before any probes. Both arms pay the same
    # total probe cost, and the held-out sweep starts past the probe nonces.
    scores = [
        min(int.from_bytes(stitcher.hash(nonce), "little") for nonce in range(probes))
        for stitcher in stitchers
    ]
    chosen = min(range(roots), key=scores.__getitem__)
    probe_cost = roots * probes
    held_out = budget - probe_cost

    def first_hit(stitcher):
        for offset in range(held_out):
            if int.from_bytes(stitcher.hash(probes + offset), "little") <= job.target:
                return probe_cost + offset + 1
        return None

    baseline = first_hit(stitchers[0])
    selected = first_hit(stitchers[chosen]) if chosen != 0 else baseline
    return baseline, selected, chosen == 0, scores[chosen] <= job.target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=200)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--roots", type=int, default=4)
    parser.add_argument("--probes", type=int, default=8, help="shared nonce probes per root")
    parser.add_argument("--attempts", type=int, default=100_000, help="total hash budget per arm and job")
    args = parser.parse_args()
    if not 0 <= args.seed < UINT32 or not 1 <= args.jobs <= UINT32 - args.seed:
        parser.error("job seeds must fit in the unsigned 32-bit range")
    cost = args.roots * args.probes
    if args.roots < 2 or args.probes < 1 or not cost < args.attempts <= UINT32:
        parser.error("use at least two roots, one probe per root, and a budget larger than the probe cost")

    hits = Counter()
    attempts = Counter()
    wins = Counter()
    same_root = probe_hit = 0
    for seed in range(args.seed, args.seed + args.jobs):
        baseline, selected, same, hit = compare_roots(seed, args.roots, args.probes, args.attempts)
        same_root += same
        probe_hit += hit
        for label, result in (("Baseline", baseline), ("Probe-selected", selected)):
            hits[label] += result is not None
            attempts[label] += result if result is not None else args.attempts
        a, b = (result if result is not None else args.attempts + 1 for result in (baseline, selected))
        if a == b:
            winner = "Tie" if baseline is not None else "Neither hit"
        else:
            winner = "Baseline" if a < b else "Probe-selected"
        wins[winner] += 1

    print(f"{args.jobs:,} synthetic jobs | {cost:,} common probe hashes per job "
          f"| {args.attempts-cost:,} held-out attempts per arm")
    print(f"Selected baseline root: {same_root:,} jobs | qualifying hashes in common probes: {probe_hit:,} jobs")
    for label in ("Baseline", "Probe-selected"):
        print(f"{label}: {hits[label]:,} held-out hits by job | {wins[label]:,} first | "
              f"{attempts[label] / args.jobs:,.1f} mean attempts to hit or cap, including probes")
    print(f"Ties: {wins['Tie']:,} | Neither hit: {wins['Neither hit']:,}")


if __name__ == "__main__":
    main()
