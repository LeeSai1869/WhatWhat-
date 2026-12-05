"""Test whether a low-hash header predicts hits on fresh nonces."""
import argparse
from collections import Counter
from dataclasses import replace
from statistics import mean
from time import perf_counter

from miner import (
    HeaderStitcher, PermanentMemory, UINT32, demo_coinbase_id, prepare_job,
    stitch_merkle_root,
)
from mining_odds import chance_within, per_hash_probability


def select_header(stitchers):
    """Hold the probe nonce fixed and change one field at a time."""
    scores = {}

    def score(index):
        if index not in scores:
            scores[index] = int.from_bytes(stitchers[index].hash(0), "little")
        return scores[index]

    incumbent = 0
    while True:
        previous = incumbent
        for field in (1, 2, 4):
            candidate = incumbent ^ field
            if score(candidate) < score(incumbent):
                incumbent = candidate
        if incumbent == previous:
            return incumbent, scores


def sweep(stitcher, target, budget):
    for nonce in range(1, budget + 1):
        if int.from_bytes(stitcher.hash(nonce), "little") <= target:
            return nonce
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--fresh-nonces", type=int, default=4096)
    parser.add_argument("--target-bits", type=int, default=12)
    args = parser.parse_args()
    if not 0 <= args.seed < UINT32 or not 1 <= args.jobs <= UINT32 - args.seed:
        parser.error("job seeds must fit in the unsigned 32-bit range")
    if not 1 <= args.fresh_nonces < UINT32:
        parser.error("use 1 to 4,294,967,295 fresh nonces")
    if not 1 <= args.target_bits <= 255:
        parser.error("use 1–255 target bits")

    target = (1 << (256 - args.target_bits)) - 1
    hits, totals, outcomes = Counter(), Counter(), Counter()
    probe_counts = []
    probe_wins = unchanged = 0
    started = perf_counter()
    for seed in range(args.seed, args.seed + args.jobs):
        job = prepare_job(seed, PermanentMemory())
        base = job.header
        second_root = stitch_merkle_root(demo_coinbase_id(seed, 1), job.merkle_path)
        headers = [
            replace(base, version=base.version + (index & 1),
                    timestamp=base.timestamp + bool(index & 2),
                    root=second_root if index & 4 else base.root)
            for index in range(8)
        ]
        stitchers = [HeaderStitcher(header) for header in headers]
        selected, scores = select_header(stitchers)
        probe_counts.append(len(scores))
        probe_wins += scores[selected] <= target
        unchanged += selected == 0

        # Both arms account for the same probes. Their results below measure
        # fresh nonces only, so an unusually low probe cannot count as a win.
        fixed_hit = sweep(stitchers[0], target, args.fresh_nonces)
        selected_hit = fixed_hit if selected == 0 else sweep(
            stitchers[selected], target, args.fresh_nonces
        )
        for label, hit in (("Fixed", fixed_hit), ("Selected", selected_hit)):
            hits[label] += hit is not None
            totals[label] += len(scores) + (hit or args.fresh_nonces)
        if fixed_hit == selected_hit:
            outcomes["Neither" if fixed_hit is None else "Tie"] += 1
        elif selected_hit is None or (fixed_hit is not None and fixed_hit < selected_hit):
            outcomes["Fixed"] += 1
        else:
            outcomes["Selected"] += 1

    modeled = chance_within(per_hash_probability(target), args.fresh_nonces)
    print(f"{args.jobs:,} synthetic jobs | up to {args.fresh_nonces:,} fresh nonces per arm")
    print(f"Modeled fresh hit rate: {modeled:.2%} | mean shared probes: {mean(probe_counts):.2f}")
    print(f"Original header retained: {unchanged:,} | qualifying probes: {probe_wins:,}")
    for label in ("Fixed", "Selected"):
        print(f"{label}: {hits[label]:,} fresh hits ({hits[label] / args.jobs:.2%}) | "
              f"{outcomes[label]:,} first | {totals[label] / args.jobs:,.1f} "
              "mean hashes to fresh hit or cap (including probes)")
    print(f"Ties: {outcomes['Tie']:,} | neither hit: {outcomes['Neither']:,} | "
          f"elapsed: {perf_counter() - started:.2f}s")


if __name__ == "__main__":
    main()
