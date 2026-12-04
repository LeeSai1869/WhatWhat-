"""Measure block preparation with and without reusable Merkle branches."""
import argparse
import ctypes
from statistics import median
from struct import pack
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import DEMO_BITS, Header, UINT32, coinbase_merkle_path, double_sha, stitch_merkle_root
from native_bench import build_native


def fixture(parents, coinbases, transactions, changed_txids=0):
    # Two different transaction orderings recur across otherwise independent jobs.
    txids = tuple(double_sha(b"transaction" + pack("<I", index)) for index in range(transactions))
    ordered_lists = (txids, txids[::-1])
    jobs = []
    for parent in range(parents):
        if changed_txids:
            # Replace distinct, evenly spaced slots while keeping shared leaves
            # aligned. Moving a leaf can change which hashes get paired.
            ordered = list(txids)
            for index in range(changed_txids):
                slot = index * transactions // changed_txids
                ordered[slot] = double_sha(b"replacement" + pack("<II", parent, slot))
            ordered = tuple(ordered)
        else:
            ordered = ordered_lists[parent % 2]
        jobs.append((
            double_sha(b"parent" + pack("<I", parent)),
            1_700_000_000 + parent,
            ordered,
            tuple(double_sha(b"coinbase" + pack("<II", parent, extra)) for extra in range(coinbases)),
        ))
    return jobs


def prepare(jobs, reuse):
    prefixes = []
    paths = {}
    branches = {}
    branch_hits = 0
    version = 0x20000000
    version_bytes = pack("<I", version)
    bits_bytes = pack("<I", DEMO_BITS)
    path_builds = 0

    def cached_pair(pair):
        nonlocal branch_hits
        digest = branches.get(pair)
        if digest is None:
            digest = double_sha(pair)
            branches[pair] = digest
        else:
            branch_hits += 1
        return digest

    for parent, timestamp, txids, coinbases in jobs:
        if reuse in ("shared", "branches"):
            if txids not in paths:
                hash_pair = cached_pair if reuse == "branches" else double_sha
                paths[txids] = coinbase_merkle_path(txids, hash_pair)
                path_builds += 1
            path = paths[txids]
            head = version_bytes + parent
            tail = pack("<I", timestamp) + bits_bytes
        elif reuse == "parent":
            path = coinbase_merkle_path(txids)
            path_builds += 1
        for coinbase in coinbases:
            if reuse == "rebuild":
                path = coinbase_merkle_path(txids)
                path_builds += 1
            root = stitch_merkle_root(coinbase, path)
            if reuse in ("shared", "branches"):
                prefixes.append(head + root + tail)
            else:
                prefixes.append(Header(version, parent, root, timestamp, DEMO_BITS).prefix())
    return prefixes, path_builds, branch_hits, len(branches)


def benchmark(jobs, nonces, compare_branches=False):
    preparation = {}
    build_counts = {}
    expected = None
    modes = [
        ("rebuild", "Rebuild per coinbase"),
        ("parent", "Cache per parent"),
        ("shared", "Cache whole paths"),
    ]
    if compare_branches:
        modes.append(("branches", "Cache matching branches"))
    with TemporaryDirectory(prefix="btc-preparation-") as directory:
        native = build_native(directory)
        output = ctypes.create_string_buffer(32 * nonces)
        for reuse, _ in modes:
            durations = []
            for _ in range(5):
                start = perf_counter()
                prefixes, builds, hits, misses = prepare(jobs, reuse)
                durations.append(perf_counter() - start)
                if expected is None:
                    expected = prefixes
                if prefixes != expected:
                    raise RuntimeError(f"{reuse} generated different header prefixes")
            preparation[reuse] = median(durations)
            build_counts[reuse] = (builds, hits, misses)

        # Hash the identical prepared workload once and use the same measured
        # hashing time for each preparation mode.
        durations = []
        for _ in range(5):
            start = perf_counter()
            for prefix in expected:
                native(prefix, 0, nonces, output)
            durations.append(perf_counter() - start)
            for nonce in (0, nonces - 1):
                digest = double_sha(expected[-1] + pack("<I", nonce))
                if output[32 * nonce:32 * (nonce + 1)] != digest:
                    raise RuntimeError("Native header hash disagrees with Python")
        hash_seconds = median(durations)

    work = len(expected) * nonces
    print(f"Verified {len(expected):,} identical prefixes across preparation modes")
    print(f"Same hashing workload: {work:,} hashes in {hash_seconds * 1000:,.2f} ms (median)")
    print(f"{'Preparation mode':<25} {'Path builds':>11} {'Prep ms':>12} {'Est. total ms':>14}")
    for reuse, label in modes:
        prep = preparation[reuse]
        builds, hits, misses = build_counts[reuse]
        print(f"{label:<25} {builds:>11,} {prep * 1000:>12,.2f} "
              f"{(prep + hash_seconds) * 1000:>14,.2f}")
        if reuse == "branches":
            print(f"  Branch cache: {hits:,} reused hashes, {misses:,} computed hashes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parents", type=int, default=16)
    parser.add_argument("--coinbases", type=int, default=8, help="coinbase variants per parent")
    parser.add_argument("--transactions", type=int, default=4095, help="non-coinbase transactions per job")
    parser.add_argument("--nonces", type=int, default=4096, help="hashes per prepared header")
    parser.add_argument("--changed-txids", type=int, default=0,
                        help="replace this many transaction IDs per parent and test partial overlap")
    args = parser.parse_args()
    if not all(1 <= number < UINT32 for number in (
        args.parents, args.coinbases, args.nonces
    )) or not 0 <= args.transactions < UINT32:
        parser.error("parents, coinbases and nonces must be positive and all counts must fit in 32 bits")
    if args.parents > UINT32 - 1_700_000_000:
        parser.error("there are too many parents for the synthetic timestamp range")
    if not 0 <= args.changed_txids <= args.transactions:
        parser.error("changed transaction IDs must be between zero and --transactions")
    jobs = fixture(args.parents, args.coinbases, args.transactions, args.changed_txids)
    benchmark(jobs, args.nonces, compare_branches=args.changed_txids > 0)


if __name__ == "__main__":
    main()
