"""Measure block preparation with and without reusable Merkle branches."""
import argparse
import ctypes
from statistics import median
from struct import pack
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import DEMO_BITS, Header, UINT32, coinbase_merkle_path, double_sha, stitch_merkle_root
from native_bench import build_native


def fixture(parents, coinbases, transactions):
    # Two different transaction orderings recur across otherwise independent jobs.
    txids = tuple(double_sha(b"transaction" + pack("<I", index)) for index in range(transactions))
    ordered_lists = (txids, txids[::-1])
    return [
        (
            double_sha(b"parent" + pack("<I", parent)),
            1_700_000_000 + parent,
            ordered_lists[parent % 2],
            tuple(double_sha(b"coinbase" + pack("<II", parent, extra)) for extra in range(coinbases)),
        )
        for parent in range(parents)
    ]


def prepare(jobs, reuse):
    prefixes = []
    paths = {}
    version = 0x20000000
    version_bytes = pack("<I", version)
    bits_bytes = pack("<I", DEMO_BITS)
    path_builds = 0
    for parent, timestamp, txids, coinbases in jobs:
        if reuse == "shared":
            if txids not in paths:
                paths[txids] = coinbase_merkle_path(txids)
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
            if reuse == "shared":
                prefixes.append(head + root + tail)
            else:
                prefixes.append(Header(version, parent, root, timestamp, DEMO_BITS).prefix())
    return prefixes, path_builds


def benchmark(jobs, nonces):
    preparation = {}
    build_counts = {}
    expected = None
    with TemporaryDirectory(prefix="btc-preparation-") as directory:
        native = build_native(directory)
        output = ctypes.create_string_buffer(32 * nonces)
        for reuse in ("rebuild", "parent", "shared"):
            durations = []
            for _ in range(5):
                start = perf_counter()
                prefixes, builds = prepare(jobs, reuse)
                durations.append(perf_counter() - start)
                if expected is None:
                    expected = prefixes
                if prefixes != expected:
                    raise RuntimeError(f"{reuse} generated different header prefixes")
            preparation[reuse] = median(durations)
            build_counts[reuse] = builds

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
    for reuse, label in (
        ("rebuild", "Rebuild per coinbase"),
        ("parent", "Cache per parent"),
        ("shared", "Cache across parents"),
    ):
        prep = preparation[reuse]
        print(f"{label:<25} {build_counts[reuse]:>11,} {prep * 1000:>12,.2f} "
              f"{(prep + hash_seconds) * 1000:>14,.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parents", type=int, default=16)
    parser.add_argument("--coinbases", type=int, default=8, help="coinbase variants per parent")
    parser.add_argument("--transactions", type=int, default=4095, help="non-coinbase transactions per job")
    parser.add_argument("--nonces", type=int, default=4096, help="hashes per prepared header")
    args = parser.parse_args()
    if not all(1 <= number < UINT32 for number in (
        args.parents, args.coinbases, args.nonces
    )) or not 0 <= args.transactions < UINT32:
        parser.error("parents, coinbases and nonces must be positive and all counts must fit in 32 bits")
    if args.parents > UINT32 - 1_700_000_000:
        parser.error("there are too many parents for the synthetic timestamp range")
    benchmark(fixture(args.parents, args.coinbases, args.transactions), args.nonces)


if __name__ == "__main__":
    main()
