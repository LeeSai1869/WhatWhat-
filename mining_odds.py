"""Estimate proof-of-work odds from a compact target and measured hash rate."""
import argparse
from math import ceil, expm1, isfinite, log1p
from pathlib import Path
from struct import unpack_from

from miner import target_from_bits


def per_hash_probability(target):
    return (target + 1) / (1 << 256)


def chance_within(probability, attempts):
    if probability == 1:
        return float(attempts > 0)
    return -expm1(attempts * log1p(-probability))


def attempts_for_chance(probability, chance):
    if probability == 1:
        return 1
    return ceil(log1p(-chance) / log1p(-probability))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--bits", type=lambda value: int(value, 16), help="compact target in hex")
    source.add_argument("--archive", type=Path, help="use nBits from the final archived header")
    parser.add_argument("--hash-rate", type=float, required=True, help="completed hashes per second")
    args = parser.parse_args()
    if not isfinite(args.hash_rate) or args.hash_rate <= 0:
        parser.error("hash rate must be positive and finite")
    try:
        bits = args.bits
        if args.archive:
            with args.archive.open("rb") as archive:
                size = archive.seek(0, 2)
                if size < 80 or size % 80:
                    raise ValueError("Expected a file of complete 80-byte headers")
                archive.seek(-80, 2)
                bits, = unpack_from("<I", archive.read(80), 72)
                print(f"Using archived header at height {size // 80 - 1:,}")
        if not 0 <= bits < 1 << 32:
            raise ValueError("nBits must fit in four bytes")
        probability = per_hash_probability(target_from_bits(bits))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")

    print(f"nBits {bits:08x} | {args.hash_rate:,.0f} hashes/s")
    print(f"One hash: {probability:.6g} chance | mean {1 / probability:,.3g} hashes")
    for seconds, label in ((60, "minute"), (3600, "hour"), (86400, "day")):
        attempts = args.hash_rate * seconds
        chance = chance_within(probability, int(attempts)) if isfinite(attempts) else 1.0
        print(f"Chance of at least one qualifying hash in one {label}: {100 * chance:.6g}%")
    years = 1 / probability / args.hash_rate / (365.25 * 86400)
    print(f"Mean time to a qualifying hash at this fixed target and rate: {years:,.3g} years")


if __name__ == "__main__":
    main()
