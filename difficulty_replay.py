"""Replay Bitcoin mainnet nBits rules using consecutive raw 80-byte headers."""
import argparse
from collections import Counter, deque
from pathlib import Path
from struct import unpack_from

from miner import double_sha, mainnet_headers, target_from_bits

INTERVAL = 2016
TARGET_SPAN = 14 * 24 * 60 * 60
POW_LIMIT = (1 << 224) - 1
GENESIS_BITS = 0x1d00ffff
# Electrum mainnet checkpoint at the end of difficulty period 459.
CHECKPOINT_HEIGHT = 927_359
CHECKPOINT = "0000000000000000000144a6109dda22b210490144247f34903e23ea98281065"


def compact_target(target):
    size = (target.bit_length() + 7) // 8
    shift = 8 * (size - 3)
    mantissa = target >> shift if shift >= 0 else target << -shift
    if mantissa & 0x800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def next_bits(previous_bits, first_timestamp, last_timestamp):
    elapsed = last_timestamp - first_timestamp
    bounded = min(TARGET_SPAN * 4, max(TARGET_SPAN // 4, elapsed))
    target = min(POW_LIMIT, target_from_bits(previous_bits) * bounded // TARGET_SPAN)
    return compact_target(target)


def replay(path, check_timestamps=False):
    genesis_id = mainnet_headers()[0][2]
    frequencies = Counter()
    previous_digest = bytes(32)
    previous_bits = GENESIS_BITS
    previous_timestamp = 0
    first_timestamp = 0
    count = 0
    boundaries = 0
    changes = 0
    first_change = None
    last_change = None
    anchored = False
    recent = deque(maxlen=11)
    older_than_parent = 0
    equal_to_parent = 0
    smallest_margin = None

    with path.open("rb") as headers:
        for height, header in enumerate(iter(lambda: headers.read(80), b"")):
            if len(header) != 80:
                raise ValueError(f"Partial header at height {height}")
            if header[4:36] != previous_digest:
                raise ValueError(f"Broken parent link at height {height}")
            timestamp, observed_bits = unpack_from("<II", header, 68)
            if check_timestamps:
                if recent:
                    ordered = sorted(recent)
                    median_time_past = ordered[len(ordered) // 2]
                    margin = timestamp - median_time_past
                    if margin <= 0:
                        raise ValueError(f"Timestamp does not exceed median time past at height {height}")
                    smallest_margin = margin if smallest_margin is None else min(smallest_margin, margin)
                    older_than_parent += timestamp < recent[-1]
                    equal_to_parent += timestamp == recent[-1]
                recent.append(timestamp)
            boundary = height > 0 and height % INTERVAL == 0
            expected = (next_bits(previous_bits, first_timestamp, previous_timestamp)
                        if boundary else previous_bits)
            if observed_bits != expected:
                raise ValueError(f"Height {height}: expected {expected:08x}, got {observed_bits:08x}")
            if boundary:
                boundaries += 1
                if observed_bits != previous_bits:
                    changes += 1
                    last_change = (height, previous_bits, observed_bits)
                    if first_change is None:
                        first_change = last_change
            digest = double_sha(header)
            if int.from_bytes(digest, "little") > target_from_bits(observed_bits):
                raise ValueError(f"Invalid proof of work at height {height}")
            if height == 0 and digest[::-1].hex() != genesis_id:
                raise ValueError("Archive does not start with Bitcoin mainnet genesis")
            if height == CHECKPOINT_HEIGHT:
                if digest[::-1].hex() != CHECKPOINT:
                    raise ValueError(f"Archive disagrees with mainnet checkpoint at height {height}")
                anchored = True
            if height % INTERVAL == 0:
                first_timestamp = timestamp
            previous_bits, previous_timestamp, previous_digest = observed_bits, timestamp, digest
            frequencies[observed_bits] += 1
            count += 1

    if boundaries == 0:
        raise ValueError("Archive must include at least the first retarget at height 2016")
    print(f"Verified {count:,} linked proof-of-work headers from height 0 to {count - 1:,}")
    if anchored:
        print(f"Matched Electrum's mainnet checkpoint at height {CHECKPOINT_HEIGHT:,}")
    else:
        print(f"Archive ends before the independent checkpoint at height {CHECKPOINT_HEIGHT:,}")
    print(f"Retarget boundaries matched: {boundaries:,} | changed nBits: {changes:,}")
    print(f"Distinct nBits values: {len(frequencies):,}")
    for label, change in (("First change", first_change), ("Most recent change", last_change)):
        if change is not None:
            height, old, new = change
            print(f"{label}: height {height:,}, {old:08x} -> {new:08x}")
    print("Most common nBits values by accepted block count:")
    for bits, blocks in frequencies.most_common(5):
        print(f"  {bits:08x}: {blocks:,} blocks")
    if check_timestamps:
        print(f"Median-time-past checks passed: {count - 1:,}")
        print(f"Older than parent: {older_than_parent:,} | equal to parent: {equal_to_parent:,}")
        print(f"Smallest margin above median time past: {smallest_margin} second(s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("headers", type=Path, help="raw mainnet header archive starting at genesis")
    parser.add_argument("--timestamps", action="store_true", help="check historical median time past")
    args = parser.parse_args()
    try:
        replay(args.headers, args.timestamps)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
