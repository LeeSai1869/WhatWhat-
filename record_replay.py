"""Replay chronological mining records with one header field changed at a time."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
from struct import unpack
from collections import Counter

from miner import Header, HeaderStitcher, UINT32


def decode(prefix):
    data = bytes.fromhex(prefix)
    version, = unpack("<I", data[:4])
    timestamp, bits = unpack("<II", data[68:])
    return Header(version, data[4:36], data[36:68], timestamp, bits)


def replay(rows, count, bits):
    templates = {}
    previous_by_parent = {}
    comparison_templates = {}
    best = 1 << 256
    previous_record = None
    totals = Counter()
    comparisons = {}
    target = (1 << (256 - bits)) - 1
    fields = ("parent", "bits", "version", "timestamp", "root")
    for row in rows:
        if row["event"] == "template":
            prefix = row["prefix"]
            header = decode(prefix)
            templates[prefix] = len(templates) + 1, header
            comparison_templates[prefix] = previous_by_parent.get(header.parent)
            previous_by_parent[header.parent] = header
        if row["event"] != "low_hash":
            continue
        index, header = templates[row["prefix"]]
        nonce = row["nonce"]
        baseline = HeaderStitcher(header)
        logged = int(row["hash"], 16)
        if int.from_bytes(baseline.hash(nonce), "little") != logged:
            raise ValueError(f"Logged hash does not match template {index}")
        if logged >= best:
            continue
        best = logged
        shared = [field for field in fields if previous_record is not None
                  and getattr(previous_record, field) == getattr(header, field)]
        reference = previous_record
        if reference is None or reference.parent != header.parent:
            reference = comparison_templates[row["prefix"]]
        previous_record = header
        variants = {"original": header}
        if header.timestamp + 1 < UINT32:
            variants["timestamp +1s"] = replace(header, timestamp=header.timestamp + 1)
        if reference is not None and reference.root != header.root:
            variants["earlier Merkle root"] = replace(header, root=reference.root)
            if "timestamp +1s" in variants:
                variants["timestamp and root"] = replace(variants["timestamp +1s"], root=reference.root)

        stitchers = {name: HeaderStitcher(candidate) for name, candidate in variants.items()}
        scores = {name: int.from_bytes(stitcher.hash(nonce), "little")
                  for name, stitcher in stitchers.items()}
        selected = min(scores, key=scores.get)
        print(f"Template #{index}, anchor nonce {nonce:,} | "
              f"shared with previous record: {', '.join(shared) or 'none'}")
        results = {}
        for name, stitcher in stitchers.items():
            hits = 0
            minimum = 1 << 256
            for offset in range(1, count + 1):
                value = int.from_bytes(stitcher.hash((nonce + offset) % UINT32), "little")
                hits += value <= target
                minimum = min(minimum, value)
            results[name] = hits, minimum
            print(f"  {name:22} probe/original: {scores[name] / logged:8.3f} | "
                  f"{hits:3} hits | best {minimum:064x}")
        original_hits, original_minimum = results["original"]
        for name, (hits, minimum) in results.items():
            if name == "original":
                continue
            stats = comparisons.setdefault(name, Counter())
            stats["records"] += 1
            stats["hits"] += hits
            stats["original_hits"] += original_hits
            stats["lower_minimum"] += minimum < original_minimum
        print(f"  Analyzer selected: {selected}")
        totals["records"] += 1
        totals["changed"] += selected != "original"
        totals["probes"] += len(variants) - 1
        for label, name in (("original", "original"), ("selected", selected)):
            totals[label] += results[name][0]
        if results[selected][1] < results["original"][1]:
            totals["better"] += 1
        elif results[selected][1] > results["original"][1]:
            totals["worse"] += 1

    print(f"{totals['records']} record hits | {count:,} nonces per variant per record | "
          f"{bits}-bit diagnostic cutoff")
    print(f"Analyzer changed {totals['changed']} selections using {totals['probes']} extra probes")
    print(f"Diagnostic hits: original {totals['original']}, selected {totals['selected']}")
    print(f"Selected minimum: {totals['better']} better, {totals['worse']} worse, "
          f"{totals['records'] - totals['better'] - totals['worse']} tied")
    for name, stats in comparisons.items():
        print(f"{name}: {stats['hits']} vs {stats['original_hits']} original diagnostic hits | "
              f"lower minimum in {stats['lower_minimum']}/{stats['records']} matched comparisons")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--nonces", type=int, default=262144)
    parser.add_argument("--target-bits", type=int, default=18)
    args = parser.parse_args()
    if not 1 <= args.nonces < UINT32 or not 1 <= args.target_bits <= 255:
        parser.error("nonce budget must fit below 2^32 and target bits must be in 1–255")
    with args.log.open(encoding="utf-8") as log:
        replay((json.loads(line) for line in log), args.nonces, args.target_bits)


if __name__ == "__main__":
    main()
