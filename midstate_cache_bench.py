"""Measure header preparation and optional Metal throughput across job switches."""
import argparse
from dataclasses import replace
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from gpu_bench import job_words
from metal_engine import cached_job_words, open_metal_worker
from miner import mainnet_headers
from native_bench import build_native


def fixtures(rounds):
    headers = [replace(header, version=0x20000000 | (index << 13))
               for header, _, _ in mainnet_headers() for index in range(4)]
    return [replace(header, timestamp=header.timestamp + offset).prefix()
            for offset in range(rounds) for header in headers]


def compare(measure, labels):
    timings = {label: [] for label in labels}
    for order in (labels, labels[::-1], labels, labels[::-1]):
        for label in order:
            started = perf_counter()
            measure(label)
            timings[label].append(perf_counter() - started)
    return {label: median(samples) for label, samples in timings.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metal", action="store_true", help="also compare real GPU scans on macOS")
    args = parser.parse_args()
    prefixes = fixtures(4096)
    labels = ("Recompute", "Reuse")
    with TemporaryDirectory() as directory:
        midstate = build_native(Path(directory), "header_midstate")
        recompute = lambda prefix: job_words(prefix, midstate)
        reuse = cached_job_words(midstate)
        assert len({prefix[:64] for prefix in prefixes}) == 8
        assert all(recompute(prefix) == reuse(prefix) for prefix in prefixes)
        print(f"Verified {len(prefixes):,} identical job parameter sets across eight states")
        builders = dict(zip(labels, (recompute, reuse)))

        def prepare(label):
            for prefix in prefixes:
                builders[label](prefix)

        for label, seconds in compare(prepare, labels).items():
            print(f"{label} preparation: {seconds * 1e6 / len(prefixes):.3f} µs/job")
        if args.metal:
            with open_metal_worker(1 << 20) as worker:
                worker.prepare = reuse
                worker.verify()
                target = bytes(32)
                scans = prefixes[:128]

                def scan(label):
                    worker.prepare = builders[label]
                    worker.prefix = None
                    for prefix in scans:
                        if worker.scan(prefix, 0, worker.batch_size, target):
                            raise RuntimeError("Unexpected zero-target hit")

                for label, seconds in compare(scan, labels).items():
                    print(f"{label} Metal: {len(scans) * worker.batch_size / seconds:,.0f} hashes/s")


if __name__ == "__main__":
    main()
