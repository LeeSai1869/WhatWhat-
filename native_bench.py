"""Compare Python and native CPU workers on the same Bitcoin header batches."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from itertools import islice
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import HeaderStitcher, UINT32, mainnet_headers, verify_mainnet_header


def select_ranges(proposals):
    """Combine overlapping nonce ranges only within the same header prefix."""
    by_prefix = {}
    for header, start, stop in proposals:
        if not 0 <= start < stop <= UINT32:
            raise ValueError("Nonce range is outside the 32-bit nonce space")
        prefix = header.prefix()
        by_prefix.setdefault(prefix, (header, []))[1].append((start, stop))
    for header, ranges in by_prefix.values():
        end = 0
        for start, stop in sorted(ranges):
            start = max(start, end)
            if start < stop:
                yield header, start, stop
                end = stop


def build_native(directory, function="hash_range"):
    library_path = Path(directory) / "btc_hash.so"
    source = Path(__file__).with_name("native_hash.c")
    link = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
    libs = [] if sys.platform == "darwin" else ["-lcrypto"]
    subprocess.run(["cc", "-O3", "-Wno-deprecated-declarations", *link, str(source),
                    "-o", str(library_path), *libs], check=True)
    library = ctypes.CDLL(str(library_path))
    worker = getattr(library, function)
    if function == "hash_range":
        worker.argtypes = (ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p)
    else:
        worker.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                           ctypes.c_uint32, ctypes.c_int, ctypes.c_void_p)
    worker.restype = None
    return worker


def benchmark(native_hash, attempts, batch_size, workers):
    fixtures = mainnet_headers()
    proposals = []
    for header, nonce, expected in fixtures:
        verify_mainnet_header(header, nonce, expected)
        actual = ctypes.create_string_buffer(32)
        native_hash(header.prefix(), nonce, 1, actual)
        if actual.raw[::-1].hex() != expected:
            raise RuntimeError("Native engine failed the historical header check")
        proposals.extend([(header, 0, attempts), (header, attempts // 2, attempts)])

    selected = list(select_ranges(proposals))
    requested = sum(stop - start for _, start, stop in proposals)
    total = sum(stop - start for _, start, stop in selected)

    def batches():
        for header, start, stop in selected:
            prefix = header.prefix()
            stitcher = HeaderStitcher(header)
            for offset in range(start, stop, batch_size):
                yield prefix, stitcher, offset, min(batch_size, stop - offset)

    def python_batch(batch):
        _, stitcher, start, count = batch
        return b"".join(stitcher.hash(nonce) for nonce in range(start, start + count))

    def native_batch(batch):
        prefix, _, start, count = batch
        output = ctypes.create_string_buffer(count * 32)
        native_hash(prefix, start, count, output)
        return output.raw

    # Compare every digest in the selected workload outside the timing runs.
    for batch in batches():
        if python_batch(batch) != native_batch(batch):
            raise RuntimeError(f"Python and native output differ at nonce {batch[2]}")

    def measure(engine, pool=None):
        start = perf_counter()
        if pool is None:
            for batch in batches():
                engine(batch)
        else:
            iterator = iter(batches())
            while group := tuple(islice(iterator, workers)):
                for _ in pool.map(engine, group):
                    pass
        return perf_counter() - start

    print(f"Verified all {total:,} Python and native digests on two mainnet header fixtures")
    print(f"Selector skipped {requested - total:,} duplicate attempts from overlapping proposals")
    print(f"{batch_size:,} nonces per batch | median of 3 runs")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for label, engine, executor in (
            ("Python", python_batch, None),
            ("Native (1 worker)", native_batch, None),
            (f"Native ({workers} workers)", native_batch, pool),
        ):
            seconds = median(measure(engine, executor) for _ in range(3))
            print(f"{label}: {total / seconds:,.0f} hashes/s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=1_000_000, help="nonces per header")
    parser.add_argument("--batch-size", type=int, default=32_768)
    parser.add_argument("--workers", type=int, default=min(os.cpu_count() or 1, 8))
    args = parser.parse_args()
    if not 1 <= args.attempts <= UINT32 or args.batch_size < 1 or args.workers < 1:
        parser.error("attempts must be between 1 and 2^32 and batch size and workers must be positive")
    try:
        with TemporaryDirectory(prefix="btc-native-") as directory:
            benchmark(build_native(directory), args.attempts, args.batch_size, args.workers)
    except (OSError, subprocess.CalledProcessError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
