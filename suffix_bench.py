"""Compare shared suffix schedules against independent SHA-256 calculations."""
import ctypes
from dataclasses import replace
from statistics import median
from struct import pack
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import double_sha, mainnet_headers
from native_bench import build_native


def main():
    base = mainnet_headers()[1][0]
    headers = [base] + [replace(base, parent=double_sha(bytes([i]))) for i in range(3)]
    prefixes = [header.prefix() for header in headers]
    shared = b"".join(prefix[:64] for prefix in prefixes)
    tail = prefixes[0][64:]
    count = 100_000
    with TemporaryDirectory(prefix="btc-suffix-") as directory:
        grouped = build_native(directory, "hash_suffix_group")
        standard = build_native(directory)
        grouped_output = ctypes.create_string_buffer(count * 4 * 32)
        separate = [ctypes.create_string_buffer(count * 32) for _ in prefixes]
        for first_nonce, length in ((0, 128), ((1 << 32) - 128, 128)):
            expected = b"".join(
                double_sha(prefix + pack("<I", nonce))
                for nonce in range(first_nonce, first_nonce + length) for prefix in prefixes
            )
            for reuse in (0, 1):
                grouped(shared, tail, first_nonce, length, reuse, grouped_output)
                if grouped_output[:len(expected)] != expected:
                    raise RuntimeError("Suffix engine differs from hashlib")
        print("Verified both suffix modes against hashlib at 1,024 headers")

        def measure(mode):
            start = perf_counter()
            if mode is None:
                for prefix, output in zip(prefixes, separate):
                    standard(prefix, 0, count, output)
            else:
                grouped(shared, tail, 0, count, mode, grouped_output)
            return perf_counter() - start

        timings = {None: [], 0: [], 1: []}
        for order in ((None, 0, 1), (1, 0, None), (None, 0, 1)):
            for mode in order:
                timings[mode].append(measure(mode))
        for mode, label in ((None, "Existing native worker"), (0, "Recompute schedule"),
                            (1, "Share schedule")):
            print(f"{label}: {4 * count / median(timings[mode]):,.0f} hashes/s")


if __name__ == "__main__":
    main()
