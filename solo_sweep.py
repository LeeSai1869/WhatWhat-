"""Sweep a historical Bitcoin mainnet header at its original difficulty."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from ctypes import create_string_buffer
from tempfile import TemporaryDirectory
from time import perf_counter

from metal_engine import open_metal_worker
from miner import HeaderStitcher, UINT32, mainnet_headers, target_from_bits, verify_mainnet_header
from native_bench import build_native


def sweep(header, start, count, cpu_scan, metal, workers, cpu_batch):
    prefix = header.prefix()
    stitcher = HeaderStitcher(header)
    target = target_from_bits(header.bits)
    target_bytes = target.to_bytes(32, "little")
    gpu_batch = metal.batch_size if metal else 0
    wave_size = gpu_batch + workers * cpu_batch

    def scan_batch(batch):
        scan, first, stop = batch
        hits = []
        while first < stop:
            offset = scan(prefix, first, stop - first, target_bytes)
            if not 0 <= offset <= stop - first:
                raise RuntimeError("Worker returned a nonce outside its assigned range")
            if not offset:
                break
            nonce = first + offset - 1
            digest = stitcher.hash(nonce)
            if int.from_bytes(digest, "little") > target:
                raise RuntimeError(f"CPU verification failed for nonce {nonce:,}")
            hits.append((nonce, digest[::-1].hex()))
            first = nonce + 1
        return hits

    hits = []
    stop = start + count
    started = perf_counter()
    with ThreadPoolExecutor(max_workers=workers + bool(metal)) as pool:
        for first in range(start, stop, wave_size):
            end = min(first + wave_size, stop)
            gpu_end = min(first + gpu_batch, end)
            batches = [(metal.scan, first, gpu_end)] if metal else []
            batches.extend((cpu_scan, offset, min(offset + cpu_batch, end))
                           for offset in range(gpu_end, end, cpu_batch))
            for found in pool.map(scan_batch, batches):
                hits.extend(found)
    return hits, perf_counter() - started


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("cpu", "metal", "metal-stitched", "metal-round61", "metal-reuse", "hybrid"), default="metal")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--cpu-batch-size", type=int, default=32768)
    parser.add_argument("--gpu-batch-size", type=int, default=262144)
    parser.add_argument("--height", type=int, choices=(0, 1), default=0)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int)
    args = parser.parse_args()
    count = UINT32 - args.start if args.count is None else args.count
    if not 0 <= args.start < UINT32 or not 1 <= count <= UINT32 - args.start:
        parser.error("the range must lie within the 32-bit nonce space")
    if args.workers < 1 or not 1 <= args.cpu_batch_size < UINT32:
        parser.error("use positive CPU workers and a batch size below 2^32")
    if not 1 <= args.gpu_batch_size < UINT32:
        parser.error("use a GPU batch size from 1 to 2^32−1")

    header, known_nonce, block_id = mainnet_headers()[args.height]
    verify_mainnet_header(header, known_nonce, block_id)
    print(f"Historical mainnet block {args.height} | nBits {header.bits:08x} | "
          f"{args.engine} | nonce range {args.start:,}–{args.start + count - 1:,}", flush=True)

    def native_scan(prefix, first, size, target):
        return native(prefix, first, size, target, create_string_buffer(32))

    with ExitStack() as stack:
        workers = args.workers if args.engine in ("cpu", "hybrid") else 0
        if workers:
            directory = stack.enter_context(TemporaryDirectory(prefix="btc-solo-sweep-"))
            native = build_native(directory, "scan_range")
        metal = None
        if args.engine != "cpu":
            metal = stack.enter_context(open_metal_worker(
                args.gpu_batch_size, stitched=args.engine == "metal-stitched",
                round61=args.engine == "metal-round61", reuse=args.engine == "metal-reuse"
            ))
            print(f"GPU: {metal.device}", flush=True)
        hits, seconds = sweep(header, args.start, count, native_scan, metal,
                              workers, args.cpu_batch_size)

    if args.start <= known_nonce < args.start + count and (known_nonce, block_id) not in hits:
        raise RuntimeError("Sweep missed the known mainnet nonce")
    print(f"Covered {count:,} distinct nonces in {seconds:.3f} s ({count / seconds:,.0f} nonces/s)")
    print(f"Qualifying nonces: {len(hits):,}")
    for nonce, digest in hits:
        note = " (published block)" if nonce == known_nonce else ""
        print(f"  {nonce:,}  {digest}{note}")


if __name__ == "__main__":
    main()
