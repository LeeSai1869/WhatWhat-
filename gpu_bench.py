"""Compare the native CPU worker with the macOS Metal worker on identical headers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
from pathlib import Path
from statistics import median
from struct import pack, unpack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from miner import UINT32, double_sha, mainnet_headers
from native_bench import build_native

ROOT = Path(__file__).resolve().parent


def midstate_words(prefix, midstate):
    words = (ctypes.c_uint32 * 8)()
    midstate(prefix, words)
    return tuple(words)


def job_words(prefix, midstate):
    return [*midstate_words(prefix, midstate), *unpack(">III", prefix[64:])]


def verify_portable_kernel(directory, fixtures, midstate):
    # Compile the same arithmetic as C++ to check it without a Metal device.
    source = directory / "verify.cpp"
    source.write_text('''
#include "metal_hash.metal"
extern "C" void host_digest(const uint job[11], uint nonce, uint digest[8])
{
    digest_nonce(job, nonce, digest);
}
extern "C" void host_digest_stitched(const uint job[11], const uint header[20], uint digest[8])
{
    digest_stitched(job, header, digest);
}
extern "C" bool host_meets_target(const uint digest[8], const uint target[8])
{
    return meets_target(digest, target);
}
''')
    output = directory / "verify.so"
    link = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
    subprocess.run(["c++", "-O3", *link, "-I", str(ROOT), str(source), "-o", str(output)], check=True)
    library = ctypes.CDLL(str(output))
    digest_nonce = library.host_digest
    words_type = ctypes.c_uint32
    digest_nonce.argtypes = (ctypes.POINTER(words_type), words_type, ctypes.POINTER(words_type))
    digest_nonce.restype = None
    digest_stitched = library.host_digest_stitched
    digest_stitched.argtypes = (ctypes.POINTER(words_type),) * 3
    digest_stitched.restype = None
    allowed = library.host_meets_target
    allowed.argtypes = (ctypes.POINTER(words_type), ctypes.POINTER(words_type))
    allowed.restype = ctypes.c_bool
    checks = 0
    for header, historical_nonce, expected in fixtures:
        prefix = header.prefix()
        job = (words_type * 11)(*job_words(prefix, midstate))
        result = (words_type * 8)()
        for nonce in (*range(128), historical_nonce, UINT32 - 1):
            digest_nonce(job, nonce, result)
            actual = pack(">8I", *result)
            encoded = prefix + pack("<I", nonce)
            digest_stitched(job, (words_type * 20)(*unpack("<20I", encoded)), result)
            if actual != pack(">8I", *result):
                raise RuntimeError(f"Portable stitched header disagrees at nonce {nonce}")
            if actual != double_sha(encoded):
                raise RuntimeError(f"Portable Metal arithmetic disagrees with Python at nonce {nonce}")
            if nonce == historical_nonce and actual[::-1].hex() != expected:
                raise RuntimeError("Historical block ID mismatch")
            value = int.from_bytes(actual, "little")
            for limit in (max(0, value - 1), value, min((1 << 256) - 1, value + 1)):
                target = (words_type * 8)(*unpack("<8I", limit.to_bytes(32, "little")))
                if allowed(result, target) != (value <= limit):
                    raise RuntimeError("Portable Metal target comparison disagrees with Python")
            checks += 1
    print(f"Verified portable Metal and stitched-header digests and target comparisons against Python on {checks:,} headers")


def compare(args, directory, fixtures, midstate):
    prefixes = [header.prefix() for header, _, _ in fixtures]
    workload = directory / "job.json"
    workload.write_text(json.dumps({
        "jobs": [job_words(prefix, midstate) for prefix in prefixes],
        "count": args.attempts,
        "batch": args.batch_size,
    }))
    executable = directory / "metal_runner"
    subprocess.run(["xcrun", "swiftc", "-O", str(ROOT / "metal_runner.swift"),
                    "-o", str(executable)], check=True)

    native_dir = directory / "cpu"
    native_dir.mkdir()
    cpu_hash = build_native(native_dir)
    count = len(prefixes) * args.attempts
    cpu_output = ctypes.create_string_buffer(count * 32)

    def cpu_job(task):
        index, start = task
        size = min(args.batch_size, args.attempts - start)
        offset = (index * args.attempts + start) * 32
        cpu_hash(prefixes[index], start, size, ctypes.byref(cpu_output, offset))

    cpu_times = []
    tasks = [(index, start) for index in range(len(prefixes))
             for start in range(0, args.attempts, args.batch_size)]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for _ in range(3):
            start = perf_counter()
            for _ in pool.map(cpu_job, tasks):
                pass
            cpu_times.append(perf_counter() - start)

    gpu_output = directory / "gpu.bin"
    response = subprocess.run([str(executable), str(ROOT / "metal_hash.metal"),
                               str(workload), str(gpu_output)], check=True, stdout=subprocess.PIPE, text=True)
    report = json.loads(response.stdout)
    if gpu_output.read_bytes() != cpu_output.raw:
        raise RuntimeError("Metal and native CPU produced different digests")
    print(f"Verified all {count:,} digests agree between CPU and Metal")
    cpu_rate = count / median(cpu_times)
    gpu_rate = count / median(report["seconds"])
    print(f"Native CPU ({args.workers} workers): {cpu_rate:,.0f} hashes/s")
    print(f"Metal GPU ({report['device']}): {gpu_rate:,.0f} hashes/s")
    print(f"GPU / CPU throughput: {gpu_rate / cpu_rate:.2f}x")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=1_000_000, help="nonce count per header")
    parser.add_argument("--batch-size", type=int, default=32_768)
    parser.add_argument("--workers", type=int, default=4, help="number of CPU workers")
    parser.add_argument("--verify-kernel", action="store_true", help="test arithmetic on the host without Metal")
    args = parser.parse_args()
    if not 1 <= args.attempts < UINT32 or min(args.batch_size, args.workers) < 1:
        parser.error("attempts must fit in 32 bits and batch size and workers must be positive")
    if not args.verify_kernel and sys.platform != "darwin":
        parser.error("GPU dispatch requires macOS and Metal; use --verify-kernel for arithmetic checks")
    try:
        with TemporaryDirectory(prefix="btc-metal-") as name:
            directory = Path(name)
            midstate = build_native(directory, "header_midstate")
            fixtures = mainnet_headers()
            if args.verify_kernel:
                verify_portable_kernel(directory, fixtures, midstate)
            else:
                compare(args, directory, fixtures, midstate)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
