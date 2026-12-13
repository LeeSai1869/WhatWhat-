"""A persistent macOS Metal worker that returns the first hit in each range."""
from contextlib import contextmanager
from functools import lru_cache
import json
from pathlib import Path
from struct import pack, unpack
import subprocess
import sys
from tempfile import TemporaryDirectory

from gpu_bench import job_words, midstate_words
from miner import HeaderStitcher, UINT32, double_sha, mainnet_headers
from native_bench import build_native

ROOT = Path(__file__).resolve().parent


def cached_job_words(midstate):
    @lru_cache(maxsize=256)
    def state(first_block):
        return midstate_words(first_block, midstate)

    def prepare(prefix):
        return [*state(prefix[:64]), *unpack(">III", prefix[64:])]

    return prepare


class MetalWorker:
    def __init__(self, process, midstate, batch_size, stitched=False):
        self.stitched = stitched
        self.process = process
        self.prepare = lambda prefix: job_words(prefix, midstate)
        self.batch_size = batch_size
        self.prefix = None
        self.words = None
        self.device = self.read_response()["device"]

    def read_response(self):
        response = self.process.stdout.readline()
        if not response:
            raise RuntimeError("Metal worker stopped before returning a result")
        return json.loads(response)

    def scan(self, prefix, first_nonce, count, target):
        if prefix != self.prefix:
            self.words = self.prepare(prefix)
            self.prefix = prefix
        params = self.words + [first_nonce, count, *unpack("<8I", target)]
        if self.stitched:
            params.extend(unpack("<19I", prefix))
        self.process.stdin.write(json.dumps({"params": params}) + "\n")
        self.process.stdin.flush()
        hit = self.read_response()["hit"]
        if not isinstance(hit, int) or not 0 <= hit <= count:
            raise RuntimeError("Metal worker returned an invalid hit offset")
        return hit

    def measure(self, prefix, first_nonce, count, batches):
        params = self.prepare(prefix) + [first_nonce, count, *([0] * 8)]
        self.process.stdin.write(json.dumps({"params": params, "batches": batches}) + "\n")
        self.process.stdin.flush()
        records = self.read_response()["stats"]
        if len(records) != batches:
            raise RuntimeError("Metal worker returned the wrong batch count")
        results = []
        for index, record in enumerate(records):
            if len(record) != 10:
                raise RuntimeError("Metal worker returned invalid batch statistics")
            *words, offset, hits = record
            if not index * count <= offset < (index + 1) * count or not 0 <= hits <= count:
                raise RuntimeError("Metal worker returned invalid batch coverage")
            value = sum(word << (32 * i) for i, word in enumerate(words))
            nonce = first_nonce + offset
            if int.from_bytes(double_sha(prefix + pack("<I", nonce)), "little") != value:
                raise RuntimeError("Metal minimum failed its CPU cross-check")
            results.append((value, nonce, hits))
        return results

    def verify_measurement(self):
        header, nonce, _ = next(iter(mainnet_headers()))
        worker = HeaderStitcher(header)
        size = 131
        for start in (0, nonce - size):
            expected = []
            for first in (start, start + size):
                values = [(int.from_bytes(worker.hash(n), "little"), n)
                          for n in range(first, first + size)]
                expected.append((*min(values), sum(value < 1 << 236 for value, _ in values)))
            if self.measure(header.prefix(), start, size, 2) != expected:
                raise RuntimeError("Metal batch statistics failed their CPU cross-check")

    def verify(self):
        for header, winner, _ in mainnet_headers():
            stitcher = HeaderStitcher(header)
            prefix = header.prefix()
            for start, size, target in (
                (winner, 1, int.from_bytes(stitcher.hash(winner), "little")),
                (UINT32 - 16, 32, 1 << 254),
                (0, 32, 0),
            ):
                expected = next((
                    index + 1 for index in range(size)
                    if int.from_bytes(stitcher.hash((start + index) % UINT32), "little") <= target
                ), 0)
                if self.scan(prefix, start, size, target.to_bytes(32, "little")) != expected:
                    raise RuntimeError("Metal target scan failed its CPU cross-check")


@contextmanager
def open_metal_worker(batch_size, stitched=False, *, round61=False):
    if stitched and round61:
        raise ValueError("Round-61 scanning requires the nonce scan engine")
    if sys.platform != "darwin":
        raise ValueError("The Metal engines require macOS and a Metal-capable GPU")
    with TemporaryDirectory(prefix="btc-metal-miner-") as name:
        directory = Path(name)
        midstate = build_native(directory, "header_midstate")
        executable = directory / "metal_miner"
        subprocess.run(["xcrun", "swiftc", "-O", str(ROOT / "metal_miner.swift"),
                        "-o", str(executable)], check=True)
        process = subprocess.Popen(
            [str(executable), str(ROOT / "metal_hash.metal"), *(["--stitched"] if stitched else ["--round61"] if round61 else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            worker = MetalWorker(process, midstate, batch_size, stitched)
            worker.verify()
            yield worker
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            process.stdout.close()
