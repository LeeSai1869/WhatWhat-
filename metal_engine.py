"""A persistent macOS Metal worker that returns the first hit in each range."""
from contextlib import contextmanager
from functools import lru_cache
import json
from pathlib import Path
from struct import unpack
import subprocess
import sys
from tempfile import TemporaryDirectory

from gpu_bench import job_words, midstate_words
from miner import HeaderStitcher, UINT32, mainnet_headers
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
def open_metal_worker(batch_size, stitched=False):
    if sys.platform != "darwin":
        raise ValueError("The Metal engines require macOS and a Metal-capable GPU")
    with TemporaryDirectory(prefix="btc-metal-miner-") as name:
        directory = Path(name)
        midstate = build_native(directory, "header_midstate")
        executable = directory / "metal_miner"
        subprocess.run(["xcrun", "swiftc", "-O", str(ROOT / "metal_miner.swift"),
                        "-o", str(executable)], check=True)
        process = subprocess.Popen(
            [str(executable), str(ROOT / "metal_hash.metal"), *(["--stitched"] if stitched else [])],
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
