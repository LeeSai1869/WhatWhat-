"""Measure cold and reopened Merkle caches using the same coinbase variants."""
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter

from merkle_cache import MerklePathCache
from miner import coinbase_merkle_path, stitch_merkle_root
from prepare_bench import fixture


def prepare_roots(jobs, path_for):
    roots = []
    start = perf_counter()
    for _, _, txids, coinbases in jobs:
        path = path_for(txids)
        roots.extend(stitch_merkle_root(coinbase, path) for coinbase in coinbases)
    return roots, (perf_counter() - start) * 1000


def main():
    jobs = fixture(32, 4, 4095, changed_txids=1)
    expected, direct_ms = prepare_roots(jobs, coinbase_merkle_path)
    with TemporaryDirectory(prefix="btc-merkle-cache-") as directory:
        path = Path(directory) / "paths.sqlite3"
        with closing(sqlite3.connect(path)) as connection:
            cache = MerklePathCache(connection)
            cold, cold_ms = prepare_roots(jobs, cache.path)
        with closing(sqlite3.connect(path)) as connection:
            cache = MerklePathCache(connection)
            warm, warm_ms = prepare_roots(jobs, cache.path)
            if cold != expected or warm != expected or cache.hits != len(jobs):
                raise RuntimeError("Reloaded cache did not reproduce every root")
        print(f"Verified {len(expected):,} identical roots with {cache.hits:,} reopened path hits")
        print(f"Build paths in memory: {direct_ms:,.2f} ms")
        print(f"Build and store cold paths: {cold_ms:,.2f} ms")
        print(f"Reload paths and stitch roots: {warm_ms:,.2f} ms")
        print(f"Database size: {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
