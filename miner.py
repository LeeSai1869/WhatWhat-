"""Offline Bitcoin header search and layered analyzer."""
import argparse
from collections import Counter
from dataclasses import dataclass, field, replace
from hashlib import sha256
from itertools import islice
from pathlib import Path
from statistics import median
from struct import pack
from time import perf_counter

UINT32 = 1 << 32
DEMO_BITS = 0x1f01ffff


def double_sha(data):
    return sha256(sha256(data).digest()).digest()


def target_from_bits(bits):
    exponent = bits >> 24
    coefficient = bits & 0x7fffff
    shift = 8 * (exponent - 3)
    target = coefficient << shift if shift >= 0 else coefficient >> -shift
    if bits & 0x800000 or not 0 < target < 1 << 256:
        raise ValueError("invalid proof-of-work target")
    return target


@dataclass(frozen=True)
class PermanentMemory:
    # Explicit local exclusions are policy and are independent of chain history.
    excluded_txids: frozenset[bytes] = frozenset()

    @classmethod
    def load(cls, path):
        if path is None:
            return cls()
        ids = set()
        for number, line in enumerate(path.read_text().splitlines(), 1):
            value = line.partition("#")[0].strip()
            if not value:
                continue
            if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
                raise ValueError(f"{path}:{number}: expected a 64-character transaction ID")
            ids.add(bytes.fromhex(value)[::-1])
        return cls(frozenset(ids))


def select_transactions(candidates, confirmed, permanent):
    excluded = permanent.excluded_txids | confirmed
    return tuple(dict.fromkeys(txid for txid in candidates if txid not in excluded))


def coinbase_merkle_path(txids, hash_pair=double_sha):
    # Index zero is reserved for the coinbase and never enters a cached sibling.
    level = [bytes(32), *txids]
    path = []
    while len(level) > 1:
        path.append(level[1])
        if len(level) % 2:
            level.append(level[-1])
        level = [bytes(32)] + [
            hash_pair(level[i] + level[i + 1]) for i in range(2, len(level), 2)
        ]
    return tuple(path)


def stitch_merkle_root(coinbase_txid, path):
    root = coinbase_txid
    for sibling in path:
        root = double_sha(root + sibling)
    return root


@dataclass(frozen=True)
class Header:
    version: int
    parent: bytes
    root: bytes
    timestamp: int
    bits: int

    def prefix(self):
        return pack("<I", self.version) + self.parent + self.root + pack(
            "<II", self.timestamp, self.bits
        )


@dataclass(frozen=True)
class CurrentMemory:
    header: Header
    target: int
    merkle_path: tuple[bytes, ...]
    selected_count: int
    filtered_count: int
    allowed_versions: frozenset[int]
    median_time_past: int
    latest_timestamp: int

    def rejection(self, header, expected_root):
        """Check a proposal against the current job before hashing its header."""
        if header.parent != self.header.parent:
            return "wrong-job-parent"
        if header.bits != self.header.bits:
            return "bad-diffbits"
        if header.version not in self.allowed_versions:
            return "version-not-allowed"
        if header.timestamp <= self.median_time_past:
            return "time-too-old"
        if header.timestamp > self.latest_timestamp:
            return "time-too-new"
        if header.root != expected_root:
            return "bad-txnmrklroot"
        return None


def demo_coinbase_id(seed, extra_nonce):
    # Synthetic leaf used in place of a serialized coinbase transaction.
    return double_sha(b"demo coinbase" + pack("<II", seed, extra_nonce))


def prepare_job(seed, permanent, parent_exclusions=None):
    parent = double_sha(b"demo parent" + pack("<I", seed))
    candidates = tuple(double_sha(b"demo transaction" + parent + bytes([i])) for i in range(6))
    excluded = {candidates[0]}
    if parent_exclusions is not None:
        excluded.update(parent_exclusions.get(parent, ()))
    selected = select_transactions(candidates, excluded, permanent)
    path = coinbase_merkle_path(selected)
    root = stitch_merkle_root(demo_coinbase_id(seed, 0), path)
    header = Header(0x20000000, parent, root, 1_700_000_000, DEMO_BITS)
    return CurrentMemory(
        header, target_from_bits(DEMO_BITS), path, len(selected),
        len(candidates) - len(selected),
        frozenset(range(header.version, header.version + 4)),
        header.timestamp - 1, header.timestamp + 7200,
    )


class HeaderStitcher:
    def __init__(self, header):
        prefix = header.prefix()
        self.midstate = sha256(prefix[:64])
        self.tail = prefix[64:]

    def hash(self, nonce):
        return self.hash_encoded(pack("<I", nonce))

    def hash_encoded(self, nonce_bytes):
        first = self.midstate.copy()
        first.update(self.tail + nonce_bytes)
        return sha256(first.digest()).digest()


@dataclass
class TemporaryMemory:
    attempts: int = 0
    hits: int = 0
    first_hit: int | None = None
    best: tuple[int, int, Header] | None = None
    stages: list[tuple[str, int, int]] = field(default_factory=list)
    rejected: Counter = field(default_factory=Counter)

    def record(self, digest, nonce, header, target):
        value = int.from_bytes(digest, "little")
        self.attempts += 1
        self.hits += value <= target
        if value <= target and self.first_hit is None:
            self.first_hit = self.attempts
        if self.best is None or value < self.best[0]:
            self.best = (value, nonce, header)
        return value


def analyze(job, seed, scratch):
    original = job.header
    probed = {original}

    def probe(label, incumbent, options):
        # Nonce zero is the probe. Carry the incumbent hash forward unchanged.
        best_value, best_header = incumbent
        before = scratch.attempts
        for header, expected_root in options:
            reason = job.rejection(header, expected_root)
            if reason is None and header in probed:
                reason = "duplicate-header"
            if reason is not None:
                scratch.rejected[reason] += 1
                continue
            probed.add(header)
            value = scratch.record(HeaderStitcher(header).hash(0), 0, header, job.target)
            if value < best_value:
                best_value, best_header = value, header
        scratch.stages.append((label, scratch.attempts - before, best_value))
        return best_value, best_header

    first = scratch.record(HeaderStitcher(original).hash(0), 0, original, job.target)
    selected = probe("fixed fields", (first, original), (
        (header, original.root) for header in (
            original,
            replace(original, parent=bytes(32)),
            replace(original, bits=original.bits + 1),
            replace(original, root=bytes(32)),
        )
    ))
    selected = probe("version", selected, (
        (replace(original, version=original.version + i), original.root) for i in (-1, 1, 2, 3)
    ))
    header = selected[1]
    selected = probe("timestamp", selected, (
        (replace(header, timestamp=timestamp), header.root) for timestamp in (
            job.median_time_past, header.timestamp + 1, header.timestamp + 2,
            header.timestamp + 3, job.latest_timestamp + 1,
        )
    ))
    header = selected[1]
    roots = (
        stitch_merkle_root(demo_coinbase_id(seed, i), job.merkle_path)
        for i in range(1, 4)
    )
    _, header = probe("Merkle root", selected, (
        (replace(header, root=root), root) for root in roots
    ))
    return header


def run(job, seed, budget, layered):
    scratch = TemporaryMemory()
    start = perf_counter()
    reason = job.rejection(job.header, stitch_merkle_root(
        demo_coinbase_id(seed, 0), job.merkle_path
    ))
    if reason is not None:
        raise ValueError(f"Invalid starting header ({reason})")
    header = analyze(job, seed, scratch) if layered else job.header
    stitcher = HeaderStitcher(header)
    first_nonce = int(layered)
    for nonce in range(first_nonce, first_nonce + budget - scratch.attempts):
        scratch.record(stitcher.hash(nonce), nonce, header, job.target)
    return scratch, perf_counter() - start


def mainnet_headers():
    genesis = Header(
        1, bytes(32),
        bytes.fromhex("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"),
        1231006505, 0x1d00ffff,
    )
    genesis_id = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    block_one = Header(
        1, bytes.fromhex(genesis_id)[::-1],
        bytes.fromhex("0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098")[::-1],
        1231469665, 0x1d00ffff,
    )
    return (
        (genesis, 2083236893, genesis_id),
        (block_one, 2573394689, "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"),
    )


def verify_mainnet_header(header, nonce, expected):
    serialized = header.prefix() + pack("<I", nonce)
    digest = HeaderStitcher(header).hash(nonce)
    if (len(serialized) != 80 or digest != double_sha(serialized)
            or digest[::-1].hex() != expected
            or int.from_bytes(digest, "little") > target_from_bits(header.bits)):
        raise RuntimeError(f"Bitcoin header verification failed for {expected}")


def verify_genesis():
    header, nonce, expected = mainnet_headers()[0]
    verify_mainnet_header(header, nonce, expected)
    print(f"Bitcoin genesis proof of work verified\n{expected}")


def benchmark_mainnet_batch(attempts, batch_size):
    fixtures = mainnet_headers()
    stitchers = []
    for height, (header, nonce, expected) in enumerate(fixtures):
        verify_mainnet_header(header, nonce, expected)
        stitcher = HeaderStitcher(header)
        for probe in range(32):
            encoded = pack("<I", probe)
            expected_digest = double_sha(header.prefix() + encoded)
            if stitcher.hash_encoded(encoded) != expected_digest:
                raise RuntimeError(f"Batched digest mismatch at height {height}, nonce {probe}")
        stitchers.append(stitcher)
        print(f"Verified mainnet block {height}: {expected}")

    def direct():
        for stitcher in stitchers:
            for nonce in range(attempts):
                stitcher.hash_encoded(pack("<I", nonce))

    def batched():
        for start in range(0, attempts, batch_size):
            batch = [pack("<I", nonce) for nonce in range(start, min(start + batch_size, attempts))]
            for stitcher in stitchers:
                for encoded in batch:
                    stitcher.hash_encoded(encoded)

    timings = {direct: [], batched: []}
    for order in ((direct, batched), (batched, direct), (direct, batched),
                  (batched, direct), (direct, batched)):
        for strategy in order:
            start = perf_counter()
            strategy()
            timings[strategy].append(perf_counter() - start)

    work = len(stitchers) * attempts
    direct_time, batch_time = (median(timings[strategy]) for strategy in (direct, batched))
    print(f"\n{work:,} header hashes per run | batch size {batch_size:,} | median of 5 runs")
    print(f"Independent encoding: {work / direct_time:,.0f} hashes/s")
    print(f"Shared nonce batches: {work / batch_time:,.0f} hashes/s")
    print(f"Batch throughput ratio: {direct_time / batch_time:.3f}x")


def nonce_neighbors(center):
    for distance in range(1, max(center, UINT32 - 1 - center) + 1):
        below, above = center - distance, center + distance
        if below >= 0:
            yield below
        if above < UINT32:
            yield above


def compare_nonce_order(job, seed, budget):
    start = perf_counter()
    common = TemporaryMemory()
    header = analyze(job, seed, common)
    stitcher = HeaderStitcher(header)

    tried = {0}
    best_probe = (1 << 256, 0)
    for index in range(1, 11):
        nonce = index * UINT32 // 11
        tried.add(nonce)
        value = common.record(stitcher.hash(nonce), nonce, header, job.target)
        best_probe = min(best_probe, (value, nonce))
    setup_seconds = perf_counter() - start

    for order in (range(UINT32), nonce_neighbors(best_probe[1])):
        scratch = replace(common)
        start = perf_counter()
        fresh = (nonce for nonce in order if nonce not in tried)
        for nonce in islice(fresh, budget - common.attempts):
            scratch.record(stitcher.hash(nonce), nonce, header, job.target)
        yield scratch, setup_seconds + (perf_counter() - start)


def benchmark(start_seed, jobs, budget, permanent, nonce_order=False):
    labels = ("Sequential", "Up/down" if nonce_order else "Layered")
    solved = Counter()
    attempts_until_hit_or_cap = Counter()
    wins = Counter()
    elapsed = Counter()
    print(f"{jobs:,} synthetic jobs | {budget:,} hash attempts per strategy per job")
    print(f"{'Seed':>10}  {labels[0]:>12}  {labels[1]:>12}  First to hit")
    for seed in range(start_seed, start_seed + jobs):
        job = prepare_job(seed, permanent)
        first_hits = []
        results = (compare_nonce_order(job, seed, budget) if nonce_order else
                   (run(job, seed, budget, layered) for layered in (False, True)))
        for label, (result, seconds) in zip(labels, results):
            first_hits.append(result.first_hit)
            elapsed[label] += seconds
            solved[label] += result.first_hit is not None
            attempts_until_hit_or_cap[label] += result.first_hit or budget
        sequential, layered = (hit or budget + 1 for hit in first_hits)
        if sequential == layered:
            winner = "Neither hit" if sequential > budget else "Tie"
        else:
            winner = labels[int(layered < sequential)]
        wins[winner] += 1
        values = [f"{hit:,}" if hit is not None else "No hit" for hit in first_hits]
        print(f"{seed:>10}  {values[0]:>12}  {values[1]:>12}  {winner}")

    print("\nMean attempts to first hit or budget (misses count at the budget)")
    for label in labels:
        mean = attempts_until_hit_or_cap[label] / jobs
        print(f"{label}: {solved[label]:,}/{jobs:,} jobs hit | {mean:,.1f} mean attempts")
        if nonce_order:
            print(f"  {jobs * budget / elapsed[label]:,.0f} completed hashes/s")
    print("Paired results: " + ", ".join(
        f"{label}={wins[label]:,}" for label in (*labels, "Tie", "Neither hit")
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=int, default=100_000, help="hash budget per strategy")
    parser.add_argument("--seed", type=int, default=0, help="synthetic job identifier")
    parser.add_argument("--jobs", type=int, help="benchmark this many consecutive synthetic jobs")
    parser.add_argument("--nonce-order", action="store_true",
                        help="with --jobs, compare sequential and up/down nonce search after shared probes")
    parser.add_argument("--exclude-file", type=Path, help="persistent local transaction IDs to exclude")
    parser.add_argument("--verify-genesis", action="store_true", help="verify a real Bitcoin header")
    parser.add_argument("--mainnet-batch", action="store_true", help="benchmark nonce batches on historical mainnet headers")
    parser.add_argument("--batch-size", type=int, default=4096, help="nonces per shared batch")
    args = parser.parse_args()
    if args.verify_genesis:
        verify_genesis()
        return
    if not 10 <= args.attempts <= UINT32 or not 0 <= args.seed < UINT32:
        parser.error("attempts must be between 10 and 2^32 and seed must be an unsigned 32-bit integer")
    if args.mainnet_batch:
        if args.batch_size < 1:
            parser.error("batch size must be positive")
        benchmark_mainnet_batch(args.attempts, args.batch_size)
        return
    if args.jobs is not None and not 1 <= args.jobs <= UINT32 - args.seed:
        parser.error("jobs must be positive and the last job seed must fit in 32 bits")
    if args.nonce_order and (args.jobs is None or args.attempts < 20):
        parser.error("--nonce-order requires --jobs and at least 20 attempts for the shared probes")
    try:
        permanent = PermanentMemory.load(args.exclude_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.jobs is not None:
        benchmark(args.seed, args.jobs, args.attempts, permanent, args.nonce_order)
        return
    job = prepare_job(args.seed, permanent)
    print(f"Synthetic job {args.seed} | selected txids {job.selected_count} | filtered {job.filtered_count}")
    print(f"Target {job.target:064x}")
    for label, layered in (("Sequential", False), ("Layered", True)):
        result, seconds = run(job, args.seed, args.attempts, layered)
        print(f"\n{label} | {result.attempts:,} attempts | {result.hits:,} hits | "
              f"{seconds:.3f} s | {result.attempts / seconds:,.0f} hashes/s")
        for stage, count, value in result.stages:
            print(f"  {stage:12} {count} additional probes | best {value:064x}")
        if result.rejected:
            print(f"  Skipped before hashing ({result.rejected.total()}): "
                  + ", ".join(f"{reason}={count}" for reason, count in sorted(result.rejected.items())))
        print(f"  Above target after hashing: {result.attempts - result.hits:,}")
        if result.first_hit is not None:
            print(f"  First qualifying hash at attempt {result.first_hit:,}")
        value, nonce, header = result.best
        print(f"  Lowest hash {value:064x} (nonce {nonce})")
        print(f"  Header {(header.prefix() + pack('<I', nonce)).hex()}")


if __name__ == "__main__":
    main()
