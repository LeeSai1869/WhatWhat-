"""Rank every eligible full version, then finish nonce ranges in ranked order."""
from dataclasses import replace
from itertools import chain
from secrets import randbits
from struct import pack
from time import monotonic

from filter_regtest import read_template
from live_digits import VERSION_MASK, version_combinations
from miner import UINT32
from regtest import StaleJob, prepare_template, tip_guard

BATCH_SIZE = 1_000_000
FIRST_BATCHES = 5
DEFAULT_FIRST_NONCES = BATCH_SIZE * FIRST_BATCHES


def ranked_versions(scores):
    rankings = (
        lambda row: (-row['hits'], row['version']),
        lambda row: (row['minimum'], row['version']),
        lambda row: (row['sum_minima'], row['version']),
    )
    return [[row['version'] for row in sorted(scores, key=key)] for key in rankings]


def fallback_groups(rankings, finalists):
    used = set(finalists)
    queues = [iter(ranking) for ranking in rankings]
    while group := next_group(queues, used):
        yield group


def next_group(queues, used):
    group = []
    for queue in queues:
        version = next((version for version in queue if version not in used), None)
        if version is not None:
            used.add(version)
            group.append(version)
    return group


def run_version_pass(call, metal, payout_script, seconds, record, *,
                     first_nonces=DEFAULT_FIRST_NONCES):
    started = monotonic()
    deadline = started + seconds if seconds else float('inf')
    if not FIRST_BATCHES <= first_nonces <= DEFAULT_FIRST_NONCES or first_nonces % FIRST_BATCHES:
        raise ValueError("First-pass nonces must be a multiple of 5 between 5 and 5,000,000")
    first_batch_size = first_nonces // FIRST_BATCHES
    attempts = accepted = first_passes = finished = 0
    metal.verify_measurement()
    try:
        while monotonic() < deadline:
            template = read_template(call)
            parent = template['previousblockhash']
            header, body, target = prepare_template(template, payout_script, extra_nonce=randbits(32))
            check = tip_guard(call, parent)
            protected = int(template.get('vbrequired', 0))
            versions = version_combinations([header.version & 0xffffffff], VERSION_MASK & ~protected)
            # Interleave the two families when both are available.
            if versions[0] >> 28 != versions[-1] >> 28:
                middle = len(versions) // 2
                versions = [v for pair in zip(versions[:middle], versions[middle:]) for v in pair]
            record('version_job', parent=parent, height=template['height'],
                   merkle_root=header.root[::-1].hex(), timestamp=header.timestamp,
                   bits=f'{header.bits:08x}', versions=len(versions),
                   nonces_per_version=first_nonces, diagnostic_zero_bits=20)
            scores = []
            job_started = monotonic()

            def measure(version, start, size, batches):
                nonlocal attempts, accepted
                check(0)
                prefix = replace(header, version=version).prefix()
                results = metal.measure(prefix, start, size, batches)
                attempts += size * batches
                score, nonce, _ = min(results)
                record('version_coverage', parent=parent, prefix=prefix.hex(),
                       version=f'{version:08x}', nonce_start=start,
                       nonce_stop_exclusive=start + size * batches,
                       best_nonce=nonce, best_hash=f'{score:064x}', best_ratio=score / target,
                       hits=sum(batch[2] for batch in results))
                if score <= target:
                    check(0, force=True)
                    block = prefix + pack('<I', nonce) + body
                    response = call('submitblock', stdin=block.hex() + '\n')
                    if response not in ('', 'null'):
                        if call('getbestblockhash') != parent:
                            raise StaleJob(0)
                        raise RuntimeError(f'Bitcoin Core rejected version pass candidate: {response}')
                    accepted += 1
                    record('accepted', parent=parent, hash=f'{score:064x}')
                    raise StaleJob(0)
                return results

            try:
                for index, version in enumerate(versions, 1):
                    if monotonic() >= deadline:
                        return
                    results = measure(version, 0, first_batch_size, FIRST_BATCHES)
                    scores.append(dict(version=version, hits=sum(row[2] for row in results),
                                       minimum=min(row[0] for row in results),
                                       sum_minima=sum(row[0] for row in results)))
                    if index % 4096 == 0:
                        print(f'First pass | {index:,}/{len(versions):,} versions', flush=True)
                check(0, force=True)
                first_passes += 1
                rankings = ranked_versions(scores)
                finalists = list(dict.fromkeys(v for ranking in rankings for v in ranking[:5]))
                record('version_finalists', parent=parent, timestamp=header.timestamp,
                       versions=[f'{v:08x}' for v in finalists], nonce_start=first_nonces,
                       first_pass_seconds=monotonic() - job_started)
                print(f'First pass complete | finishing {len(finalists)} finalists', flush=True)
                groups = chain((finalists,), fallback_groups(rankings, finalists))
                for index, group in enumerate(groups):
                    if monotonic() >= deadline:
                        return
                    check(0)
                    if index:
                        record('version_fallback_group', parent=parent, timestamp=header.timestamp,
                               group=index, versions=[f'{v:08x}' for v in group])
                        print(f'Ranked fallback | group {index} | {len(group)} versions', flush=True)
                    for version in group:
                        start = first_nonces
                        while start < UINT32:
                            if monotonic() >= deadline:
                                return
                            size = min(BATCH_SIZE, UINT32 - start)
                            batches = min(FIRST_BATCHES, (UINT32 - start) // size)
                            measure(version, start, size, batches)
                            start += size * batches
                        finished += 1
                        record('version_complete', parent=parent, timestamp=header.timestamp,
                               version=f'{version:08x}', nonces=UINT32)
                        print(f'Full nonce range complete | {version:08x}', flush=True)
            except StaleJob:
                record('version_restart', parent=parent)
    finally:
        record('summary', mode='version_pass', distinct_hashes=attempts, accepted_blocks=accepted,
               completed_first_passes=first_passes, completed_finalists=finished,
               elapsed_seconds=monotonic() - started)
