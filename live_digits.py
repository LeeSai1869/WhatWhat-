"""Compare version digits on matched live jobs with rolling timestamps."""
from dataclasses import replace
from secrets import randbits
from struct import pack
from time import monotonic, sleep, time

from filter_regtest import read_template
from miner import UINT32, double_sha
from regtest import StaleJob, prepare_template, tip_guard

VERSION_MASK = 0x1fffe000
BATCH = 1 << 25
CUTOFF = (1 << 228) - 1


def versions_at(base, prefixes, digit, *, all_first_digits=True):
    shift = (8 - digit) * 4
    mask = 15 if digit == 1 and all_first_digits else (VERSION_MASK >> shift) & 15
    return sorted({(v & ~(mask << shift)) | (choice << shift)
                   for v in prefixes for choice in range(16) if choice & ~mask == 0}
                  | {base})


def version_combinations(versions, mask):
    variations = [0]
    while mask:
        bit = mask & -mask
        variations += [value | bit for value in variations]
        mask ^= bit
    variable_bits = variations[-1]
    return sorted({(version & ~variable_bits) | variation
                   for version in versions for variation in variations})


def suffix_completions(prefixes, protected):
    """Enumerate every permitted suffix for the selected four-digit prefixes."""
    return version_combinations(prefixes, VERSION_MASK & 0xffff & ~protected)


def suffix_order(base, prefixes, protected):
    shortlisted = suffix_completions(prefixes, protected)
    priority = [version for version in shortlisted if version >> 28 in (2, 3)]
    other_shortlisted = [version for version in shortlisted if version >> 28 not in (2, 3)]
    remaining = other_shortlisted + sorted(
        set(version_combinations([base], VERSION_MASK & ~protected)) - set(shortlisted)
    )
    return priority, remaining


def select(scores):
    def minimum(row):
        return min(row['minima'], default=1 << 256)

    def average(row):
        values = row['minima']
        return sum(values) / len(values) if len(values) == row['batches'] else float('inf')

    keys = (lambda row: (-row['hits'], minimum(row)), minimum, average)
    return list(dict.fromkeys(row['version'] for key in keys
                              for row in sorted(scores, key=key)[:3]))


def run_digits(call, metal, payout_script, seconds, record, scan_class, *, all_first_digits=True):
    deadline = monotonic() + seconds if seconds else float("inf")
    scan = scan_class(metal, lambda *_a, **_kw: None, CUTOFF)
    accepted = attempts = rounds = suffix_stages = 0
    strategy = 'all-first-digits' if all_first_digits else 'masked-first-digits'
    try:
        while monotonic() < deadline:
            template = read_template(call)
            parent = template['previousblockhash']
            header, body, target = prepare_template(template, payout_script, extra_nonce=randbits(32))
            check = tip_guard(call, parent)
            protected = int(template.get('vbrequired', 0))
            # Leave the template's required bits untouched even inside the rolling mask.
            base = header.version & 0xffffffff
            submission_mask = VERSION_MASK & ~protected
            encoded_target = target.to_bytes(32, 'little')
            prefixes = [base]
            last_ts = header.timestamp - 1
            record('digit_job', strategy=strategy, parent=parent, height=template['height'],
                   merkle_root=header.root[::-1].hex(), base_version=f'{base:08x}',
                   bits=f'{header.bits:08x}', nonces_per_sweep=UINT32, diagnostic_zero_bits=28)
            try:
                for depth in range(1, 6):
                    exhaustive = depth == 5
                    if exhaustive:
                        priority, remaining = suffix_order(base, prefixes, protected)
                        choices = priority + remaining
                    else:
                        choices = versions_at(base, prefixes, depth, all_first_digits=all_first_digits)
                        if not all_first_digits:
                            choices = [v for v in choices if ((v ^ base) & ~submission_mask) == 0]
                    if len(choices) == 1 and not exhaustive:
                        continue
                    scores = {v: dict(version=v, hits=0, minima=[], batches=0) for v in choices}
                    samples = []
                    sample_count = 1 if exhaustive else 4
                    for sample in range(sample_count):
                        check(0, force=True)
                        if monotonic() >= deadline:
                            return
                        timestamp = max(header.timestamp, int(time()))
                        while timestamp <= last_ts and monotonic() < deadline:
                            sleep(0.1)
                            timestamp = max(header.timestamp, int(time()))
                        last_ts = timestamp
                        samples.append(dict(timestamp=timestamp, nonce_start=0, nonce_count=UINT32))
                        if exhaustive:
                            record('suffix_plan', parent=parent, merkle_root=header.root[::-1].hex(),
                                   timestamp=timestamp, versions=[f'{v:08x}' for v in choices],
                                   nonces_per_version=UINT32, priority_versions=len(priority))
                        order = choices if sample % 2 == 0 else choices[::-1]
                        for index, v in enumerate(order):
                            if monotonic() >= deadline:
                                return
                            check(0)
                            if exhaustive and index == len(priority) and remaining:
                                record('suffix_fallback', parent=parent, timestamp=timestamp,
                                       versions_remaining=len(remaining))
                                print(f'Priority sweeps finished | {len(remaining):,} fallback versions',
                                      flush=True)
                            candidate = replace(header, timestamp=timestamp, version=v)
                            prefix = candidate.prefix()
                            can_submit = ((v ^ base) & ~submission_mask) == 0
                            scan.batch_best = None
                            before = scan.logged
                            stop = 0
                            try:
                                for first in range(0, UINT32, BATCH):
                                    if monotonic() >= deadline:
                                        return
                                    check(0)
                                    count = min(BATCH, UINT32 - first)
                                    hit = scan.scan(prefix, first, count, encoded_target,
                                                    stop_on_target=can_submit)
                                    stop = first + (hit or count)
                                    attempts += hit or count
                                    if hit:
                                        nonce = stop - 1
                                        block = prefix + pack('<I', nonce) + body
                                        digest = double_sha(block[:80])[::-1].hex()
                                        record('qualifying_nonce', parent=parent, header=block[:80].hex(),
                                               nonce=nonce, hash=digest)
                                        check(0, force=True)
                                        response = call('submitblock', stdin=block.hex() + '\n')
                                        if response not in ('', 'null'):
                                            if call('getbestblockhash') != parent:
                                                raise StaleJob(0)
                                            raise RuntimeError(f'Bitcoin Core rejected digit candidate: {response}')
                                        accepted += 1
                                        record('accepted', parent=parent, hash=digest)
                                        raise StaleJob(0)
                            finally:
                                best = scan.batch_best
                                record('digit_sweep', parent=parent, depth=depth, timestamp=timestamp,
                                       prefix=prefix.hex(), version=f'{v:08x}', nonce_start=0,
                                       submission_eligible=can_submit,
                                       nonce_stop_exclusive=stop, complete=stop == UINT32,
                                       hits=scan.logged - before,
                                       best_nonce=best[1] if best else None,
                                       best_hash=f'{best[0]:064x}' if best else None,
                                       best_ratio=best[0] / target if best else None)
                            row = scores[v]
                            row['batches'] += 1
                            row['hits'] += scan.logged - before
                            if scan.batch_best:
                                row['minima'].append(scan.batch_best[0])
                        check(0, force=True)
                    if not exhaustive:
                        rounds += 1
                        prefixes = select(scores.values())
                    rows = [dict(version=f'{r["version"]:08x}', hits=r['hits'],
                                 batches=r['batches'], recorded_minima=len(r['minima']),
                                 minimum_ratio=min(r['minima']) / target if r['minima'] else None,
                                 average_ratio=sum(r['minima']) / (sample_count * target)
                                 if len(r['minima']) == sample_count else None)
                            for r in scores.values()]
                    if exhaustive:
                        suffix_stages += 1
                        record('suffix_complete', parent=parent, timestamp=timestamp, versions=rows,
                               distinct_hashes=len(choices) * UINT32)
                        print(f'Completed suffix sweep | {len(choices)} versions', flush=True)
                        break
                    selected = [f'{v:08x}'[:depth] for v in prefixes]
                    record('digit_round', parent=parent, depth=depth, samples=samples,
                           versions=rows, selected=selected)
                    print(f'Digit {depth} | {len(choices)} versions | selected {", ".join(selected)}', flush=True)
            except StaleJob:
                record('digit_restart', parent=parent, reason='tip_changed')
    finally:
        record('summary', mode='digits', strategy=strategy, distinct_hashes=attempts, completed_rounds=rounds,
               completed_suffix_stages=suffix_stages, accepted_blocks=accepted)
