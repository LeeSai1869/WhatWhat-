"""Rank every eligible full version, then finish nonce ranges in ranked order."""
from dataclasses import replace
from itertools import chain
from secrets import SystemRandom, randbits
from struct import pack
from time import monotonic, time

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


def sweep_branches(versions, sweep, report, finish_group=None):
    """Rank representatives and exhaust selected descendants before siblings."""
    quotas = {2: 12, 3: 3}

    def visit(depth, candidates):
        if depth == 5:
            if finish_group is not None:
                finish_group(candidates)
                return
            for version in candidates:
                sweep(version)
            return

        branches = {}
        shift = (8 - depth) * 4
        for version in candidates:
            branches.setdefault(version >> shift, []).append(version)
        pending = {family: [prefix for prefix in branches
                            if prefix >> (4 * (depth - 1)) == family]
                   for family in quotas}
        while any(pending.values()):
            selected = []
            for family, quota in quotas.items():
                group = pending[family][:quota]
                del pending[family][:quota]
                scores = {prefix: sweep(branches[prefix][0]) for prefix in group}
                selected.extend(sorted(group, key=lambda prefix: (*scores[prefix], prefix)))
            report(depth, selected)
            visit(depth + 1, [version for prefix in selected for version in branches[prefix]])

    visit(2, [version for version in versions if version >> 28 in quotas])


class SearchDeadline(Exception):
    pass


def run_version_pass(call, metal, payout_script, seconds, record, *,
                     first_nonces=DEFAULT_FIRST_NONCES, branch_search=False, prefix_2000=False, repeat_2000=False,
                     hybrid=False, rotate_tips=False):
    started = monotonic()
    deadline = started + seconds if seconds else float('inf')
    if not FIRST_BATCHES <= first_nonces <= DEFAULT_FIRST_NONCES or first_nonces % FIRST_BATCHES:
        raise ValueError("First-pass nonces must be a multiple of 5 between 5 and 5,000,000")
    first_batch_size = first_nonces // FIRST_BATCHES
    attempts = accepted = first_passes = finished = 0
    pair_totals = {'pairs': 0, 'selected_hit_batches': 0, 'control_hit_batches': 0,
                   'selected_lower': 0, 'control_lower': 0}
    strategy = ('tip-rotation' if rotate_tips else 'hybrid' if hybrid else 'prefix-2000' if prefix_2000 else
                'ranked-branches' if branch_search else 'version-pass')
    assignments = {}
    rotation = []
    random = SystemRandom()
    metal.verify_measurement()
    try:
        while monotonic() < deadline:
            job_started = monotonic()
            template = read_template(call)
            parent = template['previousblockhash']
            policy = None
            if rotate_tips:
                if parent not in assignments:
                    if not rotation:
                        rotation = ['baseline', 'timestamp', 'timestamp-root']
                        random.shuffle(rotation)
                    assignments[parent] = rotation.pop()
                policy = assignments[parent]
                print(f"Tip {template['height']} | {policy}", flush=True)
                record('rotation_tip', parent=parent, height=template['height'], policy=policy)
            job_attempts, job_accepted, job_finished = attempts, accepted, finished
            hit_batches = leaf_groups = 0
            refresh_seconds = 0.0
            outcome = 'interrupted'
            extra_nonce = randbits(32)
            header, body, target = prepare_template(template, payout_script, extra_nonce=extra_nonce)
            check = tip_guard(call, parent)
            protected = int(template.get('vbrequired', 0))
            versions = version_combinations([header.version & 0xffffffff], VERSION_MASK & ~protected)
            if prefix_2000:
                versions = [version for version in versions if version >> 16 == 0x2000]
                if not versions:
                    raise ValueError('Template has no eligible versions starting with 2000')
            # Interleave the two families when both are available.
            if versions[0] >> 28 != versions[-1] >> 28:
                middle = len(versions) // 2
                versions = [v for pair in zip(versions[:middle], versions[middle:]) for v in pair]
            record('version_job', parent=parent, height=template['height'],
                   merkle_root=header.root[::-1].hex(), timestamp=header.timestamp,
                   bits=f'{header.bits:08x}', versions=len(versions),
                   strategy=strategy,
                   nonces_per_version=UINT32 if branch_search or prefix_2000 else first_nonces, diagnostic_zero_bits=20)
            scores = []

            def measure(version, start, size, batches):
                nonlocal attempts, accepted, hit_batches
                if monotonic() >= deadline:
                    raise SearchDeadline
                check(0)
                prefix = replace(header, version=version).prefix()
                results = metal.measure(prefix, start, size, batches)
                attempts += size * batches
                score, nonce, _ = min(results)
                if rotate_tips:
                    hit_batches += sum(row[0] < (1 << 221) for row in results)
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
                    record('accepted', parent=parent, height=template['height'], hash=f'{score:064x}')
                    print(f"BLOCK ACCEPTED | height {template['height']} | {score:064x}", flush=True)
                    raise StaleJob(0)
                return results

            completed = {}
            low_batches = {}

            def full_sweep(version, start=0):
                nonlocal finished
                if version in completed:
                    return completed[version]
                hits = 0
                low_batches[version] = 0
                minimum = 1 << 256
                while start < UINT32:
                    size = min(BATCH_SIZE, UINT32 - start)
                    batches = min(FIRST_BATCHES, (UINT32 - start) // size)
                    results = measure(version, start, size, batches)
                    hits += sum(row[2] for row in results)
                    if hybrid:
                        low_batches[version] += sum(row[0] < (1 << 221) for row in results)
                    minimum = min(minimum, *(row[0] for row in results))
                    start += size * batches
                finished += 1
                completed[version] = (-hits, minimum)
                record('version_complete', parent=parent, timestamp=header.timestamp,
                       version=f'{version:08x}', nonces=UINT32)
                print(f'Full nonce range complete | {version:08x}', flush=True)
                return completed[version]

            last_timestamp = header.timestamp

            def finish_ranked_group(candidates):
                nonlocal header, body, completed, last_timestamp, extra_nonce
                nonlocal refresh_seconds, leaf_groups
                leaf_groups += 1
                if policy == 'baseline':
                    for version in candidates:
                        full_sweep(version)
                    return
                check(0, force=True)
                refresh_started = monotonic()
                timestamp = max(last_timestamp + 1, int(time()))
                original = header, body, completed
                if policy == 'timestamp-root':
                    extra_nonce = (extra_nonce + 1) % UINT32
                    header, body, _ = prepare_template(
                        dict(template, curtime=timestamp), payout_script, extra_nonce=extra_nonce)
                else:
                    header = replace(header, timestamp=timestamp)
                last_timestamp = timestamp
                completed = {}
                refresh_seconds += monotonic() - refresh_started
                record('rotation_refresh', parent=parent, policy=policy, timestamp=timestamp,
                       merkle_root=header.root[::-1].hex())
                try:
                    for version in candidates:
                        full_sweep(version)
                finally:
                    header, body, completed = original

            def report_branches(depth, selected):
                prefixes = [f'{prefix:0{depth}x}' for prefix in selected]
                record('version_branch_group', parent=parent, timestamp=header.timestamp,
                       depth=depth, selected=prefixes)
                print(f'Digit {depth} | selected {", ".join(prefixes)}', flush=True)

            try:
                if hybrid:
                    representatives = {}
                    for version in sorted(versions):
                        if version >> 28 == 2:
                            representatives.setdefault(version >> 24, version)
                    choices = list(representatives.values())
                    if len(choices) < 2:
                        raise ValueError('Hybrid requires two eligible second digits under prefix 2')
                    control_choices = choices[:2]
                    minimums = {}
                    for version in choices:
                        minimums[version] = min(measure(version, 0, first_batch_size, FIRST_BATCHES))[0]
                    selected = min(choices, key=lambda version: (minimums[version], version))
                    control = next(version for version in control_choices if version != selected)
                    first_passes += 1
                    record('hybrid_selection', parent=parent, nonces_per_version=first_nonces,
                           selected=f'{selected:08x}', control=f'{control:08x}',
                           probe_minima={f'{version:08x}': f'{value:064x}'
                                         for version, value in minimums.items()})
                    print(f'Hybrid | selected {selected:08x} | control {control:08x}', flush=True)
                    pair = 0
                    while monotonic() < deadline:
                        check(0, force=True)
                        extra_nonce = (extra_nonce + 1) % UINT32
                        updated = dict(template, curtime=max(int(time()), template['curtime'],
                                                            template.get('mintime', 0)))
                        header, body, target = prepare_template(
                            updated, payout_script, extra_nonce=extra_nonce)
                        completed.clear()
                        pair += 1
                        order = (selected, control) if pair % 2 else (control, selected)
                        for version in order:
                            full_sweep(version)
                        selected_minimum = completed[selected][1]
                        control_minimum = completed[control][1]
                        pair_totals['pairs'] += 1
                        pair_totals['selected_hit_batches'] += low_batches[selected]
                        pair_totals['control_hit_batches'] += low_batches[control]
                        pair_totals['selected_lower'] += selected_minimum < control_minimum
                        pair_totals['control_lower'] += control_minimum < selected_minimum
                        record('hybrid_pair', parent=parent, pair=pair,
                               merkle_root=header.root[::-1].hex(), timestamp=header.timestamp,
                               nonces_per_version=UINT32, selected=f'{selected:08x}',
                               control=f'{control:08x}', selected_best_ratio=selected_minimum / target,
                               control_best_ratio=control_minimum / target,
                               selected_hit_batches=low_batches[selected],
                               control_hit_batches=low_batches[control])
                    return
                if prefix_2000:
                    minimum_time = template['mintime']
                    median_time_past = minimum_time - 1
                    for version in versions:
                        clock_time = int(time())
                        timestamp = max(clock_time, minimum_time)
                        header = replace(header, timestamp=timestamp)
                        offset = timestamp - median_time_past
                        record('version_sweep_start', parent=parent, version=f'{version:08x}',
                               timestamp=timestamp, clock_time=clock_time,
                               median_time_past=median_time_past, seconds_above_mtp=offset,
                               seconds_from_55_minutes=offset - 55 * 60)
                        print(f'2000 sweep | {version:08x} | timestamp {timestamp} | '
                              f'MTP +{offset}s', flush=True)
                        full_sweep(version)
                    check(0, force=True)
                    record('version_prefix_complete', parent=parent, last_timestamp=header.timestamp,
                           prefix='2000', versions=len(completed))
                    print(f'Prefix 2000 complete | {len(completed)} full version sweeps', flush=True)
                    if repeat_2000:
                        continue
                    return
                if branch_search:
                    if not any(version >> 28 in (2, 3) for version in versions):
                        raise ValueError('Template has no eligible versions starting with 2 or 3')
                    sweep_branches(versions, full_sweep, report_branches,
                                   finish_ranked_group if rotate_tips else None)
                    outcome = 'complete'
                    record('version_branches_complete', parent=parent, timestamp=header.timestamp,
                           versions=len(completed))
                    continue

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
                        full_sweep(version, start=first_nonces)
            except SearchDeadline:
                outcome = 'deadline'
                return
            except StaleJob:
                outcome = 'accepted' if accepted > job_accepted else 'tip_changed'
                record('version_restart', parent=parent)
            finally:
                if rotate_tips:
                    record('rotation_result', parent=parent, policy=policy, outcome=outcome,
                           distinct_hashes=attempts - job_attempts, accepted_blocks=accepted - job_accepted,
                           full_sweeps=finished - job_finished, leaf_groups=leaf_groups,
                           hit_batches_35=hit_batches, refresh_seconds=refresh_seconds,
                           elapsed_seconds=monotonic() - job_started)
    finally:
        record('summary', mode=strategy.replace('-', '_'), distinct_hashes=attempts, accepted_blocks=accepted,
               completed_first_passes=first_passes, completed_finalists=finished,
               elapsed_seconds=monotonic() - started, **(pair_totals if hybrid else {}))
