"""Bounded search around a record using four mutable header fields."""
from collections import Counter
from itertools import combinations, product
from struct import pack

from miner import UINT32, double_sha

FIELDS = ("version", "timestamp", "merkle_root", "nonce")


def search(anchor, anchor_hash, domain, evaluate, budget, phase_size=64):
    """Return the best candidate, number tested and the phase history."""
    current, best = anchor, anchor_hash
    seen = {anchor}
    overlaps = Counter()
    phases = []
    fixed_sets = [(index,) for index in range(len(FIELDS))]
    while len(seen) - 1 < budget and fixed_sets:
        fixed = fixed_sets.pop(0)
        tested = 0
        stopped = False
        record = None
        candidate_low = None
        for candidate in domain(current, fixed):
            if candidate in seen:
                continue
            value = evaluate(candidate)
            if value is None:
                stopped = True
                break
            seen.add(candidate)
            candidate_low = value if candidate_low is None else min(candidate_low, value)
            tested += 1
            if value < best:
                same = [i for i, (old, new) in enumerate(zip(current, candidate)) if old == new]
                overlaps.update(combinations(same, 2))
                current, best = candidate, value
                record = dict(zip(FIELDS, (current[0], current[1], current[2][::-1].hex(), current[3])))
                record["shared"] = [FIELDS[i] for i in same]
                pairs = sorted(combinations(same, 2), key=lambda pair: -overlaps[pair])
                fixed_sets = pairs + [(index,) for index in range(len(FIELDS))]
                break
            if tested == phase_size or len(seen) - 1 >= budget:
                break
        phases.append({"held": [FIELDS[i] for i in fixed], "hashes": tested,
                       "minimum": None if candidate_low is None else f"{candidate_low:064x}"})
        if record is not None:
            phases[-1]["record"] = record
        if stopped:
            break
    return current, best, len(seen) - 1, phases


def candidates(values, anchor, fixed, rng, excluded_prefix):
    """Sample combinations lazily, including a bounded grid with a fixed nonce."""
    choices = [[anchor[i]] if i in fixed else list(values[i]) for i in range(3)]
    prefixes = [entry for entry in product(*choices) if entry != excluded_prefix]
    rng.shuffle(prefixes)
    if 3 in fixed:
        for prefix in prefixes:
            yield (*prefix, anchor[3])
        return
    for _ in range(8):
        for prefix in prefixes:
            yield (*prefix, rng.randrange(UINT32))


def hash_candidate(header, nonce):
    return int.from_bytes(double_sha(header.prefix() + pack("<I", nonce)), "little")
