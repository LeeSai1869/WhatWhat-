"""Audit completed digit rounds and exhaustive suffix coverage from a live log."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    rounds = Counter()
    verified = completed = plans = 0
    planned = set()
    swept = set()
    with args.log.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.endswith("\n"):
                break
            row = json.loads(line)
            event = row["event"]
            if event == "digit_round":
                rounds[row["depth"]] += 1
            elif event == "suffix_plan":
                plans += 1
                planned.update((row["parent"], row["merkle_root"], row["timestamp"], v)
                               for v in row["versions"])
            elif event == "suffix_complete":
                completed += 1
            elif event == "digit_sweep":
                prefix = bytes.fromhex(row["prefix"])
                if row.get("best_hash"):
                    nonce = row["best_nonce"]
                    if not row["nonce_start"] <= nonce < row["nonce_stop_exclusive"]:
                        raise ValueError("Best nonce is outside its logged coverage")
                    digest = sha256(sha256(prefix + pack("<I", nonce)).digest()).digest()
                    if digest[::-1].hex() != row["best_hash"]:
                        raise ValueError("Recorded hash does not match its header and nonce")
                    verified += 1
                if row["depth"] == 5 and row["nonce_start"] == 0 and row["nonce_stop_exclusive"] == 1 << 32:
                    swept.add((prefix[4:36][::-1].hex(), prefix[36:68][::-1].hex(),
                               int.from_bytes(prefix[68:72], "little"),
                               f'{int.from_bytes(prefix[:4], "little"):08x}'))
    for digit in range(1, 5):
        print(f"Digit {digit} completed rounds: {rounds[digit]}")
    print(f"Exhaustive suffix stages: {plans} started, {completed} completed")
    print(f"Full suffix version sweeps: {len(planned & swept)}/{len(planned)}")
    print(f"Recorded hashes independently verified: {verified}")


if __name__ == "__main__":
    main()
