"""Audit accepted regtest blocks and record their ordered transaction commitments."""
import argparse
from collections import Counter
import json
from pathlib import Path
from struct import pack
import subprocess

from miner import Header, UINT32, coinbase_merkle_path, double_sha, stitch_merkle_root
from regtest import bitcoin_cli


def record_block(block):
    ids = tuple(bytes.fromhex(txid)[::-1] for txid in block["tx"])
    if not ids or any(len(txid) != 32 for txid in ids):
        raise ValueError(f"Malformed transaction list at height {block['height']}")
    root = stitch_merkle_root(ids[0], coinbase_merkle_path(ids[1:]))
    if root[::-1].hex() != block["merkleroot"]:
        raise ValueError(f"Merkle root mismatch at height {block['height']}")
    parent = block.get("previousblockhash", "00" * 32)
    header = Header(block["version"] % UINT32, bytes.fromhex(parent)[::-1],
                    root, block["time"], int(block["bits"], 16))
    encoded = header.prefix() + pack("<I", block["nonce"])
    if double_sha(encoded)[::-1].hex() != block["hash"]:
        raise ValueError(f"Header hash mismatch at height {block['height']}")
    return {
        "height": block["height"],
        "block": block["hash"],
        "parent": parent,
        "body_id": double_sha(b"".join(ids)).hex(),
        "merkle_root": block["merkleroot"],
        "txids": block["tx"],
        "header": encoded.hex(),
        "version": header.version,
        "timestamp": header.timestamp,
        "nBits": block["bits"],
        "nonce": block["nonce"],
    }


def audit(call, first, last):
    if json.loads(call("getblockchaininfo"))["chain"] != "regtest":
        raise ValueError("This audit expects a Bitcoin Core regtest node")
    records = []
    for height in range(first, last + 1):
        block_id = call("getblockhash", str(height))
        record = record_block(json.loads(call("getblock", block_id)))
        if record["height"] != height or (records and record["parent"] != records[-1]["block"]):
            raise ValueError("The active chain changed during the audit; rerun the range")
        records.append(record)
    if call("getblockhash", str(last)) != records[-1]["block"]:
        raise ValueError("The active chain changed during the audit; rerun the range")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, required=True)
    parser.add_argument("--end", type=int, required=True)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--datadir", type=Path)
    parser.add_argument("--rpc-port", type=int)
    parser.add_argument("--output", type=Path, help="new JSON Lines file for verified commitments")
    args = parser.parse_args()
    if not 0 <= args.start <= args.end:
        parser.error("heights must be nonnegative and start must be at or below end")
    try:
        call = bitcoin_cli(args.bitcoin_cli, args.datadir, args.rpc_port)
        records = audit(call, args.start, args.end)
        if args.output is not None:
            with args.output.open("x") as output:
                for record in records:
                    output.write(json.dumps(record) + "\n")
        print(f"Verified ordered transaction IDs, Merkle roots, and headers for {len(records):,} blocks")
        for key in ("version", "timestamp", "nBits", "nonce", "merkle_root", "body_id", "header"):
            values = Counter(record[key] for record in records)
            print(f"{key}: {len(values):,} distinct | {len(records) - len(values):,} repeated occurrences")
        if args.output is not None:
            print(f"Saved verified records to {args.output}")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
