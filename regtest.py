"""Build, mine, and submit template blocks to a Bitcoin Core regtest node."""
import argparse
from functools import lru_cache
import json
import subprocess
from pathlib import Path
from struct import pack
from time import perf_counter

from miner import (
    Header, HeaderStitcher, UINT32, coinbase_merkle_path, double_sha,
    stitch_merkle_root, target_from_bits,
)


def compact_size(value):
    if value < 253:
        return bytes([value])
    if value < 1 << 16:
        return b"\xfd" + pack("<H", value)
    if value < UINT32:
        return b"\xfe" + pack("<I", value)
    return b"\xff" + pack("<Q", value)


def coinbase(height, reward, payout_script=b"\x51", witness_commitment=None):
    if 1 <= height <= 16:
        height_script = bytes([0x50 + height])
    else:
        encoded = height.to_bytes((height.bit_length() + 8) // 8, "little")
        height_script = bytes([len(encoded)]) + encoded
    script_sig = height_script + b"\x00"

    # OP_TRUE is the default for tests that do not use a wallet.
    outputs = pack("<Q", reward) + compact_size(len(payout_script)) + payout_script
    if witness_commitment is not None:
        outputs += bytes(8) + compact_size(len(witness_commitment)) + witness_commitment
    return (
        pack("<I", 1) + b"\x01" + bytes(32) + b"\xff" * 4
        + bytes([len(script_sig)]) + script_sig + b"\xff" * 4
        + compact_size(1 + (witness_commitment is not None)) + outputs + bytes(4)
    )


class NoQualifyingNonce(ValueError):
    pass


def prepare_template(template, payout_script=b"\x51", hash_pair=double_sha):
    transactions = template["transactions"]
    txids = [bytes.fromhex(tx["txid"])[::-1] for tx in transactions]
    wtxids = [bytes.fromhex(tx["hash"])[::-1] for tx in transactions]
    reserved = bytes(32)
    commitment = None
    if transactions and "default_witness_commitment" in template:
        witness_path = coinbase_merkle_path(wtxids, hash_pair)
        witness_root = stitch_merkle_root(bytes(32), witness_path)
        commitment = bytes.fromhex("6a24aa21a9ed") + double_sha(witness_root + reserved)
        if commitment != bytes.fromhex(template["default_witness_commitment"]):
            raise ValueError("Witness commitment disagrees with Bitcoin Core's template")
    elif txids != wtxids:
        raise ValueError("Template includes witness transactions without a witness commitment")

    tx = coinbase(template["height"], template["coinbasevalue"], payout_script, commitment)
    path = coinbase_merkle_path(txids, hash_pair)
    root = stitch_merkle_root(double_sha(tx), path)
    if commitment is not None:
        # The coinbase txid above excludes the witness marker, flag, and stack.
        tx = tx[:4] + b"\x00\x01" + tx[4:-4] + b"\x01\x20" + reserved + tx[-4:]
    body = compact_size(1 + len(transactions)) + tx + b"".join(
        bytes.fromhex(transaction["data"]) for transaction in transactions
    )
    header = Header(
        template["version"] % UINT32,
        bytes.fromhex(template["previousblockhash"])[::-1],
        root,
        template["curtime"],
        int(template["bits"], 16),
    )
    target = target_from_bits(header.bits)
    if target != int(template["target"], 16):
        raise ValueError("Node template target differs from nBits")
    return header, body, target


def mine_prepared(prepared, budget, batch_size, first_nonce=0):
    header, body, target = prepared
    stitcher = HeaderStitcher(header)
    start = perf_counter()
    for offset in range(0, budget, batch_size):
        batch = [
            pack("<I", (first_nonce + nonce) % UINT32)
            for nonce in range(offset, min(offset + batch_size, budget))
        ]
        for attempt, encoded in enumerate(batch, offset + 1):
            digest = stitcher.hash_encoded(encoded)
            if int.from_bytes(digest, "little") <= target:
                block = header.prefix() + encoded + body
                return block, digest[::-1].hex(), attempt, perf_counter() - start
    raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} attempts")


def bitcoin_cli(executable, datadir, rpc_port=None):
    command = [executable, "-regtest"]
    if datadir is not None:
        command.append(f"-datadir={datadir}")
    if rpc_port is not None:
        command.append(f"-rpcport={rpc_port}")

    def call(method, *args, stdin=None):
        invocation = [*command, method, *args]
        if stdin is not None:
            invocation = [*command, "-stdin", method, *args]
        result = subprocess.run(invocation, input=stdin, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise ValueError(result.stderr.strip() or f"{method} failed")
        return result.stdout.strip()

    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="path to Bitcoin Core's bitcoin-cli")
    parser.add_argument("--datadir", type=Path, help="Bitcoin Core data directory")
    parser.add_argument("--blocks", type=int, default=3)
    parser.add_argument("--attempts", type=int, default=10_000, help="maximum hashes per block")
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--payout-address", help="Bitcoin Core regtest address for block rewards")
    parser.add_argument("--compare-starts", action="store_true",
                        help="compare zero with the previous block's nonce on each regtest template")
    args = parser.parse_args()
    if args.blocks < 1 or args.batch_size < 1 or not 1 <= args.attempts <= UINT32:
        parser.error("blocks and batch size must be positive and attempts must be between 1 and 2^32")

    call = bitcoin_cli(args.bitcoin_cli, args.datadir)
    try:
        if json.loads(call("getblockchaininfo"))["chain"] != "regtest":
            raise ValueError("The connected node must be on regtest")
        payout_script = b"\x51"
        if args.payout_address is not None:
            address = json.loads(call("validateaddress", args.payout_address))
            if not address["isvalid"]:
                raise ValueError("Bitcoin Core rejected the payout address for regtest")
            payout_script = bytes.fromhex(address["scriptPubKey"])
            print(f"Regtest payout address: {address['address']}", flush=True)
        wins = {"Zero": 0, "Previous": 0, "Tie": 0, "Neither": 0}
        hash_pair = lru_cache(maxsize=16_384)(double_sha)
        for _ in range(args.blocks):
            template = json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))
            before = hash_pair.cache_info().hits
            prepared = prepare_template(template, payout_script, hash_pair)
            reused = hash_pair.cache_info().hits - before
            if args.compare_starts:
                parent = json.loads(call("getblockheader", template["previousblockhash"]))
                candidates = []
                for first_nonce in (0, parent["nonce"]):
                    try:
                        candidates.append(mine_prepared(
                            prepared, args.attempts, args.batch_size, first_nonce
                        ))
                    except NoQualifyingNonce:
                        candidates.append(None)
                counts = [item[2] if item else args.attempts + 1 for item in candidates]
                if counts[0] == counts[1]:
                    winner = "Tie" if candidates[0] else "Neither"
                else:
                    winner = "Zero" if counts[0] < counts[1] else "Previous"
                wins[winner] += 1
                values = [str(item[2]) if item else "no hit" for item in candidates]
                print(f"Height {template['height']} attempts: zero={values[0]}, "
                      f"parent nonce={values[1]} ({winner})")
                candidate = candidates[0] or candidates[1]
                if candidate is None:
                    break
            else:
                candidate = mine_prepared(prepared, args.attempts, args.batch_size)
            block, block_id, attempts, seconds = candidate
            response = call("submitblock", stdin=block.hex() + "\n")
            if response and response != "null":
                raise ValueError(f"Bitcoin Core rejected block {block_id}: {response}")
            if call("getblockhash", str(template["height"])) != block_id:
                raise ValueError(f"Block {block_id} was not confirmed at the expected height")
            print(f"Accepted height {template['height']}: {block_id} "
                  f"({attempts:,} hashes in {seconds:.4f} s)")
            if template["transactions"]:
                print(f"  Included {len(template['transactions']):,} template transactions | "
                      f"reused {reused:,} Merkle pair hashes")
        if args.compare_starts:
            print("Paired regtest results: " + ", ".join(f"{key}={value}" for key, value in wins.items()))
    except FileNotFoundError:
        parser.exit(1, "Bitcoin Core bitcoin-cli not found. Install it or pass --bitcoin-cli PATH.\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
