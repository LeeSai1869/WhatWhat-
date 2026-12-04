"""Build, mine, and submit coinbase-only blocks to a Bitcoin Core regtest node."""
import argparse
import json
import subprocess
from pathlib import Path
from struct import pack
from time import perf_counter

from miner import Header, HeaderStitcher, UINT32, double_sha, target_from_bits


def coinbase(height, reward, payout_script=b"\x51"):
    if 1 <= height <= 16:
        height_script = bytes([0x50 + height])
    else:
        encoded = height.to_bytes((height.bit_length() + 8) // 8, "little")
        height_script = bytes([len(encoded)]) + encoded
    script_sig = height_script + b"\x00"

    # OP_TRUE is the default for tests that do not use a wallet.
    return (
        pack("<I", 1) + b"\x01" + bytes(32) + b"\xff" * 4
        + bytes([len(script_sig)]) + script_sig + b"\xff" * 4
        + b"\x01" + pack("<Q", reward) + bytes([len(payout_script)]) + payout_script + bytes(4)
    )


class NoQualifyingNonce(ValueError):
    pass


def mine_template(template, budget, batch_size, payout_script=b"\x51", first_nonce=0):
    # This transaction writer builds a coinbase-only block. Leave the template's
    # fee accounting and witness commitments to a future transaction writer.
    if template["transactions"]:
        raise ValueError("Use a regtest node with an empty mempool for this coinbase-only test")
    tx = coinbase(template["height"], template["coinbasevalue"], payout_script)
    header = Header(
        template["version"] % UINT32,
        bytes.fromhex(template["previousblockhash"])[::-1],
        double_sha(tx),
        template["curtime"],
        int(template["bits"], 16),
    )
    target = target_from_bits(header.bits)
    if target != int(template["target"], 16):
        raise ValueError("Node template target differs from nBits")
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
                block = header.prefix() + encoded + b"\x01" + tx
                return block, digest[::-1].hex(), attempt, perf_counter() - start
    raise NoQualifyingNonce(f"No qualifying nonce in {budget:,} attempts")


def bitcoin_cli(executable, datadir, rpc_port=None):
    command = [executable, "-regtest"]
    if datadir is not None:
        command.append(f"-datadir={datadir}")
    if rpc_port is not None:
        command.append(f"-rpcport={rpc_port}")

    def call(method, *args):
        result = subprocess.run([*command, method, *args], capture_output=True, text=True, timeout=30)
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
        for _ in range(args.blocks):
            template = json.loads(call("getblocktemplate", '{"rules":["segwit"]}'))
            if args.compare_starts:
                parent = json.loads(call("getblockheader", template["previousblockhash"]))
                candidates = []
                for first_nonce in (0, parent["nonce"]):
                    try:
                        candidates.append(mine_template(
                            template, args.attempts, args.batch_size, payout_script, first_nonce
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
                candidate = mine_template(template, args.attempts, args.batch_size, payout_script)
            block, block_id, attempts, seconds = candidate
            response = call("submitblock", block.hex())
            if response and response != "null":
                raise ValueError(f"Bitcoin Core rejected block {block_id}: {response}")
            if call("getblockhash", str(template["height"])) != block_id:
                raise ValueError(f"Block {block_id} was not confirmed at the expected height")
            print(f"Accepted height {template['height']}: {block_id} "
                  f"({attempts:,} hashes in {seconds:.4f} s)")
        if args.compare_starts:
            print("Paired regtest results: " + ", ".join(f"{key}={value}" for key, value in wins.items()))
    except FileNotFoundError:
        parser.exit(1, "Bitcoin Core bitcoin-cli not found. Install it or pass --bitcoin-cli PATH.\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
