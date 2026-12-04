"""Bounded local storage for verified-format coinbase Merkle paths."""
from hashlib import sha256

from miner import coinbase_merkle_path, double_sha


class MerklePathCache:
    def __init__(self, connection):
        self.connection = connection
        self.hits = 0
        self.misses = 0
        with connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS merkle_paths_v1 ("
                "list_id BLOB PRIMARY KEY, path BLOB NOT NULL, checksum BLOB NOT NULL)"
            )

    def path(self, txids, hash_pair=double_sha):
        if not txids:
            return ()
        if any(len(txid) != 32 for txid in txids):
            raise ValueError("Merkle path requires 32-byte transaction IDs")
        key = sha256(b"".join(txids)).digest()
        row = self.connection.execute(
            "SELECT path, checksum FROM merkle_paths_v1 WHERE list_id = ?", (key,)
        ).fetchone()
        if row is not None:
            path, checksum = row
            if len(path) == 32 * len(txids).bit_length() and sha256(key + path).digest() == checksum:
                self.hits += 1
                return tuple(path[offset:offset + 32] for offset in range(0, len(path), 32))
        self.misses += 1
        siblings = coinbase_merkle_path(txids, hash_pair)
        path = b"".join(siblings)
        with self.connection:
            self.connection.execute(
                "INSERT OR REPLACE INTO merkle_paths_v1 VALUES (?, ?, ?)",
                (key, path, sha256(key + path).digest()),
            )
            self.connection.execute(
                "DELETE FROM merkle_paths_v1 WHERE rowid IN ("
                "SELECT rowid FROM merkle_paths_v1 ORDER BY rowid DESC LIMIT -1 OFFSET 512)"
            )
        return siblings
