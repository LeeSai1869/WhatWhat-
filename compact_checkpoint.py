"""Single-miner checkpoints for a contiguous nonce search."""
from contextlib import closing, contextmanager
import fcntl
import sqlite3
from time import time

CHECKPOINT_WAVES = 32


class CompactCheckpoint:
    def __init__(self, connection):
        self.connection = connection
        self.writes = 0
        with connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS compact_nonce_v1 ("
                "prefix BLOB PRIMARY KEY, next_nonce INTEGER NOT NULL, "
                "winner INTEGER, saved_at REAL NOT NULL)"
            )

    def load(self, prefix):
        row = self.connection.execute(
            "SELECT next_nonce, winner FROM compact_nonce_v1 WHERE prefix = ?", (prefix,)
        ).fetchone()
        return row if row is not None else (0, None)

    def save(self, prefix, next_nonce, winner=None):
        with self.connection:
            self.connection.execute(
                "INSERT INTO compact_nonce_v1 VALUES (?, ?, ?, ?) "
                "ON CONFLICT(prefix) DO UPDATE SET "
                "next_nonce = max(next_nonce, excluded.next_nonce), "
                "winner = coalesce(winner, excluded.winner), saved_at = excluded.saved_at",
                (prefix, next_nonce, winner, time()),
            )
        self.writes += 1

    def total_completed(self):
        return self.connection.execute(
            "SELECT coalesce(sum(next_nonce), 0) FROM compact_nonce_v1"
        ).fetchone()[0]


@contextmanager
def open_checkpoint(path):
    path = path.resolve()
    with path.with_name(path.name + ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError(f"Another miner already holds the compact checkpoint: {path}") from error
        with closing(sqlite3.connect(path)) as connection:
            yield CompactCheckpoint(connection)
