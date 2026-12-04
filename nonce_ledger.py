"""Durable nonce leases and completion records for exact header prefixes."""
from dataclasses import dataclass
from time import time
from uuid import uuid4


@dataclass(frozen=True)
class Lease:
    start: int
    stop: int
    token: str


class NonceLedger:
    def __init__(self, connection, clock=time):
        self.connection = connection
        self.clock = clock
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS nonce_ranges_v1 (
                prefix BLOB NOT NULL, start INTEGER NOT NULL, stop INTEGER NOT NULL,
                token TEXT, expires REAL, PRIMARY KEY (prefix, start)
            );
            CREATE TABLE IF NOT EXISTS nonce_winners_v1 (
                prefix BLOB PRIMARY KEY, nonce INTEGER NOT NULL
            );
        """)

    def winner(self, prefix, stop):
        row = self.connection.execute(
            "SELECT nonce FROM nonce_winners_v1 WHERE prefix = ? AND nonce < ?",
            (prefix, stop),
        ).fetchone()
        return row[0] if row is not None else None

    def completed(self, prefix, stop):
        return self.connection.execute(
            "SELECT coalesce(sum(min(stop, ?) - start), 0) FROM nonce_ranges_v1 "
            "WHERE prefix = ? AND start < ? AND token IS NULL",
            (stop, prefix, stop),
        ).fetchone()[0]

    def total_completed(self):
        return self.connection.execute(
            "SELECT coalesce(sum(stop - start), 0) FROM nonce_ranges_v1 WHERE token IS NULL"
        ).fetchone()[0]

    def claim(self, prefix, limit, batch_size, workers):
        leases = []
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            now = self.clock()
            self.connection.execute(
                "DELETE FROM nonce_ranges_v1 WHERE prefix = ? AND expires <= ?",
                (prefix, now),
            )
            occupied = self.connection.execute(
                "SELECT start, stop, token FROM nonce_ranges_v1 "
                "WHERE prefix = ? AND start < ? ORDER BY start",
                (prefix, limit),
            ).fetchall()
            cursor = 0
            for start, stop, _ in [*occupied, (limit, limit, None)]:
                while cursor < start and len(leases) < workers:
                    end = min(start, cursor + batch_size)
                    lease = Lease(cursor, end, uuid4().hex)
                    leases.append(lease)
                    self.connection.execute(
                        "INSERT INTO nonce_ranges_v1 VALUES (?, ?, ?, ?, ?)",
                        (prefix, cursor, end, lease.token, now + 60),
                    )
                    cursor = end
                if len(leases) == workers:
                    break
                cursor = max(cursor, stop)

        return leases, any(token is not None for _, _, token in occupied)

    def finish(self, prefix, results):
        """Commit only tested prefixes of leases that are still owned."""
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            now = self.clock()
            for lease, attempts, hit in results:
                if not 0 < attempts <= lease.stop - lease.start:
                    raise ValueError("Completion is outside its assigned nonce range")
                if hit is not None and not lease.start <= hit < lease.start + attempts:
                    raise ValueError("Winning nonce is outside the completed work")
                removed = self.connection.execute(
                    "DELETE FROM nonce_ranges_v1 WHERE prefix = ? AND start = ? AND token = ? "
                    "AND expires > ?",
                    (prefix, lease.start, lease.token, now),
                )
                if removed.rowcount == 0:
                    continue
                start, stop = lease.start, lease.start + attempts
                touching = self.connection.execute(
                    "SELECT min(start), max(stop) FROM nonce_ranges_v1 "
                    "WHERE prefix = ? AND token IS NULL AND start <= ? AND stop >= ?",
                    (prefix, stop, start),
                ).fetchone()
                if touching[0] is not None:
                    self.connection.execute(
                        "DELETE FROM nonce_ranges_v1 WHERE prefix = ? AND token IS NULL "
                        "AND start <= ? AND stop >= ?", (prefix, stop, start)
                    )
                    start, stop = min(start, touching[0]), max(stop, touching[1])
                self.connection.execute(
                    "INSERT INTO nonce_ranges_v1 VALUES (?, ?, ?, NULL, NULL)",
                    (prefix, start, stop),
                )
                if hit is not None:
                    self.connection.execute(
                        "INSERT INTO nonce_winners_v1 VALUES (?, ?) "
                        "ON CONFLICT(prefix) DO UPDATE SET nonce = min(nonce, excluded.nonce)",
                        (prefix, hit),
                    )
