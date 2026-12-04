from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from src.models import AuditRecord, AuditVerdict, QuarantinedEvent

GENESIS_HASH = "0" * 64


class TamperEvidentAuditLedger:
    """
    Append-only, thread-safe SQLite audit ledger secured by a SHA-256 cryptographic hash chain.
    Guarantees Invariant 3 (persistent fail-closed quarantine) and Invariant 4 (tamper detection).
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._chain_index, self._last_hash = self._load_chain_tip()

    def _init_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_chain (
                    chain_index INTEGER PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    sequence_num INTEGER NOT NULL,
                    policy_version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    composite_risk_score REAL NOT NULL,
                    verdict_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    UNIQUE(call_id, event_id)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine_events (
                    quarantine_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error_reason TEXT NOT NULL,
                    raw_payload_json TEXT NOT NULL
                );
                """
            )

    def _load_chain_tip(self) -> tuple[int, str]:
        row = self._conn.execute(
            "SELECT chain_index, record_hash FROM audit_chain ORDER BY chain_index DESC LIMIT 1;"
        ).fetchone()
        if row is None:
            return 0, GENESIS_HASH
        return int(row["chain_index"]), str(row["record_hash"])

    def append_verdict(self, verdict: AuditVerdict) -> AuditRecord:
        """
        Atomically appends a verified AuditVerdict to the cryptographic hash chain.
        """
        canonical_json = verdict.canonical_payload()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                next_index = self._chain_index + 1
                prev_hash = self._last_hash
                record_hash = AuditRecord.compute_hash(next_index, prev_hash, canonical_json)

                self._conn.execute(
                    """
                    INSERT INTO audit_chain (
                        chain_index, call_id, event_id, sequence_num,
                        policy_version, status, composite_risk_score,
                        verdict_json, prev_hash, record_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        next_index,
                        verdict.call_id,
                        verdict.event_id,
                        verdict.sequence_num,
                        verdict.policy_version,
                        verdict.status.value,
                        verdict.composite_risk_score,
                        canonical_json,
                        prev_hash,
                        record_hash,
                    ),
                )
                self._conn.execute("COMMIT;")
                self._chain_index = next_index
                self._last_hash = record_hash
                return AuditRecord(
                    chain_index=next_index,
                    verdict=verdict,
                    prev_hash=prev_hash,
                    record_hash=record_hash,
                )
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def append_verdicts_batch(self, verdicts: list[AuditVerdict]) -> list[AuditRecord]:
        """
        High-throughput batch transactional append preserving strict sequential hash linkage.
        """
        if not verdicts:
            return []
        records: list[AuditRecord] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                curr_index = self._chain_index
                curr_prev_hash = self._last_hash
                rows_to_insert = []

                for verdict in verdicts:
                    curr_index += 1
                    canonical_json = verdict.canonical_payload()
                    rec_hash = AuditRecord.compute_hash(curr_index, curr_prev_hash, canonical_json)
                    rows_to_insert.append(
                        (
                            curr_index,
                            verdict.call_id,
                            verdict.event_id,
                            verdict.sequence_num,
                            verdict.policy_version,
                            verdict.status.value,
                            verdict.composite_risk_score,
                            canonical_json,
                            curr_prev_hash,
                            rec_hash,
                        )
                    )
                    records.append(
                        AuditRecord(
                            chain_index=curr_index,
                            verdict=verdict,
                            prev_hash=curr_prev_hash,
                            record_hash=rec_hash,
                        )
                    )
                    curr_prev_hash = rec_hash

                self._conn.executemany(
                    """
                    INSERT INTO audit_chain (
                        chain_index, call_id, event_id, sequence_num,
                        policy_version, status, composite_risk_score,
                        verdict_json, prev_hash, record_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    rows_to_insert,
                )
                self._conn.execute("COMMIT;")
                self._chain_index = curr_index
                self._last_hash = curr_prev_hash
                return records
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def append_quarantine(self, q_event: QuarantinedEvent) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO quarantine_events (
                        quarantine_id, received_at, status, error_reason, raw_payload_json
                    ) VALUES (?, ?, ?, ?, ?);
                    """,
                    (
                        q_event.quarantine_id,
                        q_event.received_at.isoformat(),
                        q_event.status.value,
                        q_event.error_reason,
                        json.dumps(q_event.raw_payload, default=str),
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def verify_integrity(self) -> tuple[bool, int, str]:
        """
        Walks the entire persisted SHA-256 chain from genesis to tip and verifies
        every link and payload digest.

        Returns:
            (is_valid, verified_count, diagnostic_message)
        """
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT chain_index, verdict_json, prev_hash, record_hash
                FROM audit_chain
                ORDER BY chain_index ASC;
                """
            ).fetchall()

        expected_index = 1
        expected_prev_hash = GENESIS_HASH

        for row in rows:
            idx = int(row["chain_index"])
            verdict_json = str(row["verdict_json"])
            prev_hash = str(row["prev_hash"])
            stored_hash = str(row["record_hash"])

            if idx != expected_index:
                return False, expected_index - 1, f"Chain gap or deletion at index {expected_index} (found {idx})."
            if prev_hash != expected_prev_hash:
                return False, idx - 1, f"Broken prev_hash link at chain_index={idx}."

            recomputed_hash = AuditRecord.compute_hash(idx, prev_hash, verdict_json)
            if recomputed_hash != stored_hash:
                return False, idx - 1, f"Tampered payload detected at chain_index={idx}: hash mismatch."

            expected_index += 1
            expected_prev_hash = stored_hash

        return True, len(rows), f"All {len(rows)} audit records verified intact."

    def count_records(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM audit_chain;").fetchone()
        return int(row["c"]) if row else 0

    def count_quarantined(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM quarantine_events;").fetchone()
        return int(row["c"]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()