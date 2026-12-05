"""SQLite Persistence Layer for Sentinel (Stage 4)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from src.sentinel.models import (
    AuditDecision,
    AuditResponse,
    AuditStatus,
    Policy,
    TranscriptEvent,
)


class DuplicateIdempotencyError(Exception):
    """Raised when an idempotency key is reused with conflicting content."""

    def __init__(self, message: str):
        super().__init__(message)


class DatabaseManager:
    """Manages SQLite connection, schema initialization, and persistence operations."""

    def __init__(self, db_path: str | Path = "sentinel.db"):
        self.db_path = str(db_path)
        self._conn: sqlite3.Connection | None = None
        if self.db_path == ":memory:" or self.db_path.startswith("file:"):
            self._conn = sqlite3.connect(self.db_path, uri=True, timeout=30.0)
            self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        conn = self._get_connection()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_jobs (
                audit_id TEXT PRIMARY KEY,
                call_id TEXT UNIQUE NOT NULL,
                idempotency_hash TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                policy_snapshot TEXT NOT NULL,
                transcript_payload TEXT NOT NULL,
                status TEXT NOT NULL,
                decision TEXT,
                findings TEXT,
                warnings TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_jobs_status
            ON audit_jobs(status)
            """
        )
        conn.commit()
        if self._conn is None:
            conn.close()

    def create_audit_job(
        self,
        audit_id: str,
        call_id: str,
        idempotency_hash: str,
        policy_version: str,
        policy: Policy,
        events: list[TranscriptEvent],
    ) -> str:
        """Create a new audit job or return existing if idempotent.

        Raises:
            DuplicateIdempotencyError: If call_id exists with different content.
        """
        policy_snapshot = policy.model_dump_json()
        transcript_payload = json.dumps([e.model_dump(mode="json") for e in events])

        conn = self._get_connection()
        try:
            cursor = conn.execute(
                "SELECT audit_id, policy_snapshot, transcript_payload, idempotency_hash FROM audit_jobs WHERE call_id = ?",
                (call_id,),
            )
            existing = cursor.fetchone()

            if existing:
                if existing["idempotency_hash"] == idempotency_hash:
                    return existing["audit_id"]
                else:
                    msg = f"Idempotency conflict: call_id {call_id} already exists with different content."
                    raise DuplicateIdempotencyError(msg)

            conn.execute(
                """
                INSERT INTO audit_jobs (
                    audit_id, call_id, idempotency_hash, policy_version,
                    policy_snapshot, transcript_payload, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    call_id,
                    idempotency_hash,
                    policy_version,
                    policy_snapshot,
                    transcript_payload,
                    AuditStatus.PENDING.value,
                ),
            )
            conn.commit()
            return audit_id
        finally:
            if self._conn is None:
                conn.close()

    def get_audit_job(self, audit_id: str) -> dict[str, Any] | None:
        """Retrieve audit job details by audit_id."""
        conn = self._get_connection()
        try:
            cursor = conn.execute("SELECT * FROM audit_jobs WHERE audit_id = ?", (audit_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return dict(row)
        finally:
            if self._conn is None:
                conn.close()

    def claim_pending_job(self) -> dict[str, Any] | None:
        """Atomically claim a pending audit job for worker processing."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT * FROM audit_jobs
                WHERE status = ?
                LIMIT 1
                """,
                (AuditStatus.PENDING.value,),
            )
            row = cursor.fetchone()
            if not row:
                return None

            audit_id = row["audit_id"]
            conn.execute(
                """
                UPDATE audit_jobs
                SET status = ?, attempts = attempts + 1, updated_at = CURRENT_TIMESTAMP
                WHERE audit_id = ? AND status = ?
                """,
                (
                    AuditStatus.IN_PROGRESS.value,
                    audit_id,
                    AuditStatus.PENDING.value,
                ),
            )
            conn.commit()

            cursor = conn.execute("SELECT * FROM audit_jobs WHERE audit_id = ?", (audit_id,))
            claimed = cursor.fetchone()
            return dict(claimed) if claimed else None
        finally:
            if self._conn is None:
                conn.close()

    def complete_audit_job(self, audit_id: str, response: AuditResponse) -> None:
        """Record completed audit response."""
        findings_json = json.dumps([f.model_dump(mode="json") for f in response.findings])
        warnings_json = json.dumps(response.warnings) if response.warnings else None

        conn = self._get_connection()
        try:
            conn.execute(
                """
                UPDATE audit_jobs
                SET status = ?, decision = ?, findings = ?, warnings = ?,
                    completed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                WHERE audit_id = ?
                """,
                (
                    response.status.value,
                    response.decision.value,
                    findings_json,
                    warnings_json,
                    audit_id,
                ),
            )
            conn.commit()
        finally:
            if self._conn is None:
                conn.close()

    def fail_audit_job(self, audit_id: str, error_message: str) -> None:
        """Record failed audit job state (never PASS)."""
        warnings_json = json.dumps([error_message])
        conn = self._get_connection()
        try:
            conn.execute(
                """
                UPDATE audit_jobs
                SET status = ?, decision = ?, warnings = ?,
                    completed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                WHERE audit_id = ?
                """,
                (
                    AuditStatus.FAILED.value,
                    AuditDecision.REVIEW_REQUIRED.value,
                    warnings_json,
                    audit_id,
                ),
            )
            conn.commit()
        finally:
            if self._conn is None:
                conn.close()

    def recover_stale_jobs(self) -> int:
        """Recover IN_PROGRESS jobs back to PENDING after restart/timeout."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                UPDATE audit_jobs
                SET status = ?, updated_at = CURRENT_TIMESTAMP
                WHERE status = ?
                """,
                (
                    AuditStatus.PENDING.value,
                    AuditStatus.IN_PROGRESS.value,
                ),
            )
            conn.commit()
            return cursor.rowcount
        finally:
            if self._conn is None:
                conn.close()
