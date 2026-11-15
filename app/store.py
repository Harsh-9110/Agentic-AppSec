"""Small, durable single-worker SQLite queue for Phase 1."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Iterator
from uuid import uuid4

from app.schemas.jobs import JobStatus, ScanJob, ScanRequest
from app.schemas.scanning import ScanReport
from app.schemas.approval import ApprovalRecord


class QueueFullError(Exception):
    pass


class JobStore:
    def __init__(self, database: Path):
        self.database = database
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                scan_id TEXT PRIMARY KEY, trace_id TEXT NOT NULL,
                request TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                dedupe_key TEXT UNIQUE, report TEXT, error TEXT
            )""")
            existing = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            for name, declaration in [
                ("resume_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("resume_not_before", "TEXT"), ("last_resume_error", "TEXT"),
            ]:
                if name not in existing:
                    db.execute(f"ALTER TABLE jobs ADD COLUMN {name} {declaration}")
            db.execute("""CREATE INDEX IF NOT EXISTS jobs_terminal_cursor ON jobs(updated_at,scan_id)
                WHERE status IN ('completed','partial','failed','approved','rejected','stale')""")

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.database, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _decode(row: sqlite3.Row) -> ScanJob:
        return ScanJob(
            scan_id=row["scan_id"], trace_id=row["trace_id"],
            request=ScanRequest.model_validate_json(row["request"]), status=row["status"],
            created_at=row["created_at"], updated_at=row["updated_at"],
            report=ScanReport.model_validate_json(row["report"]) if row["report"] else None,
            error=row["error"],
            resume_attempts=row["resume_attempts"], resume_not_before=row["resume_not_before"],
            last_resume_error=row["last_resume_error"],
        )

    def terminal_after(self, updated_at: str = "", scan_id: str = "", limit: int = 10) -> list[ScanJob]:
        """Bounded stable cursor for reconciling durable terminal notifications."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid terminal job page limit")
        with self.connection() as db:
            rows = db.execute("""SELECT * FROM jobs WHERE status IN
                ('completed','partial','failed','approved','rejected','stale') AND
                (updated_at, scan_id) > (?, ?)
                ORDER BY updated_at, scan_id LIMIT ?""", (updated_at, scan_id, limit)).fetchall()
        return [self._decode(row) for row in rows]

    def enqueue(
        self, request: ScanRequest, max_pending: int, dedupe_key: str | None = None,
    ) -> tuple[ScanJob, bool]:
        now = datetime.now(UTC).isoformat()
        scan_id, trace_id = str(uuid4()), str(uuid4())
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if dedupe_key:
                old = db.execute("SELECT * FROM jobs WHERE dedupe_key=?", (dedupe_key,)).fetchone()
                if old:
                    return self._decode(old), True
            count = db.execute(
                "SELECT count(*) FROM jobs WHERE status IN ('queued','running','resume_queued','resuming')",
            ).fetchone()[0]
            if count >= max_pending:
                raise QueueFullError("scan queue is full")
            db.execute(
                "INSERT INTO jobs (scan_id,trace_id,request,status,created_at,updated_at,dedupe_key,report,error) VALUES (?,?,?,?,?,?,?,?,?)",
                (scan_id, trace_id, request.model_dump_json(), "queued", now, now,
                 dedupe_key, None, None),
            )
            row = db.execute("SELECT * FROM jobs WHERE scan_id=?", (scan_id,)).fetchone()
            return self._decode(row), False

    def get(self, scan_id: str) -> ScanJob | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM jobs WHERE scan_id=?", (scan_id,)).fetchone()
            return self._decode(row) if row else None

    def recover_interrupted(self) -> None:
        with self.connection() as db:
            db.execute("UPDATE jobs SET status='queued' WHERE status='running'")
            db.execute("UPDATE jobs SET status='resume_queued' WHERE status='resuming'")

    def claim(self) -> ScanJob | None:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM jobs WHERE status IN ('queued','resume_queued') ORDER BY created_at LIMIT 1",
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE jobs SET status=?, updated_at=? WHERE scan_id=?",
                ("resuming" if row["status"] == "resume_queued" else "running",
                 datetime.now(UTC).isoformat(), row["scan_id"]),
            )
            if row["status"] == "resume_queued":
                db.execute("UPDATE jobs SET resume_attempts=resume_attempts+1 WHERE scan_id=?", (row["scan_id"],))
            result = db.execute("SELECT * FROM jobs WHERE scan_id=?", (row["scan_id"],)).fetchone()
            return self._decode(result)

    def queue_resume(self, scan_id: str) -> bool:
        with self.connection() as db:
            updated = db.execute(
                "UPDATE jobs SET status='resume_queued',updated_at=? WHERE scan_id=? AND status='awaiting_approval' "
                "AND resume_attempts<5 AND (resume_not_before IS NULL OR resume_not_before<=?)",
                (datetime.now(UTC).isoformat(), scan_id, datetime.now(UTC).isoformat()),
            )
            return updated.rowcount == 1

    def defer_resume(self, scan_id: str, safe_code: str) -> None:
        if safe_code != "github_unavailable":
            raise ValueError("unsupported retry reason")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT resume_attempts FROM jobs WHERE scan_id=?", (scan_id,)).fetchone()
            if row is None:
                return
            later = datetime.now(UTC) + timedelta(seconds=min(60, 2 ** min(row[0], 6)))
            db.execute(
                "UPDATE jobs SET status='awaiting_approval',resume_not_before=?,last_resume_error=?,updated_at=? WHERE scan_id=?",
                (later.isoformat(), safe_code, datetime.now(UTC).isoformat(), scan_id),
            )

    def reset_resume_retry(self, scan_id: str) -> None:
        """Only an explicitly reauthenticated repeated decision calls this method."""
        with self.connection() as db:
            db.execute(
                "UPDATE jobs SET resume_attempts=0,resume_not_before=NULL,last_resume_error=NULL "
                "WHERE scan_id=? AND status='awaiting_approval' AND resume_attempts>=5", (scan_id,),
            )

    def update_approval(self, record: ApprovalRecord) -> None:
        """Refresh the presentation record without resetting a queued/running resume."""
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM jobs WHERE scan_id=?", (record.scan_id,)).fetchone()
            if row is None or row["report"] is None:
                return
            report = ScanReport.model_validate_json(row["report"])
            report = ScanReport.model_validate_json(report.model_copy(
                update={"approval": record},
            ).model_dump_json(round_trip=True))
            db.execute("UPDATE jobs SET report=?, updated_at=? WHERE scan_id=?", (
                json.dumps(report.storage_dict()), datetime.now(UTC).isoformat(), record.scan_id,
            ))
            if record.status == "stale":
                db.execute("UPDATE jobs SET status='stale' WHERE scan_id=?", (record.scan_id,))

    def finish(self, scan_id: str, report: ScanReport) -> None:
        with self.connection() as db:
            db.execute(
                "UPDATE jobs SET status=?,report=?,updated_at=? WHERE scan_id=?",
                (report.status, json.dumps(report.storage_dict()),
                 datetime.now(UTC).isoformat(), scan_id),
            )

    def fail(self, scan_id: str, error: str) -> None:
        with self.connection() as db:
            db.execute(
                "UPDATE jobs SET status=?,error=?,updated_at=? WHERE scan_id=?",
                (JobStatus.failed, error, datetime.now(UTC).isoformat(), scan_id),
            )
