"""Transactional status-comment outbox with immutable content and bounded leases."""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Iterator, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StatusCommentError(ValueError):
    pass


class StatusCommentRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    message_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    scan_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    trace_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    repository: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=200)
    pr_number: int = Field(gt=0, strict=True)
    head_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    body: str = Field(min_length=1, max_length=60_000)
    marker: str = Field(pattern=r"^<!-- appsec-status:[A-Za-z0-9._:-]{1,128}:[0-9a-f]{64} -->$")
    status: Literal["pending", "sending", "posted", "error", "superseded", "dead"] = "pending"
    attempts: int = Field(default=0, ge=0, le=3, strict=True)
    comment_id: int | None = Field(default=None, gt=0, strict=True)
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,80}$")
    lease_token: str | None = None

    @model_validator(mode="after")
    def bounded_payload(self) -> "StatusCommentRecord":
        if len(self.body.encode("utf-8")) > 60_000 or self.marker not in self.body.splitlines():
            raise ValueError("invalid status comment body")
        if self.status == "posted" and self.comment_id is None:
            raise ValueError("posted status requires a GitHub comment identity")
        return self


class StatusCommentStore:
    def __init__(self, database: Path, max_rows: int = 2_000):
        if type(max_rows) is not int or not 1 <= max_rows <= 20_000:
            raise StatusCommentError("invalid_outbox_limit")
        self.database, self.max_rows = database, max_rows
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS status_comments (
                message_id TEXT PRIMARY KEY, payload TEXT NOT NULL,
                status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                comment_id INTEGER, error_code TEXT, lease_token TEXT,
                lease_until TEXT, not_before TEXT, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS status_comments_pending ON status_comments(status,not_before)")
            db.execute("CREATE TABLE IF NOT EXISTS status_comment_meta (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        database.chmod(0o600)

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
    def _decode(row: sqlite3.Row) -> StatusCommentRecord:
        return StatusCommentRecord.model_validate({
            **json.loads(row["payload"]), "status": row["status"], "attempts": row["attempts"],
            "comment_id": row["comment_id"], "error_code": row["error_code"],
            "lease_token": row["lease_token"],
        })

    def get(self, message_id: str) -> StatusCommentRecord | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM status_comments WHERE message_id=?", (message_id,)).fetchone()
            return self._decode(row) if row is not None else None

    def enqueue(self, record: StatusCommentRecord) -> StatusCommentRecord:
        record = StatusCommentRecord.model_validate_json(record.model_dump_json())
        if record.status != "pending" or record.attempts or record.comment_id or record.lease_token:
            raise StatusCommentError("outbox_record_must_be_new")
        payload = record.model_dump_json(exclude={"status", "attempts", "comment_id", "error_code", "lease_token"})
        now = datetime.now(UTC).isoformat()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT * FROM status_comments WHERE message_id=?", (record.message_id,)).fetchone()
            if old is not None:
                if old["payload"] != payload:
                    raise StatusCommentError("outbox_identity_conflict")
                return self._decode(old)
            count = db.execute("SELECT count(*) FROM status_comments").fetchone()[0]
            if count >= self.max_rows:
                # Keep pending evidence durable. Old terminal rows may be pruned;
                # GitHub own-author markers still reconcile an old scan retry.
                removed = db.execute(
                    "DELETE FROM status_comments WHERE message_id IN (SELECT message_id FROM status_comments "
                    "WHERE status IN ('posted','superseded','dead') ORDER BY updated_at LIMIT ?)",
                    (count - self.max_rows + 1,),
                ).rowcount
                if removed < count - self.max_rows + 1:
                    raise StatusCommentError("status_comment_outbox_full")
            db.execute(
                "INSERT INTO status_comments (message_id,payload,status,created_at,updated_at) VALUES (?,?,?,?,?)",
                (record.message_id, payload, "pending", now, now),
            )
            return record

    def claim(self, *, now: datetime | None = None, lease_seconds: int = 600) -> StatusCommentRecord | None:
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 900:
            raise StatusCommentError("invalid_lease")
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            raise StatusCommentError("timezone_required")
        stamp = current.astimezone(UTC).isoformat()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE status_comments SET status=CASE WHEN attempts>=3 THEN 'dead' ELSE 'error' END,"
                "error_code='delivery_interrupted',lease_token=NULL,lease_until=NULL,updated_at=? "
                "WHERE status='sending' AND lease_until<=?", (stamp, stamp),
            )
            row = db.execute(
                "SELECT * FROM status_comments WHERE status IN ('pending','error') AND attempts<3 "
                "AND (not_before IS NULL OR not_before<=?) ORDER BY created_at,message_id LIMIT 1", (stamp,),
            ).fetchone()
            if row is None:
                return None
            lease = str(uuid4())
            db.execute(
                "UPDATE status_comments SET status='sending',attempts=attempts+1,lease_token=?,lease_until=?,"
                "updated_at=? WHERE message_id=?",
                (lease, (current + timedelta(seconds=lease_seconds)).astimezone(UTC).isoformat(), stamp, row["message_id"]),
            )
            return self._decode(db.execute(
                "SELECT * FROM status_comments WHERE message_id=?", (row["message_id"],),
            ).fetchone())

    def posted(self, record: StatusCommentRecord, comment_id: int) -> bool:
        if type(comment_id) is not int or comment_id < 1:
            raise StatusCommentError("invalid_comment_id")
        return self._finish(record, "posted", comment_id=comment_id)

    def superseded(self, record: StatusCommentRecord) -> bool:
        return self._finish(record, "superseded", error_code="head_superseded")

    def failed(self, record: StatusCommentRecord, *, now: datetime | None = None) -> bool:
        return self._finish(
            record, "dead" if record.attempts >= 3 else "error",
            error_code="comment_unavailable", now=now,
        )

    def _finish(
        self, record: StatusCommentRecord, status: str, *, comment_id: int | None = None,
        error_code: str | None = None, now: datetime | None = None,
    ) -> bool:
        if record.status != "sending" or not record.lease_token:
            raise StatusCommentError("delivery_not_claimed")
        current = now or datetime.now(UTC)
        later = current + timedelta(seconds=min(60, 2 ** record.attempts))
        with self.connection() as db:
            result = db.execute(
                "UPDATE status_comments SET status=?,comment_id=?,error_code=?,lease_token=NULL,lease_until=NULL,"
                "not_before=?,updated_at=? WHERE message_id=? AND status='sending' AND lease_token=?",
                (status, comment_id, error_code, later.astimezone(UTC).isoformat(),
                 current.astimezone(UTC).isoformat(), record.message_id, record.lease_token),
            )
            return result.rowcount == 1

    def cursor(self) -> tuple[str, str]:
        with self.connection() as db:
            row = db.execute("SELECT value FROM status_comment_meta WHERE key='terminal_cursor'").fetchone()
        if row is None:
            return "", ""
        try:
            data = json.loads(row[0])
            if (not isinstance(data, list) or len(data) != 2 or not all(isinstance(value, str) for value in data)
                    or len(data[0]) > 80 or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", data[1])):
                raise ValueError
            datetime.fromisoformat(data[0])
            return data[0], data[1]
        except (ValueError, TypeError):
            raise StatusCommentError("invalid_reconciliation_cursor") from None

    def advance_cursor(self, updated_at: datetime, scan_id: str) -> None:
        if (updated_at.tzinfo is None or not isinstance(scan_id, str)
                or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", scan_id)):
            raise StatusCommentError("invalid_reconciliation_cursor")
        cursor = (updated_at.astimezone(UTC).isoformat(), scan_id)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT value FROM status_comment_meta WHERE key='terminal_cursor'").fetchone()
            if existing is not None and tuple(json.loads(existing[0])) >= cursor:
                return
            db.execute(
                "INSERT INTO status_comment_meta (key,value) VALUES ('terminal_cursor',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(cursor),),
            )
