"""Transactional, restart-safe human decisions and comment delivery state."""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterator

from app.approvals.artifacts import canonical_artifact_json, load_approval_artifact
from app.schemas.approval import (
    ApprovalArtifact,
    ApprovalCommand,
    ApprovalError,
    ApprovalRecord,
)

_EVENT = re.compile(r"[A-Za-z0-9_.:-]{1,200}\Z")


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ApprovalStore:
    def __init__(self, database: Path):
        self.database = database
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                scan_id TEXT PRIMARY KEY, artifact TEXT NOT NULL, status TEXT NOT NULL,
                actor TEXT, action TEXT, event_id TEXT, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, comment_status TEXT NOT NULL,
                comment_id INTEGER, comment_error TEXT, comment_attempts INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS approval_events (
                event_id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, actor TEXT NOT NULL,
                action TEXT NOT NULL, artifact_digest TEXT NOT NULL, head_sha TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _decode(row: sqlite3.Row) -> ApprovalRecord:
        artifact = load_approval_artifact(row["artifact"])
        if artifact.scan_id != row["scan_id"]:
            raise ApprovalError("artifact_identity_mismatch")
        return ApprovalRecord(
            **{field: getattr(artifact, field) for field in (
                "scan_id", "trace_id", "repository", "pr_number", "head_sha", "artifact_digest",
            )},
            artifact=artifact.model_dump(mode="json", round_trip=True),
            **{field: row[field] for field in (
                "status", "actor", "action", "event_id", "created_at", "updated_at",
                "comment_status", "comment_id", "comment_error", "comment_attempts",
            )},
        )

    @staticmethod
    def _row(db: sqlite3.Connection, scan_id: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM approvals WHERE scan_id=?", (scan_id,)).fetchone()
        if row is None:
            raise ApprovalError("approval_not_found")
        return row

    def get(self, scan_id: str) -> ApprovalRecord | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM approvals WHERE scan_id=?", (scan_id,)).fetchone()
            return self._decode(row) if row is not None else None

    def put_pending(self, artifact: ApprovalArtifact | dict) -> ApprovalRecord:
        checked = load_approval_artifact(artifact)
        payload = canonical_artifact_json(checked.model_dump(mode="json", round_trip=True))
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute(
                "SELECT * FROM approvals WHERE scan_id=?", (checked.scan_id,),
            ).fetchone()
            if old is not None:
                record = self._decode(old)
                if canonical_artifact_json(record.artifact) != payload:
                    raise ApprovalError("artifact_conflict")
                return record
            now = _now()
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
                checked.scan_id, payload, "pending", None, None, None, now, now,
                "pending", None, None, 0,
            ))
            return self._decode(self._row(db, checked.scan_id))

    @staticmethod
    def _validate_actor_event(actor: str, event_id: str) -> None:
        if (not isinstance(actor, str) or not actor or len(actor) > 100 or actor != actor.strip()
                or any(ord(char) < 32 or ord(char) == 127 for char in actor)):
            raise ApprovalError("invalid_actor")
        if not isinstance(event_id, str) or not _EVENT.fullmatch(event_id):
            raise ApprovalError("invalid_event_id")

    @staticmethod
    def _bound(record: ApprovalRecord, command: ApprovalCommand) -> None:
        if record.status == "stale":
            raise ApprovalError("approval_stale")
        if command.artifact_digest != record.artifact_digest or command.head_sha != record.head_sha:
            raise ApprovalError("approval_binding_mismatch")

    @staticmethod
    def _same_decision(record: ApprovalRecord, command: ApprovalCommand, actor: str) -> bool:
        return record.actor == actor and record.action == command.action

    def record_decision(
        self, scan_id: str, command: ApprovalCommand, actor: str, event_id: str,
    ) -> ApprovalRecord:
        return self.record_decision_with_receipt(scan_id, command, actor, event_id)[0]

    def record_decision_with_receipt(
        self, scan_id: str, command: ApprovalCommand, actor: str, event_id: str,
    ) -> tuple[ApprovalRecord, bool]:
        """Atomically distinguish a fresh human event from a webhook replay."""
        self._validate_actor_event(actor, event_id)
        command = ApprovalCommand.model_validate(command.model_dump(mode="json"))
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._decode(self._row(db, scan_id))
            self._bound(record, command)
            prior = db.execute(
                "SELECT * FROM approval_events WHERE event_id=?", (event_id,),
            ).fetchone()
            if prior is not None and any(prior[key] != expected for key, expected in {
                "scan_id": scan_id, "actor": actor, "action": command.action,
                "artifact_digest": command.artifact_digest, "head_sha": command.head_sha,
            }.items()):
                raise ApprovalError("approval_event_replay")
            if record.status != "pending":
                if not self._same_decision(record, command, actor):
                    raise ApprovalError("decision_conflict")
                if prior is None:
                    db.execute("INSERT INTO approval_events VALUES (?,?,?,?,?,?,?)", (
                        event_id, scan_id, actor, command.action, command.artifact_digest,
                        command.head_sha, _now(),
                    ))
                return record, prior is None
            if prior is not None:
                # An event cannot exist without its atomic persisted decision.
                raise ApprovalError("approval_event_conflict")
            now = _now()
            db.execute("INSERT INTO approval_events VALUES (?,?,?,?,?,?,?)", (
                event_id, scan_id, actor, command.action, command.artifact_digest,
                command.head_sha, now,
            ))
            db.execute(
                "UPDATE approvals SET status='decision_recorded',actor=?,action=?,event_id=?,"
                "updated_at=? WHERE scan_id=? AND status='pending'",
                (actor, command.action, event_id, now, scan_id),
            )
            return self._decode(self._row(db, scan_id)), True

    def finalize(
        self, scan_id: str, command: ApprovalCommand, actor: str, event_id: str,
    ) -> ApprovalRecord:
        self._validate_actor_event(actor, event_id)
        command = ApprovalCommand.model_validate(command.model_dump(mode="json"))
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._decode(self._row(db, scan_id))
            self._bound(record, command)
            if not self._same_decision(record, command, actor) or record.event_id != event_id:
                raise ApprovalError("decision_conflict")
            expected = "approved" if command.action == "approve" else "rejected"
            if record.status == expected:
                return record
            if record.status != "decision_recorded":
                raise ApprovalError("decision_missing")
            db.execute("UPDATE approvals SET status=?,updated_at=? WHERE scan_id=?", (
                expected, _now(), scan_id,
            ))
            return self._decode(self._row(db, scan_id))

    def mark_stale(self, scan_id: str) -> ApprovalRecord:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._decode(self._row(db, scan_id))
            db.execute("UPDATE approvals SET status='stale',updated_at=? WHERE scan_id=?", (
                _now(), scan_id,
            ))
            return self._decode(self._row(db, scan_id))

    def invalidate_pr(self, repository: str, pr_number: int, current_head: str) -> int:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT * FROM approvals WHERE status!='stale'").fetchall()
            ids = [record.scan_id for row in rows if (
                (record := self._decode(row)).repository.casefold() == repository.casefold()
                and record.pr_number == pr_number and record.head_sha != current_head
            )]
            db.executemany("UPDATE approvals SET status='stale',updated_at=? WHERE scan_id=?", [
                (_now(), scan_id) for scan_id in ids
            ])
            return len(ids)

    def pending_resumes(self, limit: int = 100) -> list[ApprovalRecord]:
        return self._list("status='decision_recorded'", limit)

    def pending_comments(self, limit: int = 100) -> list[ApprovalRecord]:
        return self._list(
            "status='pending' AND comment_status IN ('pending','error') AND comment_attempts<3",
            limit,
        )

    def _list(self, where: str, limit: int) -> list[ApprovalRecord]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ApprovalError("invalid_list_limit")
        with self.connection() as db:
            return [self._decode(row) for row in db.execute(
                "SELECT * FROM approvals WHERE " + where + " ORDER BY created_at LIMIT ?", (limit,),
            ).fetchall()]

    def mark_comment_posted(self, scan_id: str, comment_id: int) -> ApprovalRecord:
        if type(comment_id) is not int or comment_id < 1:
            raise ApprovalError("invalid_comment_id")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._decode(self._row(db, scan_id))
            if record.comment_status == "posted":
                if record.comment_id != comment_id:
                    raise ApprovalError("comment_conflict")
                return record
            db.execute(
                "UPDATE approvals SET comment_status='posted',comment_id=?,comment_error=NULL,"
                "updated_at=? WHERE scan_id=?", (comment_id, _now(), scan_id),
            )
            return self._decode(self._row(db, scan_id))

    def mark_comment_error(self, scan_id: str, safe_code: str) -> ApprovalRecord:
        if not isinstance(safe_code, str) or not re.fullmatch(r"[a-z_]{1,80}", safe_code):
            raise ApprovalError("invalid_comment_error")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._decode(self._row(db, scan_id))
            if record.comment_status == "posted":
                return record
            db.execute(
                "UPDATE approvals SET comment_status='error',comment_error=?,"
                "comment_attempts=min(comment_attempts+1,3),updated_at=? WHERE scan_id=?",
                (safe_code, _now(), scan_id),
            )
            return self._decode(self._row(db, scan_id))
