"""Structured decision logs. Never log credentials, webhook bodies or source."""

import json
import logging

from app.tracing import emit_trace_event, safe_audit_record

logger = logging.getLogger("appsec.audit")


def configure_audit_logging() -> None:
    """Emit JSON decisions even when the ASGI app is imported without main.py."""
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def audit(event: str, trace_id: str, **fields: object) -> None:
    try:
        record = safe_audit_record(event, trace_id, fields)
        logger.info(json.dumps(record, sort_keys=True, allow_nan=False))
        emit_trace_event(record)
    except Exception:
        # Logging/export failures cannot change a security decision or graph run.
        return
