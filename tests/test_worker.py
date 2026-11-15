import asyncio
import logging

from app.config import Settings
from app.schemas.jobs import ScanJob, ScanRequest
from app.service import run_worker
from app.store import JobStore
from app.tools.github import GitHubError


async def test_worker_records_failure_without_leaking_exception(settings: Settings, caplog):
    store = JobStore(settings.data_dir / "jobs.sqlite3")
    job, _ = store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1)
    stop = asyncio.Event()

    async def failed_scan(job: ScanJob):
        stop.set()
        raise GitHubError("secret-token-must-not-appear")

    logger = logging.getLogger("appsec.audit")
    logger.addHandler(caplog.handler)
    try:
        with caplog.at_level("INFO", logger="appsec.audit"):
            await run_worker(store, failed_scan, settings, stop)
    finally:
        logger.removeHandler(caplog.handler)
    saved = store.get(job.scan_id)
    assert saved.status == "failed"
    assert "secret-token-must-not-appear" not in saved.error
    assert "secret-token-must-not-appear" not in caplog.text
    assert job.trace_id in caplog.text
