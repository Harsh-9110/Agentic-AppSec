from pathlib import Path

import pytest

from app.schemas.jobs import ScanRequest
from app.schemas.scanning import ScanReport, ScannerName, ScannerResult, ScannerStatus
from app.store import JobStore, QueueFullError


def test_restart_recovery_and_report_roundtrip(tmp_path: Path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    job, duplicate = store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1, "bodyhash")
    assert not duplicate
    claimed = store.claim()
    assert claimed and claimed.status == "running"
    restarted = JobStore(store.database)
    restarted.recover_interrupted()
    assert restarted.claim().scan_id == job.scan_id
    report = ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, changed_files=["a.py"], results=[
        ScannerResult(scanner=ScannerName.bandit, status=ScannerStatus.error, error="missing tool"),
    ])
    restarted.finish(job.scan_id, report)
    saved = restarted.get(job.scan_id)
    assert saved.status == "failed"
    assert saved.report == report


def test_duplicate_does_not_consume_capacity(tmp_path: Path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    request = ScanRequest(repository="example/demo", pr_number=1)
    first, _ = store.enqueue(request, 1, "same")
    second, duplicate = store.enqueue(request, 1, "same")
    assert duplicate and first.scan_id == second.scan_id
    with pytest.raises(QueueFullError):
        store.enqueue(request, 1)


def test_excluded_files_make_coverage_partial():
    report = ScanReport(scan_id="test", trace_id="trace", changed_files=[], excluded_files=["README.md"], results=[])
    assert report.status == "partial"
