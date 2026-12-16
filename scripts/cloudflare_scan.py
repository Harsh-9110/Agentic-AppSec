"""Run one authenticated dashboard job using the trusted main branch."""

import asyncio
import logging
import os
import secrets
import tempfile
from pathlib import Path
from urllib.parse import quote
from uuid import UUID

import httpx

from app.config import Settings
from app.rag.index import build_index
from app.schemas.jobs import ScanJob
from app.store import JobStore
from app.workflow import WorkflowService

ORIGIN = "https://agentic-appsec.harsh-dev.workers.dev"


def auth(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


def run() -> None:
    logging.disable(logging.CRITICAL)
    scan_id = str(UUID(os.environ["SCAN_ID"]))
    endpoint = f"{ORIGIN}/api/v1/scans/{scan_id}"
    issuer_url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    sep = "&" if "?" in issuer_url else "?"
    audience = quote(f"appsec:{scan_id}", safe="")
    with httpx.Client(timeout=30, follow_redirects=False) as client:
        identity = client.get(
            f"{issuer_url}{sep}audience={audience}",
            headers=auth(os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]),
        ).raise_for_status().json()["value"]
        claim = client.post(
            f"{endpoint}/claim", headers=auth(identity),
        ).raise_for_status().json()
        headers = auth(claim["ticket"])
        try:
            with tempfile.TemporaryDirectory() as directory:
                job = ScanJob.model_validate(claim["job"])
                if job.scan_id != scan_id or job.request.repository != os.environ["GITHUB_REPOSITORY"]:
                    raise ValueError("Job mismatch")
                settings = Settings(
                    api_token=secrets.token_urlsafe(32),
                    webhook_secret=secrets.token_urlsafe(32),
                    github_token=os.environ["APPSEC_GITHUB_TOKEN"],
                    data_dir=Path(directory),
                    allowed_repositories=[job.request.repository],
                    triage_enabled=True, fixes_enabled=True, graph_enabled=True,
                    llm_provider="gemini", gemini_api_key=claim["gemini"],
                    llm_model="gemini-3.5-flash-lite", approvers=["Harsh-9110"],
                    triage_max_findings=5, fixes_max_findings=2,
                    triage_total_timeout_seconds=300, llm_timeout_seconds=90,
                )
                build_index(settings.knowledge_path)
                service = WorkflowService(settings, JobStore(settings.data_dir / "jobs.sqlite3"))
                report = asyncio.run(service(job))
                client.post(
                    f"{endpoint}/result", headers=headers,
                    json={"report": report.model_dump(mode="json")},
                ).raise_for_status()
        except Exception:
            client.post(f"{endpoint}/result", headers=headers, json={"error": "failed"})
            raise


if __name__ == "__main__":
    try:
        run()
    except httpx.HTTPStatusError as exc:
        raise SystemExit(f"Job request failed (HTTP {exc.response.status_code}).") from None
    except Exception as exc:
        # No provider messages, PR text, or request headers in public Actions logs.
        raise SystemExit(f"Job failed ({type(exc).__name__}).") from None
