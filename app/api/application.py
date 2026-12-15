"""Authenticated scanning and digest-bound human approval; no commit or merge routes."""

import asyncio
import hashlib
import hmac
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles

from app.audit import audit, configure_audit_logging
from app.config import Settings
from app.schemas.jobs import AcceptedScan, GitHubTriggerRequest, ScanJob, ScanRequest, pr_head_dedupe_key
from app.service import Runner, ScanService, run_worker
from app.store import JobStore, QueueFullError
from app.approvals.auth import resolve_api_actor
from app.schemas.approval import ApprovalCommand, ApprovalError, ApprovalRecord
from app.tracing import configure_tracing, shutdown_tracing, tracing_status


def create_app(settings: Settings, runner: Runner | None = None, workflow: Any | None = None) -> FastAPI:
    store = JobStore(settings.data_dir / "jobs.sqlite3")
    if workflow is None and settings.graph_enabled:
        from app.workflow import WorkflowService
        workflow = WorkflowService(settings, store)
    scan_runner = runner or workflow or ScanService(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_audit_logging()
        configure_tracing(settings)
        # One process/worker only: recovery assumes exclusive ownership of this queue.
        await asyncio.to_thread(store.recover_interrupted)
        stop = asyncio.Event()
        task = asyncio.create_task(run_worker(store, scan_runner, settings, stop))
        app.state.worker_task = task
        try:
            yield
        finally:
            stop.set()
            await task
            await asyncio.to_thread(shutdown_tracing, settings.tracing_shutdown_seconds)

    app = FastAPI(title="Agentic AppSec Copilot", version="0.6.0", lifespan=lifespan)
    ui_dir = Path(__file__).resolve().parents[1] / "ui"
    app.mount("/assets", StaticFiles(directory=ui_dir), name="assets")
    app.state.store = store
    app.state.workflow = workflow
    security = HTTPBearer(auto_error=False)

    async def authorized(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    ) -> None:
        expected = settings.api_token.get_secret_value()
        if credentials is None or not hmac.compare_digest(
            credentials.credentials.encode(), expected.encode(),
        ):
            raise HTTPException(status_code=401, detail="Invalid bearer token")

    async def approval_actor(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    ) -> str:
        actor = resolve_api_actor(
            credentials.credentials if credentials else "", settings.approval_tokens, settings.approvers,
        )
        if actor is None:
            raise HTTPException(status_code=401, detail="A dedicated human approval credential is required")
        return actor

    async def trigger_authorized(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    ) -> None:
        configured = settings.github_trigger_token
        if configured is None or credentials is None or not hmac.compare_digest(
            credentials.credentials.encode(), configured.get_secret_value().encode(),
        ):
            raise HTTPException(status_code=401, detail="A dedicated scan-trigger credential is required")

    def approval_error(error: ApprovalError) -> HTTPException:
        status = 404 if error.code == "approval_not_found" else 403 if error.code in {
            "approver_forbidden", "repository_not_allowed",
        } else 503 if error.code == "github_unavailable" else 409
        return HTTPException(status_code=status, detail=error.code)

    def allowed(request: ScanRequest) -> ScanRequest:
        if request.repository.lower() not in settings.allowed_repositories:
            raise HTTPException(status_code=403, detail="Repository is not allowed")
        return request.model_copy(update={"repository": request.repository.lower()})

    async def enqueue(request: ScanRequest, dedupe_key: str | None = None) -> AcceptedScan:
        try:
            job, duplicate = await asyncio.to_thread(
                store.enqueue, allowed(request), settings.max_pending_jobs, dedupe_key,
            )
        except QueueFullError as exc:
            raise HTTPException(status_code=429, detail="Scan queue is full", headers={"Retry-After": "30"}) from exc
        audit("scan_duplicate" if duplicate else "scan_queued", job.trace_id, scan_id=job.scan_id)
        return AcceptedScan(scan_id=job.scan_id, trace_id=job.trace_id, status=job.status, duplicate=duplicate)

    @app.get("/", include_in_schema=False)
    async def home() -> FileResponse:
        return FileResponse(
            ui_dir / "index.html",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                     "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"},
        )

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        task = getattr(app.state, "worker_task", None)
        if task is None or task.done():
            raise HTTPException(status_code=503, detail="Scan worker is unavailable")
        return {"status": "ok", "phase": "6"}

    @app.post("/api/v1/scans", status_code=202, response_model=AcceptedScan, dependencies=[Depends(authorized)])
    async def start_scan(body: ScanRequest) -> AcceptedScan:
        return await enqueue(body)

    @app.post("/api/v1/triggers/github", status_code=202, response_model=AcceptedScan,
              dependencies=[Depends(trigger_authorized)])
    async def trigger_scan(body: GitHubTriggerRequest) -> AcceptedScan:
        scan = allowed(body)
        if workflow is not None:
            await workflow.invalidate_pr(scan.repository, scan.pr_number, scan.head_sha)
        return await enqueue(scan, dedupe_key=pr_head_dedupe_key(scan))

    @app.get("/api/v1/tracing", dependencies=[Depends(authorized)])
    async def get_tracing_status() -> dict:
        return tracing_status()

    @app.get("/api/v1/scans/{scan_id}", response_model=ScanJob, dependencies=[Depends(authorized)])
    async def get_scan(scan_id: str) -> ScanJob:
        job = await asyncio.to_thread(store.get, scan_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        if workflow is not None:
            try:
                latest = await workflow.get_approval(scan_id)
                if latest is not None and job.report is not None and latest != job.report.approval:
                    await asyncio.to_thread(store.update_approval, latest)
                    job = await asyncio.to_thread(store.get, scan_id)
            except ApprovalError as error:
                raise approval_error(error) from None
        return job

    @app.get("/api/v1/scans/{scan_id}/approval", response_model=ApprovalRecord, dependencies=[Depends(authorized)])
    async def get_approval(scan_id: str) -> ApprovalRecord:
        if workflow is None:
            raise HTTPException(status_code=503, detail="Graph workflow is disabled")
        try:
            record = await workflow.get_approval(scan_id)
            if record is None:
                raise HTTPException(status_code=404, detail="Approval not found")
            return record
        except ApprovalError as error:
            raise approval_error(error) from None

    @app.post("/api/v1/scans/{scan_id}/approval", status_code=202, response_model=ApprovalRecord)
    async def decide_approval(
        scan_id: str, body: ApprovalCommand, actor: Annotated[str, Depends(approval_actor)],
    ) -> ApprovalRecord:
        if workflow is None:
            raise HTTPException(status_code=503, detail="Graph workflow is disabled")
        try:
            return await workflow.submit_decision(scan_id, body, actor)
        except ApprovalError as error:
            raise approval_error(error) from None

    @app.post("/webhooks/github", status_code=202)
    async def github_webhook(
        request: Request,
        signature: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
        event: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
    ):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > settings.max_webhook_bytes:
                raise HTTPException(status_code=413, detail="Webhook exceeds size limit")
        expected = "sha256=" + hmac.new(
            settings.webhook_secret.get_secret_value().encode(), bytes(body), hashlib.sha256,
        ).hexdigest()
        if signature is None or not hmac.compare_digest(signature.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("object required")
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON object") from exc
        if event == "ping":
            return {"status": "pong"}
        if event == "issue_comment":
            if workflow is None:
                return {"status": "ignored"}
            try:
                record = await workflow.submit_comment(payload)
                return ({"status": "ignored"} if record is None else {
                    "scan_id": record.scan_id, "trace_id": record.trace_id,
                    "status": record.status,
                })
            except ApprovalError as error:
                raise approval_error(error) from None
        if event != "pull_request":
            return {"status": "ignored"}
        action = payload.get("action")
        if not isinstance(action, str):
            raise HTTPException(status_code=422, detail="Invalid pull_request action")
        if action not in {"opened", "synchronize", "reopened", "ready_for_review"}:
            return {"status": "ignored"}
        try:
            scan = ScanRequest(
                repository=payload["repository"]["full_name"],
                pr_number=payload["number"], head_sha=payload["pull_request"]["head"]["sha"],
            )
            if scan.head_sha is None:
                raise ValueError("head required")
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="Invalid pull_request payload") from exc
        if workflow is not None and scan.repository.lower() in settings.allowed_repositories:
            await workflow.invalidate_pr(scan.repository, scan.pr_number, scan.head_sha)
        # A signed webhook and an Actions notification for this same immutable
        # head share one automatic run; transport delivery IDs are not authority.
        return await enqueue(scan, dedupe_key=pr_head_dedupe_key(scan))

    return app

