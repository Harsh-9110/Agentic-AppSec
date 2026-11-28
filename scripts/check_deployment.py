"""Check a live API without exposing its token; optionally submit a real PR scan.

Examples:
    python scripts/check_deployment.py https://YOUR-SERVICE.onrender.com
    python scripts/check_deployment.py https://YOUR-SERVICE.onrender.com \
        --repository OWNER/REPO --pr-number 1

Read credentials from APPSEC_API_TOKEN in the process environment, never arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import PurePosixPath
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # An API token must never follow a redirect to another origin.
        return None


class CheckFailed(RuntimeError):
    pass


def origin(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
        or not (
            parsed.scheme == "https"
            or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"})
        )
    ):
        raise argparse.ArgumentTypeError("Use the HTTPS origin without a path or credentials")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Invalid port") from exc
    return value.rstrip("/")


def check(base_url: str, token: str | None, repository: str | None, pr_number: int | None,
          timeout: float) -> None:
    opener = urllib.request.build_opener(NoRedirect())

    def request(path: str, *, authenticated: bool = False, payload: dict | None = None):
        headers = {"Accept": "application/json"}
        if authenticated:
            headers["Authorization"] = "Bearer " + (token or "")
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base_url + path, data=data, headers=headers)
        try:
            with opener.open(req, timeout=30) as response:
                return response.status, response.read(8_000_000)
        except urllib.error.HTTPError as exc:
            return exc.code, b""

    # A sleeping free service can need around a minute to become reachable.
    deadline = time.monotonic() + min(timeout, 180)
    announced = False
    while True:
        try:
            status, body = request("/healthz")
            healthy = status == 200 and json.loads(body).get("status") == "ok"
        except (OSError, ValueError):
            healthy = False
        if healthy:
            break
        if time.monotonic() >= deadline:
            raise CheckFailed("Health check failed. Check Render logs and required environment variables.")
        if not announced:
            print("Waiting for service health (a sleeping free instance needs time to wake)...", flush=True)
            announced = True
        time.sleep(3)
    print("PASS /healthz: worker is running")

    status, body = request("/docs")
    if status != 200 or b"swagger" not in body.lower():
        raise CheckFailed("/docs did not return the interactive API interface")
    print("PASS /docs: API interface is reachable")

    status, _ = request("/api/v1/scans/deployment-auth-check")
    if status != 401:
        raise CheckFailed("Anonymous scan access did not return HTTP 401")
    print("PASS protected endpoint rejects anonymous access with HTTP 401")

    if not token:
        print("Public checks passed. Set APPSEC_API_TOKEN to also verify authenticated access.")
        return
    status, _ = request("/api/v1/tracing", authenticated=True)
    if status != 200:
        raise CheckFailed(f"Authenticated request returned HTTP {status}; check APPSEC_API_TOKEN")
    print("PASS configured API token is accepted")
    if repository is None:
        print("No PR scan requested. Public/auth checks do not verify scanner execution.")
        return

    status, body = request("/api/v1/scans", authenticated=True, payload={
        "repository": repository, "pr_number": pr_number,
    })
    if status != 202:
        raise CheckFailed(f"Scan submission returned HTTP {status}; check repository allowlist and queue")
    scan_id = json.loads(body)["scan_id"]
    print("PASS PR scan queued; waiting for all scanner results")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = request("/api/v1/scans/" + urllib.parse.quote(scan_id, safe=""), authenticated=True)
        if status != 200:
            raise CheckFailed(f"Scan lookup returned HTTP {status}; a service restart can erase jobs")
        job = json.loads(body)
        if job["status"] in {"failed", "partial"}:
            raise CheckFailed("Scan failed or is partial; inspect its API report and Render logs")
        if job["status"] == "completed":
            report = job.get("report") or {}
            results = report.get("results", [])
            expected = {"semgrep", "bandit", "trivy"}
            if len(results) != 3 or {row["scanner"] for row in results} != expected:
                raise CheckFailed("The report does not contain all three scanner results")
            for row in results:
                print(f"  {row['scanner']}: {row['status']} ({len(row.get('findings', []))} findings)")
            if any(row["status"] not in {"completed", "skipped"} for row in results):
                raise CheckFailed("At least one scanner did not complete successfully")
            # Match the supported changed-file types documented by the adapters.
            # A skipped scanner is acceptable only when this PR has no input for it.
            files = [PurePosixPath(name) for name in report.get("changed_files", [])]
            applicable = set()
            if any(file.suffix.lower() in {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".php"} for file in files):
                applicable.add("semgrep")
            if any(file.suffix.lower() == ".py" for file in files):
                applicable.add("bandit")
            if any(file.suffix.lower() in {".yaml", ".yml", ".json"}
                   or file.name == "Dockerfile" or file.name.startswith("Dockerfile.") for file in files):
                applicable.add("trivy")
            if any(row["scanner"] in applicable and row["status"] != "completed" for row in results):
                raise CheckFailed("A scanner skipped a supported changed file; inspect the report")
            if not any(row["status"] == "completed" for row in results):
                raise CheckFailed("All scanners skipped. Use a PR with a supported source/config file")
            print("PASS applicable PR scanners completed; skipped scanners remain unverified")
            return
        time.sleep(3)
    raise CheckFailed("Timed out waiting for scan completion; inspect logs and available memory")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base_url", type=origin)
    parser.add_argument("--repository", help="An allowed OWNER/REPO containing the test pull request")
    parser.add_argument("--pr-number", type=int, help="An existing pull request number")
    parser.add_argument("--timeout", type=float, default=1000, help="Scan wait limit in seconds (default: 1000)")
    args = parser.parse_args()
    if bool(args.repository) != (args.pr_number is not None):
        parser.error("--repository and --pr-number must be supplied together")
    if args.pr_number is not None and args.pr_number < 1:
        parser.error("--pr-number must be positive")
    if args.timeout < 1:
        parser.error("--timeout must be at least one second")
    token = os.environ.get("APPSEC_API_TOKEN") or None
    if args.repository is not None and not token:
        parser.error("Set APPSEC_API_TOKEN in your environment before requesting a scan")
    try:
        check(args.base_url, token, args.repository, args.pr_number, args.timeout)
    except (CheckFailed, OSError, ValueError, KeyError, TypeError) as exc:
        # Never print provider bodies, request headers, or credential values.
        detail = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
        print("FAIL " + detail, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
