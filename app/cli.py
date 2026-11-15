"""Scan source or verify a proposal strictly inside the configured Docker sandbox."""

import argparse
import asyncio
import json
from pathlib import Path
from uuid import uuid4

from app.tools.scanners import scan_changed_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan an explicit changed-file list")
    scan.add_argument("--root", type=Path, required=True)
    scan.add_argument("--changed", nargs="+", required=True)
    scan.add_argument("--output", type=Path)
    scan.add_argument("--timeout", type=int, default=120)
    verify = commands.add_parser("verify-patch", help="verify an existing proposal inside Docker")
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--changed", nargs="+", required=True)
    verify.add_argument("--finding", type=Path, required=True)
    verify.add_argument("--proposal", type=Path, required=True)
    verify.add_argument("--image", default="agentic-appsec-sandbox:0.3.0")
    verify.add_argument("--docker-host")
    verify.add_argument("--timeout", type=int, default=120)
    verify.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "scan":
        report = asyncio.run(scan_changed_files(
            args.root, args.changed, str(uuid4()), str(uuid4()), timeout_seconds=args.timeout,
        ))
        code = 2 if report.status in {"partial", "failed"} else (1 if report.findings else 0)
    else:
        from app.sandbox.docker_runner import DockerSandbox
        from app.sandbox.patches import prepare_patch
        from app.schemas.fixes import PatchProposal, VerificationResult
        from app.schemas.scanning import Finding

        try:
            finding = Finding.model_validate_json(args.finding.read_text())
            proposal = PatchProposal.model_validate_json(args.proposal.read_text())
            patch = prepare_patch(args.root, finding.file, proposal)
            sandbox = DockerSandbox(image=args.image, timeout_seconds=args.timeout,
                                    docker_host=args.docker_host)
            report = asyncio.run(sandbox.verify(
                args.root, args.changed, finding, patch, trace_id=str(uuid4()),
            ))
        except (OSError, ValueError):
            report = VerificationResult(status="error", error_code="invalid_verification_input")
        code = 0 if report.status == "verified" else (2 if report.status == "error" else 1)
    result = json.dumps(report.model_dump(mode="json"), indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result)
    else:
        print(result, end="")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
