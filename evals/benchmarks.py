"""Provision small, licensed upstream snapshots without cloning or executing them.

Examples:
    python -m evals.benchmarks provision --data-dir evals/data/upstream
    python -m evals.benchmarks provision --data-dir evals/data/upstream --offline

Only fixed-origin GitHub Git API requests are made. Immutable commit/tree/blob
identities bind downloaded bytes; computed SHA256 hashes, full license bytes and
resolved ground-truth anchors are recorded together. Missing bytes are explicit
unavailable results and never empty, apparently clean benchmarks.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MANIFEST_PATH = Path(__file__).with_name("benchmarks.json")
_ALLOWED = {"juice-shop/juice-shop", "digininja/DVWA"}
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_MAX_FILE_BYTES = 1_000_000
_MAX_RESPONSE_BYTES = 8_000_000
_MAX_TOTAL_BYTES = 10_000_000


class BenchmarkError(ValueError):
    """Only bounded operator-safe codes, never response bodies or credentials."""


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


def _safe_path(value: str) -> str:
    if (not value or len(value) > 500 or value.startswith("/") or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in {"", ".", "..", ".git"} for part in value.split("/"))):
        raise ValueError("unsafe_benchmark_path")
    return value


class FileSpec(StrictModel):
    path: str
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    _path = field_validator("path")(_safe_path)


class LicenseSpec(FileSpec):
    spdx: Literal["MIT", "GPL-3.0-or-later"]


class TruthSpec(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9-]{1,100}$")
    file: str
    cwe: str = Field(pattern=r"^CWE-[0-9]+$")
    verdict: Literal["true_positive", "false_positive"]
    line_anchor: str = Field(min_length=1, max_length=500)
    end_anchor: str | None = Field(default=None, min_length=1, max_length=500)
    requires: list[str] = Field(default_factory=list, max_length=10)
    reasoning: str = Field(min_length=20, max_length=2000)
    review_url: str = Field(max_length=1000)

    _file = field_validator("file")(_safe_path)


class BenchmarkSpec(StrictModel):
    id: Literal["juice-shop", "dvwa"]
    name: str = Field(min_length=1, max_length=100)
    repository: str
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    release: str = Field(min_length=1, max_length=100)
    provenance_url: str = Field(max_length=1000)
    license: LicenseSpec
    files: list[FileSpec] = Field(min_length=1, max_length=20)
    ground_truth: list[TruthSpec] = Field(min_length=1, max_length=30)

    @model_validator(mode="after")
    def trusted_manifest(self) -> "BenchmarkSpec":
        if self.repository not in _ALLOWED:
            raise ValueError("unapproved_benchmark_repository")
        paths = [entry.path for entry in self.files]
        if len(set(paths)) != len(paths) or self.license.path in paths:
            raise ValueError("duplicate_benchmark_file")
        if any(truth.file not in paths for truth in self.ground_truth):
            raise ValueError("ground_truth_missing_source")
        if len({truth.id for truth in self.ground_truth}) != len(self.ground_truth):
            raise ValueError("duplicate_ground_truth")
        return self


class BenchmarkManifest(StrictModel):
    schema_version: Literal[1]
    scope: str
    benchmarks: list[BenchmarkSpec] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def unique_benchmarks(self) -> "BenchmarkManifest":
        if len({item.id for item in self.benchmarks}) != len(self.benchmarks):
            raise ValueError("duplicate_benchmark")
        return self


class ProvisionedFile(StrictModel):
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    git_blob_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    size_bytes: int = Field(ge=0, le=_MAX_FILE_BYTES, strict=True)
    role: Literal["source", "license"]

    _path = field_validator("path")(_safe_path)


class BenchmarkCase(StrictModel):
    id: str
    benchmark: str
    name: str
    root: Path
    file: str
    line: int = Field(ge=1, strict=True)
    end_line: int = Field(ge=1, strict=True)
    cwe: str
    verdict: Literal["true_positive", "false_positive"]
    reasoning: str
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ProvisionResult(StrictModel):
    id: str
    name: str
    repository: str
    revision: str
    status: Literal["available", "unavailable"]
    expected_cases: int = Field(ge=1)
    cases_available: int = Field(default=0, ge=0)
    error_code: str | None = None
    files: list[ProvisionedFile] = Field(default_factory=list)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchmarkError("duplicate_json_key")
        result[key] = value
    return result


def _json(data: bytes | str) -> Any:
    try:
        return json.loads(data, object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeDecodeError):
        raise BenchmarkError("invalid_benchmark_json") from None


def load_manifest(path: Path = MANIFEST_PATH) -> BenchmarkManifest:
    try:
        if path.stat().st_size > 200_000:
            raise BenchmarkError("benchmark_manifest_oversize")
        return BenchmarkManifest.model_validate(_json(path.read_bytes()))
    except (OSError, ValueError):
        raise BenchmarkError("invalid_benchmark_manifest") from None


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blob_id(data: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\x00" + data, usedforsecurity=False,
    ).hexdigest()


def _checked_text(data: bytes) -> str:
    try:
        if len(data) > _MAX_FILE_BYTES or b"\x00" in data:
            raise BenchmarkError("invalid_benchmark_file")
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise BenchmarkError("invalid_benchmark_file") from None


def _resolve_truth(spec: BenchmarkSpec, contents: dict[str, bytes]) -> list[dict[str, Any]]:
    resolved = []
    for truth in spec.ground_truth:
        text = _checked_text(contents[truth.file])
        if any(not token or token not in text for token in truth.requires):
            raise BenchmarkError("ground_truth_context_changed")
        lines = text.splitlines()
        starts = [number for number, line in enumerate(lines, 1) if truth.line_anchor in line]
        if len(starts) != 1:
            raise BenchmarkError("ground_truth_anchor_changed")
        start, end = starts[0], starts[0]
        if truth.end_anchor is not None:
            ends = [number for number, line in enumerate(lines, 1) if truth.end_anchor in line]
            if len(ends) != 1 or not start <= ends[0] <= start + 20:
                raise BenchmarkError("ground_truth_anchor_changed")
            end = ends[0]
        resolved.append({
            "id": truth.id, "file": truth.file, "line": start, "end_line": end,
            "cwe": truth.cwe, "verdict": truth.verdict, "reasoning": truth.reasoning,
            "source_sha256": _digest(contents[truth.file]),
        })
    return resolved


def _manifest_digest(spec: BenchmarkSpec) -> str:
    return _digest(spec.model_dump_json().encode())


def _target(data_dir: Path, spec: BenchmarkSpec) -> Path:
    target = data_dir / spec.id
    if data_dir.is_symlink() or target.is_symlink():
        raise BenchmarkError("unsafe_benchmark_destination")
    return target


def _read_cached(data_dir: Path, spec: BenchmarkSpec) -> tuple[list[ProvisionedFile], list[dict]]:
    target = _target(data_dir, spec)
    receipt_path = target / "provenance.json"
    if receipt_path.is_symlink() or not receipt_path.is_file() or receipt_path.stat().st_size > 200_000:
        raise BenchmarkError("benchmark_not_provisioned")
    receipt = _json(receipt_path.read_bytes())
    if (not isinstance(receipt, dict) or receipt.get("repository") != spec.repository
            or receipt.get("revision") != spec.revision or receipt.get("manifest_digest") != _manifest_digest(spec)):
        raise BenchmarkError("benchmark_cache_identity_mismatch")
    try:
        files = [ProvisionedFile.model_validate(item) for item in receipt["files"]]
    except (KeyError, TypeError, ValueError):
        raise BenchmarkError("invalid_benchmark_receipt") from None
    expected = {entry.path: entry for entry in [spec.license, *spec.files]}
    if {entry.path for entry in files} != set(expected) or len(files) != len(expected):
        raise BenchmarkError("benchmark_cache_files_mismatch")
    contents = {}
    for entry in files:
        path = target / entry.path
        if (any(part.is_symlink() for part in [path, *path.parents]) or not path.is_file()
                or path.stat().st_size > _MAX_FILE_BYTES):
            raise BenchmarkError("unsafe_benchmark_cache")
        data = path.read_bytes()
        if (len(data) != entry.size_bytes or _digest(data) != entry.sha256
                or _blob_id(data) != entry.git_blob_sha
                or (expected[entry.path].sha256 is not None and expected[entry.path].sha256 != entry.sha256)
                or entry.role != ("license" if entry.path == spec.license.path else "source")):
            raise BenchmarkError("benchmark_cache_hash_mismatch")
        _checked_text(data)
        contents[entry.path] = data
    if not contents[spec.license.path].strip():
        raise BenchmarkError("benchmark_license_missing")
    resolved = _resolve_truth(spec, contents)
    if receipt.get("ground_truth") != resolved:
        raise BenchmarkError("benchmark_cache_truth_mismatch")
    return files, resolved


async def _get(client: httpx.AsyncClient, path: str, token: str | None) -> Any:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with client.stream(
            "GET", f"https://api.github.com{path}", headers=headers,
            follow_redirects=False, timeout=15.0,
        ) as response:
            if response.status_code != 200:
                raise BenchmarkError(f"github_http_{response.status_code}")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise BenchmarkError("github_response_oversize")
            return _json(body)
    except httpx.HTTPError:
        raise BenchmarkError("github_transport_unavailable") from None


async def _download(spec: BenchmarkSpec, client: httpx.AsyncClient, token: str | None) -> tuple[dict[str, bytes], list[ProvisionedFile], list[dict]]:
    prefix = f"/repos/{spec.repository}"
    commit = await _get(client, f"{prefix}/git/commits/{spec.revision}", token)
    try:
        tree_sha = commit["tree"]["sha"]
        if commit["sha"] != spec.revision or not isinstance(tree_sha, str) or not _SHA.fullmatch(tree_sha):
            raise BenchmarkError("benchmark_commit_mismatch")
    except (KeyError, TypeError):
        raise BenchmarkError("benchmark_commit_mismatch") from None
    tree = await _get(client, f"{prefix}/git/trees/{tree_sha}?recursive=1", token)
    if (not isinstance(tree, dict) or tree.get("truncated") is not False
            or not isinstance(tree.get("tree"), list) or len(tree["tree"]) > 50_000):
        raise BenchmarkError("benchmark_tree_incomplete")
    entries = {item.get("path"): item for item in tree["tree"]
               if isinstance(item, dict) and isinstance(item.get("path"), str)}
    contents: dict[str, bytes] = {}
    records = []
    for file in [spec.license, *spec.files]:
        entry = entries.get(file.path)
        if (not isinstance(entry, dict) or entry.get("type") != "blob"
                or not isinstance(entry.get("mode"), str)
                or entry["mode"] not in {"100644", "100755"}
                or not isinstance(entry.get("sha"), str) or not _SHA.fullmatch(entry["sha"])
                or type(entry.get("size")) is not int or not 0 <= entry["size"] <= _MAX_FILE_BYTES):
            raise BenchmarkError("benchmark_file_missing_or_unsafe")
        blob = await _get(client, f"{prefix}/git/blobs/{entry['sha']}", token)
        try:
            if blob["sha"] != entry["sha"] or blob["encoding"] != "base64" or not isinstance(blob["content"], str):
                raise BenchmarkError("benchmark_blob_mismatch")
            data = base64.b64decode("".join(blob["content"].split()), validate=True)
        except (KeyError, TypeError, binascii.Error):
            raise BenchmarkError("benchmark_blob_mismatch") from None
        if (len(data) != entry["size"] or _blob_id(data) != entry["sha"]
                or (file.sha256 is not None and _digest(data) != file.sha256)):
            raise BenchmarkError("benchmark_blob_hash_mismatch")
        _checked_text(data)
        contents[file.path] = data
        if sum(len(item) for item in contents.values()) > _MAX_TOTAL_BYTES:
            raise BenchmarkError("benchmark_snapshot_oversize")
        records.append(ProvisionedFile(
            path=file.path, sha256=_digest(data), git_blob_sha=entry["sha"], size_bytes=len(data),
            role="license" if file.path == spec.license.path else "source",
        ))
    if not contents[spec.license.path].strip():
        raise BenchmarkError("benchmark_license_missing")
    return contents, records, _resolve_truth(spec, contents)


def _install(data_dir: Path, spec: BenchmarkSpec, contents: dict[str, bytes], files: list[ProvisionedFile], truth: list[dict]) -> None:
    target = _target(data_dir, spec)
    if target.exists():
        # Never overwrite a corrupt or partial cache; operator can inspect/remove it.
        raise BenchmarkError("benchmark_destination_exists")
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=".benchmark-", dir=data_dir) as temporary:
        staged = Path(temporary) / "snapshot"
        staged.mkdir(mode=0o700)
        for filename, data in contents.items():
            path = staged / filename
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(data)
            path.chmod(0o600)
        provenance = {
            "schema_version": 1, "repository": spec.repository, "revision": spec.revision,
            "manifest_digest": _manifest_digest(spec), "license_spdx": spec.license.spdx,
            "provenance_url": spec.provenance_url,
            "files": [entry.model_dump() for entry in files], "ground_truth": truth,
        }
        (staged / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
        staged.rename(target)


async def provision_benchmarks(
    data_dir: Path, *, manifest_path: Path = MANIFEST_PATH,
    client: httpx.AsyncClient | None = None, offline: bool = False,
) -> list[ProvisionResult]:
    manifest = load_manifest(manifest_path)
    if (any(path.is_symlink() for path in [data_dir, *data_dir.parents])
            or (data_dir.exists() and not data_dir.is_dir())):
        raise BenchmarkError("unsafe_benchmark_destination")
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=15.0, follow_redirects=False, trust_env=False)
    results = []
    try:
        for spec in manifest.benchmarks:
            try:
                try:
                    files, truth = _read_cached(data_dir, spec)
                except (OSError, BenchmarkError):
                    if (data_dir / spec.id).exists() or (data_dir / spec.id).is_symlink():
                        raise BenchmarkError("benchmark_cache_invalid") from None
                    if offline:
                        raise BenchmarkError("benchmark_unavailable_offline") from None
                    contents, files, truth = await _download(spec, http, os.getenv("GITHUB_TOKEN"))
                    _install(data_dir, spec, contents, files, truth)
                results.append(ProvisionResult(
                    id=spec.id, name=spec.name, repository=spec.repository, revision=spec.revision,
                    status="available", expected_cases=len(spec.ground_truth), cases_available=len(truth), files=files,
                ))
            except (OSError, BenchmarkError) as error:
                code = str(error) if isinstance(error, BenchmarkError) else "benchmark_filesystem_unavailable"
                results.append(ProvisionResult(
                    id=spec.id, name=spec.name, repository=spec.repository, revision=spec.revision,
                    status="unavailable", expected_cases=len(spec.ground_truth), error_code=code,
                ))
    finally:
        if owns_client:
            await http.aclose()
    receipt = json.dumps({"schema_version": 1, "benchmarks": [entry.model_dump() for entry in results]}, indent=2) + "\n"
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=data_dir, delete=False) as temporary:
        temporary.write(receipt)
        receipt_path = Path(temporary.name)
    try:
        receipt_path.replace(data_dir / "provisioning.json")
    finally:
        receipt_path.unlink(missing_ok=True)
    return results


def load_benchmark_cases(data_dir: Path, *, manifest_path: Path = MANIFEST_PATH) -> list[BenchmarkCase]:
    """Return only hash-checked, licensed, available cases; unavailable sets stay absent."""
    cases = []
    for spec in load_manifest(manifest_path).benchmarks:
        try:
            _files, truth = _read_cached(data_dir, spec)
        except (OSError, BenchmarkError):
            continue
        for record in truth:
            cases.append(BenchmarkCase(
                **record, benchmark=spec.id, name=spec.name, root=(data_dir / spec.id).resolve(),
                revision=spec.revision,
            ))
    return cases


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["provision"])
    parser.add_argument("--data-dir", type=Path, default=Path("evals/data/upstream"))
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    parser.add_argument("--offline", action="store_true")
    arguments = parser.parse_args()
    results = asyncio.run(provision_benchmarks(
        arguments.data_dir, manifest_path=arguments.manifest, offline=arguments.offline,
    ))
    print(json.dumps({"benchmarks": [item.model_dump() for item in results]}, indent=2))
    raise SystemExit(0 if all(item.status == "available" for item in results) else 2)


if __name__ == "__main__":
    main()
