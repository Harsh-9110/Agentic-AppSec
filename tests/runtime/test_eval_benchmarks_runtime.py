"""Provisioning-only fixtures; these synthetic bytes never enter benchmark metrics."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from evals.benchmarks import (
    BenchmarkError, load_benchmark_cases, load_manifest, provision_benchmarks,
)

REVISION, TREE = "a" * 40, "b" * 40
SOURCE = b"# Mock transport fixture only\ndanger(user_input)\n"
LICENSE = b"Fixture license bytes used only in transport unit tests.\n"


def git_blob(data: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\x00" + data, usedforsecurity=False,
    ).hexdigest()


def fixture_manifest() -> dict:
    return {
        "schema_version": 1, "scope": "Synthetic transport-test fixture, not evaluated upstream data.",
        "benchmarks": [{
            "id": "juice-shop", "name": "Fixture only", "repository": "juice-shop/juice-shop",
            "revision": REVISION, "release": "fixture", "provenance_url": "https://github.com/juice-shop/juice-shop",
            "license": {"spdx": "MIT", "path": "LICENSE", "sha256": None},
            "files": [{"path": "routes/fixture.py", "sha256": None}],
            "ground_truth": [{
                "id": "fixture-case", "file": "routes/fixture.py", "cwe": "CWE-95",
                "verdict": "true_positive", "line_anchor": "danger(user_input)",
                "requires": ["user_input"], "reasoning": "Synthetic unit-test transport example only.",
                "review_url": "https://github.com/juice-shop/juice-shop",
            }],
        }],
    }


class FakeBenchmarkGitHub:
    def __init__(self):
        self.files = {"LICENSE": LICENSE, "routes/fixture.py": SOURCE}
        self.entries = [{"path": filename, "mode": "100644", "type": "blob",
                         "sha": git_blob(data), "size": len(data)}
                        for filename, data in self.files.items()]
        self.requests: list[httpx.Request] = []
        self.truncated = False
        self.tamper_blob = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method != "GET" or request.url.host != "api.github.com":
            raise AssertionError("Provisioning is fixed-origin and read-only")
        prefix = "/repos/juice-shop/juice-shop/git/"
        if request.url.path == prefix + "commits/" + REVISION:
            return httpx.Response(200, json={"sha": REVISION, "tree": {"sha": TREE}})
        if request.url.path == prefix + "trees/" + TREE:
            return httpx.Response(200, json={"truncated": self.truncated, "tree": self.entries})
        for data in self.files.values():
            if request.url.path == prefix + "blobs/" + git_blob(data):
                actual = b"X" * len(data) if self.tamper_blob else data
                return httpx.Response(200, json={
                    "sha": git_blob(data), "encoding": "base64",
                    "content": base64.b64encode(actual).decode(),
                })
        raise AssertionError("Unexpected benchmark URL")


class BenchmarkProvisionRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.data_dir = self.directory / "upstream"
        self.manifest = self.directory / "fixture-manifest.json"
        self.spec = fixture_manifest()
        self.write_manifest()
        self.api = FakeBenchmarkGitHub()

    def write_manifest(self) -> None:
        self.manifest.write_text(json.dumps(self.spec), encoding="utf-8")

    async def provision(self, **kwargs):
        async with httpx.AsyncClient(transport=httpx.MockTransport(self.api)) as client:
            result = await provision_benchmarks(
                self.data_dir, manifest_path=self.manifest, client=client, **kwargs,
            )
            self.assertFalse(client.is_closed)
            return result

    async def test_actual_bytes_hashes_license_and_ground_truth_are_preserved(self) -> None:
        result = await self.provision()
        self.assertEqual(result[0].status, "available")
        self.assertEqual(result[0].cases_available, 1)
        root = self.data_dir / "juice-shop"
        self.assertEqual((root / "LICENSE").read_bytes(), LICENSE)
        self.assertEqual((root / "routes/fixture.py").read_bytes(), SOURCE)
        source_record = next(item for item in result[0].files if item.role == "source")
        self.assertEqual(source_record.sha256, hashlib.sha256(SOURCE).hexdigest())
        self.assertEqual(source_record.git_blob_sha, git_blob(SOURCE))
        cases = load_benchmark_cases(self.data_dir, manifest_path=self.manifest)
        self.assertEqual(len(cases), 1)
        self.assertEqual((cases[0].line, cases[0].end_line), (2, 2))
        self.assertEqual(cases[0].source_sha256, source_record.sha256)
        receipt = json.loads((self.data_dir / "provisioning.json").read_text())
        self.assertEqual(receipt["benchmarks"][0]["status"], "available")

    async def test_offline_missing_data_is_unavailable_not_a_clean_empty_benchmark(self) -> None:
        result = await self.provision(offline=True)
        self.assertEqual(result[0].status, "unavailable")
        self.assertEqual(result[0].expected_cases, 1)
        self.assertEqual(result[0].cases_available, 0)
        self.assertEqual(result[0].files, [])
        self.assertEqual(self.api.requests, [])
        self.assertEqual(load_benchmark_cases(self.data_dir, manifest_path=self.manifest), [])

    async def test_valid_cache_is_reused_without_network_and_survives_restart(self) -> None:
        await self.provision()
        self.api.requests.clear()
        result = await self.provision(offline=True)
        self.assertEqual(result[0].status, "available")
        self.assertEqual(self.api.requests, [])
        self.assertEqual(len(load_benchmark_cases(self.data_dir, manifest_path=self.manifest)), 1)

    async def test_cached_source_tampering_fails_hash_validation_and_is_not_overwritten(self) -> None:
        await self.provision()
        source = self.data_dir / "juice-shop/routes/fixture.py"
        source.write_text("tampered source", encoding="utf-8")
        self.api.requests.clear()
        result = await self.provision()
        self.assertEqual(result[0].status, "unavailable")
        self.assertEqual(result[0].error_code, "benchmark_cache_invalid")
        self.assertEqual(self.api.requests, [])
        self.assertEqual(source.read_text(), "tampered source")
        self.assertEqual(load_benchmark_cases(self.data_dir, manifest_path=self.manifest), [])

    async def test_missing_full_license_prevents_any_source_installation(self) -> None:
        self.api.entries = [entry for entry in self.api.entries if entry["path"] != "LICENSE"]
        result = await self.provision()
        self.assertEqual(result[0].status, "unavailable")
        self.assertFalse((self.data_dir / "juice-shop").exists())

    async def test_symlink_blob_and_truncated_tree_are_rejected(self) -> None:
        for mode, truncated in [("120000", False), ("100644", True)]:
            with self.subTest(mode=mode, truncated=truncated):
                self.api = FakeBenchmarkGitHub()
                self.api.entries[0]["mode"] = mode
                self.api.truncated = truncated
                result = await self.provision()
                self.assertEqual(result[0].status, "unavailable")
                self.assertFalse((self.data_dir / "juice-shop").exists())

    async def test_downloaded_git_blob_hash_and_optional_expected_sha256_are_enforced(self) -> None:
        self.api.tamper_blob = True
        result = await self.provision()
        self.assertEqual(result[0].error_code, "benchmark_blob_hash_mismatch")
        self.api = FakeBenchmarkGitHub()
        self.spec["benchmarks"][0]["files"][0]["sha256"] = "e" * 64
        self.write_manifest()
        result = await self.provision()
        self.assertEqual(result[0].error_code, "benchmark_blob_hash_mismatch")
        self.assertFalse((self.data_dir / "juice-shop").exists())

    async def test_ambiguous_or_missing_ground_truth_anchor_does_not_activate_labels(self) -> None:
        for anchor in ["missing_call()", ""]:
            with self.subTest(anchor=anchor):
                self.spec = fixture_manifest()
                self.spec["benchmarks"][0]["ground_truth"][0]["line_anchor"] = anchor or "user_input"
                if not anchor:
                    self.api.files["routes/fixture.py"] = b"user_input\nuser_input\n"
                    self.api.entries[1].update(
                        sha=git_blob(self.api.files["routes/fixture.py"]),
                        size=len(self.api.files["routes/fixture.py"]),
                    )
                self.write_manifest()
                result = await self.provision()
                self.assertEqual(result[0].error_code, "ground_truth_anchor_changed")
                self.assertFalse((self.data_dir / "juice-shop").exists())

    async def test_required_safe_control_context_must_be_present(self) -> None:
        truth = self.spec["benchmarks"][0]["ground_truth"][0]
        truth.update(verdict="false_positive", requires=["parameter_binding_required"])
        self.write_manifest()
        result = await self.provision()
        self.assertEqual(result[0].error_code, "ground_truth_context_changed")
        self.assertFalse((self.data_dir / "juice-shop").exists())

    async def test_forbidden_rate_limit_and_redirect_are_explicit_and_not_followed(self) -> None:
        for status in [301, 403, 429]:
            with self.subTest(status=status):
                calls = []

                def response(request, *, _calls=calls, _status=status):
                    _calls.append(request)
                    return httpx.Response(_status, headers={"Location": "https://evil.invalid/token"},
                                          text="private-token response body")

                async with httpx.AsyncClient(transport=httpx.MockTransport(response), follow_redirects=True) as client:
                    results = await provision_benchmarks(self.data_dir, manifest_path=self.manifest, client=client)
                self.assertEqual(results[0].error_code, f"github_http_{status}")
                self.assertEqual(len(calls), 1)
                self.assertNotIn("private-token", results[0].model_dump_json())

    async def test_transport_and_invalid_json_failures_do_not_claim_available(self) -> None:
        def timeout(request):
            raise httpx.ReadTimeout("private-token", request=request)

        for respond, code in [(timeout, "github_transport_unavailable"),
                              (lambda _: httpx.Response(200, text="not JSON"), "invalid_benchmark_json")]:
            with self.subTest(code=code):
                async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
                    results = await provision_benchmarks(self.data_dir, manifest_path=self.manifest, client=client)
                self.assertEqual(results[0].error_code, code)

    async def test_symlink_destination_is_rejected_without_writing_outside(self) -> None:
        external = self.directory / "outside"
        external.mkdir()
        self.data_dir.symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(BenchmarkError, "unsafe_benchmark_destination"):
            await self.provision()
        self.assertEqual(list(external.iterdir()), [])
        self.assertEqual(self.api.requests, [])

    async def test_environment_token_is_used_only_for_fixed_origin_requests(self) -> None:
        with patch.dict("os.environ", {"GITHUB_TOKEN": "test-only-token"}):
            await self.provision()
        self.assertTrue(all(request.headers.get("Authorization") == "Bearer test-only-token" for request in self.api.requests))
        self.assertTrue(all(request.url.host == "api.github.com" for request in self.api.requests))


class BenchmarkManifestRuntimeTests(unittest.TestCase):
    def test_real_manifest_pins_full_official_commit_ids_and_honest_missing_hashes(self) -> None:
        manifest = load_manifest()
        self.assertEqual({spec.repository for spec in manifest.benchmarks},
                         {"juice-shop/juice-shop", "digininja/DVWA"})
        self.assertEqual(manifest.benchmarks[0].revision, "266448aba68cd8ba5915f526a128da4fa7bc3f9f")
        self.assertEqual(manifest.benchmarks[1].revision, "a96943dc1f52f390ee5df72144660636c4b7dd06")
        self.assertEqual(sum(len(spec.ground_truth) for spec in manifest.benchmarks), 6)
        for spec in manifest.benchmarks:
            self.assertIsNone(spec.license.sha256)
            self.assertTrue(all(file.sha256 is None for file in spec.files))

    def test_manifest_rejects_path_traversal_unapproved_repos_and_floating_refs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bad.json"
            for mutate in [
                lambda spec: spec["benchmarks"][0]["files"][0].update(path="../escape.py"),
                lambda spec: spec["benchmarks"][0].update(repository="attacker/repo"),
                lambda spec: spec["benchmarks"][0].update(revision="master"),
            ]:
                data = copy.deepcopy(fixture_manifest())
                mutate(data)
                path.write_text(json.dumps(data))
                with self.assertRaises(BenchmarkError):
                    load_manifest(path)


if __name__ == "__main__":
    unittest.main()

