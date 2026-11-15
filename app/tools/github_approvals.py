"""Fixed-origin GitHub approval reads and separately authenticated PR comments.

This gateway has no branch, commit, push, or merge operations. Posting a review
summary is its only mutation; an ambiguous POST is reconciled by marker on the
next caller-driven attempt, never retried blindly inside this client.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.tools.github import GitHubError, validate_repository

_SHA = re.compile(r"[0-9a-f]{40}\Z")
_HUMAN_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
_ACTOR_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}(?:\[bot\])?\Z")
_MARKER = re.compile(r"<!-- appsec-(?:approval|status):[A-Za-z0-9._:-]{1,256} -->\Z")
MAX_COMMENT_BYTES = 60_000
MAX_COMMENTS = 1_000
MAX_RESPONSE_BYTES = 8_000_000


@dataclass(frozen=True)
class PRIdentity:
    head_sha: str
    base_sha: str
    state: str
    is_draft: bool


def _positive_id(value: object) -> bool:
    return type(value) is int and value > 0


def _pr_path(repository: str, number: int, resource: str) -> str:
    validate_repository(repository)
    if not _positive_id(number):
        raise GitHubError("Invalid pull request number")
    return f"/repos/{repository}/{resource}/{number}"


class GitHubApprovalClient:
    def __init__(
        self, read_token: str, comment_token: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not isinstance(read_token, str) or not read_token:
            raise GitHubError("A GitHub read token is required")
        if comment_token is not None and (not isinstance(comment_token, str) or not comment_token):
            raise GitHubError("Invalid GitHub comment token")
        self._read_token = read_token
        self._comment_token = comment_token
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=30.0, follow_redirects=False)

    async def __aenter__(self) -> GitHubApprovalClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _request(
        self, method: str, path: str, *, token: str,
        params: dict[str, int] | None = None, payload: dict[str, str] | None = None,
    ) -> tuple[Any, bool]:
        if method not in {"GET", "POST"} or not path.startswith("/") or path.startswith("//"):
            raise GitHubError("Invalid GitHub request")
        mutation = method == "POST"
        error_message = (
            "GitHub comment POST outcome unknown; reconcile by marker before retry"
            if mutation else "GitHub approval API transport or JSON failure"
        )
        try:
            async with self._client.stream(
                method, f"https://api.github.com{path}", params=params, json=payload,
                headers={"Authorization": f"Bearer {token}",
                         "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"},
                follow_redirects=False, timeout=30.0,
            ) as response:
                expected = 201 if mutation else 200
                if response.status_code != expected:
                    if mutation:
                        raise GitHubError(error_message)
                    raise GitHubError(
                        f"GitHub approval API request failed (HTTP {response.status_code})"
                    )
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX_RESPONSE_BYTES:
                        raise GitHubError(error_message if mutation else "GitHub response size limit")
                # Never follow Link URLs: explicit page numbers stay at the fixed origin.
                has_next = bool(re.search(r'\brel=["\']?next\b', response.headers.get("link", "")))
                return json.loads(data), has_next
        except (httpx.HTTPError, ValueError):
            raise GitHubError(error_message) from None

    async def get_pr_identity(self, repository: str, pr_number: int) -> PRIdentity:
        path = _pr_path(repository, pr_number, "pulls")
        data, _ = await self._request("GET", path, token=self._read_token)
        try:
            head, base = data["head"]["sha"], data["base"]["sha"]
            state, draft = data["state"], data["draft"]
        except (KeyError, TypeError):
            raise GitHubError("GitHub returned incomplete pull request identity") from None
        if (not isinstance(head, str) or not _SHA.fullmatch(head)
                or not isinstance(base, str) or not _SHA.fullmatch(base)
                or not isinstance(state, str) or state not in {"open", "closed"}
                or type(draft) is not bool):
            raise GitHubError("GitHub returned invalid pull request identity")
        return PRIdentity(head, base, state, draft)

    async def has_write_permission(self, repository: str, login: str) -> bool:
        validate_repository(repository)
        # Bot handles and every non-ASCII/control/path form are rejected before HTTP.
        if not isinstance(login, str) or not _HUMAN_LOGIN.fullmatch(login):
            return False
        data, _ = await self._request(
            "GET", f"/repos/{repository}/collaborators/{login}/permission", token=self._read_token,
        )
        if not isinstance(data, dict) or not isinstance(data.get("user"), dict):
            raise GitHubError("GitHub returned incomplete collaborator identity")
        user = data["user"]
        return (
            isinstance(user.get("login"), str)
            and user["login"].casefold() == login.casefold()
            and user.get("type") == "User"
            and _positive_id(user.get("id"))
            and isinstance(data.get("permission"), str)
            and data["permission"] in {"write", "maintain", "admin"}
        )

    async def post_review_comment(
        self, repository: str, pr_number: int, body: str, marker: str,
    ) -> int:
        path = _pr_path(repository, pr_number, "issues") + "/comments"
        token = self._comment_token
        if token is None:
            raise GitHubError("A separate GitHub comment token is required")
        if not isinstance(body, str) or not body or "\x00" in body:
            raise GitHubError("GitHub comment body exceeds the limit or is invalid")
        try:
            body_bytes = len(body.encode("utf-8"))
        except UnicodeEncodeError:
            raise GitHubError("GitHub comment body exceeds the limit or is invalid") from None
        if body_bytes > MAX_COMMENT_BYTES:
            raise GitHubError("GitHub comment body exceeds the limit or is invalid")
        if (not isinstance(marker, str) or not _MARKER.fullmatch(marker)
                or marker not in body.splitlines()):
            raise GitHubError("GitHub comment marker is invalid or missing")
        actor, _ = await self._request("GET", "/user", token=token)
        if (not isinstance(actor, dict) or not _positive_id(actor.get("id"))
                or not isinstance(actor.get("login"), str)
                or not _ACTOR_LOGIN.fullmatch(actor["login"])
                or not isinstance(actor.get("type"), str)
                or actor["type"] not in {"User", "Bot"}):
            raise GitHubError("GitHub returned invalid comment actor identity")
        actor_id = actor["id"]
        matches: list[int] = []
        for page in range(1, MAX_COMMENTS // 100 + 1):
            comments, has_next = await self._request(
                "GET", path, token=token, params={"per_page": 100, "page": page},
            )
            if not isinstance(comments, list) or len(comments) > 100:
                raise GitHubError("GitHub returned an invalid comment page")
            for comment in comments:
                if (not isinstance(comment, dict) or not isinstance(comment.get("body"), str)
                        or not isinstance(comment.get("user"), dict)
                        or not _positive_id(comment.get("id"))):
                    raise GitHubError("GitHub returned incomplete comment metadata")
                if (comment["user"].get("id") == actor_id
                        and type(comment["user"].get("id")) is int
                        and marker in comment["body"].splitlines()):
                    matches.append(comment["id"])
            if len(comments) < 100 and not has_next:
                break
        else:
            raise GitHubError("Comment history limit reached; refusing an incomplete deduplication")
        if matches:
            return min(matches)
        posted, _ = await self._request("POST", path, token=token, payload={"body": body})
        if (not isinstance(posted, dict) or not _positive_id(posted.get("id"))
                or not isinstance(posted.get("user"), dict)
                or not _positive_id(posted["user"].get("id"))
                or posted["user"].get("id") != actor_id):
            raise GitHubError(
                "GitHub comment POST outcome unknown; reconcile by marker before retry"
            )
        return posted["id"]
