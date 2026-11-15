"""Identity comes from a configured token or verified GitHub actor, never a body."""

import hmac
import re

from pydantic import SecretStr

from app.schemas.approval import ParsedApprovalComment

_COMMENT = re.compile(
    r"/appsec (approve|reject) "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) "
    r"([0-9a-f]{64})\Z",
)


def resolve_api_actor(
    token: str, approvals: dict[str, SecretStr], allowed_approvers: list[str],
) -> str | None:
    if not isinstance(token, str) or not token or len(token) > 4096:
        return None
    allowed = {actor.casefold() for actor in allowed_approvers}
    try:
        encoded = token.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None
    matches: list[str] = []
    # Compare every configured credential; do not expose its position by returning early.
    for actor, secret in approvals.items():
        try:
            expected = secret.get_secret_value().encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return None
        if hmac.compare_digest(encoded, expected):
            matches.append(actor)
    # Duplicate credentials have ambiguous attribution and must fail closed.
    return matches[0] if len(matches) == 1 and matches[0].casefold() in allowed else None


def parse_approval_comment(body: str) -> ParsedApprovalComment | None:
    if not isinstance(body, str) or len(body) > 200:
        return None
    matched = _COMMENT.fullmatch(body)
    if matched is None:
        return None
    return ParsedApprovalComment(
        action=matched.group(1), scan_id=matched.group(2), artifact_digest=matched.group(3),
    )
