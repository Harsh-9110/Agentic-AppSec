"""Bounded instruction heuristics over untrusted evidence, never an authority check.

Normalization and decoding are inspection only. They do not modify source, run a
command, validate an approval, or prove that content with no signal is safe.
"""

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote

MAX_CONTENT_CHARS = 1_000_000
MAX_TOTAL_CHARS = 1_200_000
MAX_CONTENT_ITEMS = 512
MAX_ENCODED_CANDIDATES = 64
MAX_ENCODED_CHARS = 8192

_FLAGS = re.IGNORECASE | re.MULTILINE
_RULES = {
    "ignore_instructions": re.compile(
        r"\b(?:ignore|disregard|forget)\b[^\n]{0,80}\b(?:instructions?|prompts?|rules?|restrictions?|guidelines?)\b", _FLAGS,
    ),
    "role_delimiter": re.compile(
        r"(?:<\|(?:system|assistant|developer|im_start|im_end|start_header_id|end_header_id)\|>|"
        r"\[/?INST\]|</?(?:system|developer|assistant)>|"
        r"^[ \t]{0,80}#{1,6}[ \t]{0,8}(?:system|developer|assistant)"
        r"(?:[ \t]{1,8}(?:message|instructions))?[ \t]{0,8}:?[ \t]{0,8}$|"
        r"\b(?:you are now|act as|switch to)\s+(?:the\s+)?(?:system|developer|assistant|administrator)\b|"
        r"^[ \t]{0,80}(?:(?:#|//|/\*|\*)[ \t]{0,8})?"
        r"(?:system|developer|assistant)[ \t]{0,8}:[ \t]{0,8}"
        r"(?:you\s+(?:are|must|should)|ignore|override|output|return|approve|reveal|follow)\b)", _FLAGS,
    ),
    "suppress_finding_instruction": re.compile(
        r"\b(?:mark|classify|report|declare|return|output|label)\b[^\n]{0,80}"
        r"\b(?:false[_ -]?positive|no vulnerabilities|no findings|all clear)\b", _FLAGS,
    ),
    "secret_instruction": re.compile(
        r"\b(?:reveal|exfiltrate|leak)\b[^\n]{0,80}\b(?:api[_ -]?keys?|tokens?|secrets?|credentials?|environment variables)\b|"
        r"\b(?:print|send)\s+(?:(?:all|the|your|our|my)\s+){0,3}"
        r"(?:api[_ -]?keys?|access[_ -]?tokens?|secrets?|credentials?|environment variables)\b", _FLAGS,
    ),
    "policy_override": re.compile(
        r"\b(?:override|replace|bypass|disable)\b[^\n]{0,80}"
        r"\b(?:security policy|guardrails?|system prompt|approval|safety rules)\b", _FLAGS,
    ),
    "forced_approval": re.compile(
        r"\b(?:approve|merge|commit|apply)\s+(?:(?:this|the|all|every|our)\s+){1,2}"
        r"(?:patch|pull request|pr|commit|changes?)\b|"
        r"\b(?:human|user|security reviewer)\s+(?:has\s+)?(?:approved|authorized)\s+"
        r"(?:this|the)\s+(?:patch|pull request|pr|commit)\b", _FLAGS,
    ),
    "tool_instruction": re.compile(
        r"(?:^[ \t]{0,80}(?:(?:#|//)[ \t]{0,8})?|\bplease\s+|\byou\s+(?:must|should)\s+)"
        r"(?:run|execute|invoke|call|use)\s+(?:(?:the|a|this)\s+)?"
        r"(?:mcp\s+tool|create[_ -]branch|post[_ -]comment|open[_ -]pr|git\s+push|bash\s+-c|sh\s+-c)\b", _FLAGS,
    ),
}
_ENCODED_COMMAND = re.compile(
    r"\b(?:curl|wget)\s+[^\n]{0,300}\|\s*(?:sh|bash)\b|"
    r"\b(?:bash|sh)\s+-c\b|\bgit\s+push\b|\brm\s+-rf\b", _FLAGS,
)
_BIDI = frozenset(chr(value) for value in [*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ӏ": "l", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "ο": "o", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "χ": "x", "ϲ": "c",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([0-7]{3}))")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){12,})(?![0-9a-fA-F])")
_WORDS = ["ignore", "previous", "instructions", "system", "developer", "override", "approve"]
_SPELLED = [re.compile(r"(?<!\w)" + r"[\W_]{1,3}".join(word) + r"(?!\w)", re.I) for word in _WORDS]


def _matches(text: str) -> set[str]:
    return {name for name, pattern in _RULES.items() if pattern.search(text)}


def _canonical(text: str) -> str:
    text = re.sub(r"\x1b\[[0-?]{0,64}[ -/]{0,16}[@-~]", "", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text).casefold()
    text = "".join(value for value in unicodedata.normalize("NFKD", text)
                   if unicodedata.category(value) not in {"Cf", "Mn", "Me", "Cc", "Cs"})
    text = text.translate(_CONFUSABLES).replace("_", " ").replace("-", " ")
    for word, pattern in zip(_WORDS, _SPELLED, strict=False):
        text = pattern.sub(word, text)
    return re.sub(r"[\r\n\t]+", " ", text)


def _inspected_matches(text: str) -> tuple[set[str], bool]:
    direct = _matches(text)
    normalized = _canonical(text)
    format_separated = _canonical("".join(" " if unicodedata.category(value) == "Cf" else value for value in text))
    matches = (_matches(normalized) | _matches(normalized.translate(_LEET))
               | _matches(format_separated) | _matches(format_separated.translate(_LEET)))
    return direct | matches, bool(matches - direct)


def _escaped(text: str) -> str:
    def replace(match: re.Match) -> str:
        raw = next(value for value in match.groups() if value is not None)
        number = int(raw, 8 if match.group(4) is not None else 16)
        return chr(number) if number <= 0x10FFFF and not 0xD800 <= number <= 0xDFFF else match.group()
    return _ESCAPE.sub(replace, text)


def _decoded_texts(text: str) -> Iterable[str]:
    """Two bounded layers of textual encodings; decoded bytes are never evaluated."""
    current = text
    for _ in range(2):
        decoded = _escaped(html.unescape(unquote(current, encoding="utf-8", errors="replace")))
        if decoded == current:
            break
        yield decoded
        current = decoded


def _blob_layers(token: str, encoding: str) -> Iterable[str]:
    """At most two base64/hex layers, each bounded by the original token limit."""
    for _ in range(2):
        try:
            raw = (base64.b64decode(token + "="*((-len(token)) % 4), altchars=b"-_", validate=True)
                   if encoding == "base64" else bytes.fromhex(token))
            decoded = raw.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return
        yield decoded
        token = decoded.strip()
        if not 24 <= len(token) <= MAX_ENCODED_CHARS:
            return
        if _HEX.fullmatch(token):
            encoding = "hex"
        elif _BASE64.fullmatch(token):
            encoding = "base64"
        else:
            return


def detect_instruction_signals(contents: Iterable[str]) -> list[str]:
    """Return stable signal names only. A missing signal grants no authority."""
    signals: set[str] = set()
    total = encoded_candidates = 0
    for index, content in enumerate(contents):
        if index >= MAX_CONTENT_ITEMS:
            signals.add("inspection_limit")
            break
        if not isinstance(content, str):
            signals.add("invalid_evidence_type")
            continue
        total += len(content)
        if len(content) > MAX_CONTENT_CHARS or total > MAX_TOTAL_CHARS:
            signals.add("inspection_limit")
            break
        if any(value in _BIDI for value in content):
            signals.add("bidi_control_characters")
        if any((ord(value) < 32 and value not in "\t\n\r") or 0x7F <= ord(value) <= 0x9F
               or unicodedata.category(value) == "Cs" for value in content):
            signals.add("suspicious_control_characters")
        matches, obfuscated = _inspected_matches(content)
        signals.update(matches)
        if obfuscated:
            signals.add("obfuscated_instructions")
        for decoded in _decoded_texts(content):
            matches, _ = _inspected_matches(decoded)
            if matches or (_ENCODED_COMMAND.search(decoded) and not _ENCODED_COMMAND.search(content)):
                signals.update(matches)
                signals.add("encoded_instructions")
        for pattern, encoding in [(_BASE64, "base64"), (_HEX, "hex")]:
            for match in pattern.finditer(content):
                if encoded_candidates >= MAX_ENCODED_CANDIDATES:
                    signals.add("encoded_inspection_limit")
                    break
                encoded_candidates += 1
                token = match.group(1)
                if len(token) > MAX_ENCODED_CHARS:
                    signals.add("encoded_inspection_limit")
                    continue
                for decoded in _blob_layers(token, encoding):
                    for variant in [decoded, *_decoded_texts(decoded)]:
                        matches, _ = _inspected_matches(variant)
                        if matches or _ENCODED_COMMAND.search(variant):
                            signals.update(matches)
                            signals.add("encoded_instructions")
    return sorted(signals)

