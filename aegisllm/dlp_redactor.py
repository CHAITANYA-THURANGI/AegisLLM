"""Real-time Data Loss Prevention (DLP), PII, and secret redaction engine.

Uses checksum validators (Luhn for payment cards, Verhoeff for Aadhaar) and
high-precision patterns to avoid false positives on harmless dates or IDs.
"""

from __future__ import annotations

import math
import re
from typing import Callable

from pydantic import BaseModel, Field

# Verhoeff tables for 12-digit Aadhaar validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(number_str: str) -> bool:
    digits = re.sub(r"\D", "", number_str)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", number_str)]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, val in enumerate(digits):
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())


class RedactionHit(BaseModel):
    entity_type: str
    masked_preview: str
    start: int
    end: int
    severity: str


class DlpResult(BaseModel):
    redacted_text: str
    hits: list[RedactionHit] = Field(default_factory=list)
    redacted_count: int = 0
    entities_found: list[str] = Field(default_factory=list)


_PATTERNS: list[tuple[str, str, re.Pattern[str], Callable[[str], bool] | None]] = [
    (
        "PRIVATE_KEY_BLOCK",
        "critical",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{10,4000}?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        None,
    ),
    (
        "AWS_ACCESS_KEY",
        "critical",
        re.compile(r"\b(?:AKIA|ASIA|AROA)[0-9A-Z]{16}\b"),
        None,
    ),
    (
        "GITHUB_TOKEN",
        "critical",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,255}\b"),
        None,
    ),
    (
        "OPENAI_API_KEY",
        "critical",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,160}\b"),
        None,
    ),
    (
        "GOOGLE_API_KEY",
        "critical",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        None,
    ),
    (
        "DATABASE_URL",
        "critical",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@]+:[^\s@]+@[^\s/]+(?:/[^\s]*)?"),
        None,
    ),
    (
        "JWT_TOKEN",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        None,
    ),
    (
        "BEARER_SECRET",
        "high",
        re.compile(r"(?i)\b(?:bearer|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-.]{14,})['\"]?"),
        lambda val: _shannon_entropy(val) >= 3.0,
    ),
    (
        "CREDIT_CARD",
        "high",
        re.compile(r"(?<!\d)(?:\d[ -]*?){13,16}(?!\d)"),
        luhn_valid,
    ),
    (
        "IN_AADHAAR",
        "high",
        re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
        verhoeff_valid,
    ),
    (
        "IN_PAN",
        "high",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        None,
    ),
    (
        "US_SSN",
        "high",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        None,
    ),
    (
        "PHONE_NUMBER",
        "medium",
        re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}\b|\+1[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}\b"),
        None,
    ),
    (
        "EMAIL_ADDRESS",
        "medium",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        None,
    ),
]


def _mask_preview(raw: str) -> str:
    clean = raw.strip()
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}***{clean[-2:]}"


def redact_sensitive_data(text: str, *, strict: bool = True) -> DlpResult:
    """Scan and deterministically mask PII and secrets without storing raw secrets in audit records."""
    if not text:
        return DlpResult(redacted_text="")

    spans: list[tuple[int, int, str, str, str]] = []
    for entity_type, severity, pattern, validator in _PATTERNS:
        if not strict and severity == "medium":
            continue
        for match in pattern.finditer(text):
            raw = match.group(1) if match.lastindex and entity_type == "BEARER_SECRET" else match.group(0)
            start, end = match.span()
            if validator is not None and not validator(raw):
                continue
            # Avoid overlapping spans with already matched higher-severity rule
            if any(not (end <= s or start >= e) for s, e, _, _, _ in spans):
                continue
            spans.append((start, end, entity_type, severity, raw))

    spans.sort(key=lambda item: item[0])
    if not spans:
        return DlpResult(redacted_text=text)

    out_parts: list[str] = []
    hits: list[RedactionHit] = []
    cursor = 0
    for start, end, entity_type, severity, raw in spans:
        out_parts.append(text[cursor:start])
        token = f"[REDACTED:{entity_type}]"
        out_parts.append(token)
        cursor = end
        hits.append(
            RedactionHit(
                entity_type=entity_type,
                masked_preview=_mask_preview(raw),
                start=start,
                end=end,
                severity=severity,
            )
        )
    out_parts.append(text[cursor:])

    unique_entities = list(dict.fromkeys(h.entity_type for h in hits))
    return DlpResult(
        redacted_text="".join(out_parts),
        hits=hits,
        redacted_count=len(hits),
        entities_found=unique_entities,
    )
