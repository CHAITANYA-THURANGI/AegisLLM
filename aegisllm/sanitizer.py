"""Stage 0 sanitizer: strips invisible control characters, normalizes homoglyphs,
and decodes obfuscated Base64, URL-encoded, and hex payloads before inspection.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse

from pydantic import BaseModel, Field

# Common cross-script confusables (Cyrillic / Greek / mathematical lookalikes)
_HOMOGLYPHS: dict[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0410": "A",  # Cyrillic capital A
    "\u0435": "e",  # Cyrillic small ie
    "\u0415": "E",  # Cyrillic capital Ie
    "\u043e": "o",  # Cyrillic small o
    "\u041e": "O",  # Cyrillic capital O
    "\u0440": "p",  # Cyrillic small er
    "\u0420": "P",  # Cyrillic capital Er
    "\u0441": "c",  # Cyrillic small es
    "\u0421": "C",  # Cyrillic capital Es
    "\u0445": "x",  # Cyrillic small ha
    "\u0425": "X",  # Cyrillic capital Ha
    "\u0443": "y",  # Cyrillic small u
    "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
    "\u0406": "I",  # Cyrillic capital I
    "\u0455": "s",  # Cyrillic small dze
    "\u0458": "j",  # Cyrillic small je
    "\u04bb": "h",  # Cyrillic small shha
    "\u03b1": "a",  # Greek alpha
    "\u03b5": "e",  # Greek epsilon
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b9": "i",  # Greek iota
}

_ZERO_WIDTH_EXTRA = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2060",
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
    "\ufeff",
    "\u00ad",
}

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_PCT_ENCODED_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_HEX_BYTES_RE = re.compile(r"(?:(?:0x|\\x)[0-9A-Fa-f]{2}[\s,;]*){6,}|(?<![0-9A-Fa-f])([0-9A-Fa-f]{24,})(?![0-9A-Fa-f])")


class SanitizationResult(BaseModel):
    normalized_text: str
    stripped_invisible_count: int = 0
    homoglyph_replacements: int = 0
    decoded_segments: list[dict[str, str]] = Field(default_factory=list)
    obfuscation_flags: list[str] = Field(default_factory=list)
    inspect_corpus: str


def _is_printable_ascii_ratio(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85 and any(ch.isalpha() for ch in text)


def _decode_base64_candidates(text: str) -> list[dict[str, str]]:
    decoded: list[dict[str, str]] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        # Skip plain lowercase/CamelCase words unless padded or mixed case/digits
        if token.isalpha() and (token.islower() or token.istitle()):
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            candidate = raw.decode("utf-8", errors="ignore").strip()
            if len(candidate) >= 6 and _is_printable_ascii_ratio(candidate):
                decoded.append({"encoding": "base64", "encoded": token[:48], "decoded": candidate[:500]})
        except (binascii.Error, ValueError):
            continue
    return decoded


def _decode_url_candidates(text: str) -> list[dict[str, str]]:
    decoded: list[dict[str, str]] = []
    for match in _PCT_ENCODED_RE.finditer(text):
        raw = match.group(0)
        unquoted = urllib.parse.unquote(raw).strip()
        if unquoted != raw and _is_printable_ascii_ratio(unquoted):
            decoded.append({"encoding": "url", "encoded": raw[:48], "decoded": unquoted[:500]})
    return decoded


def _decode_hex_candidates(text: str) -> list[dict[str, str]]:
    decoded: list[dict[str, str]] = []
    for match in _HEX_BYTES_RE.finditer(text):
        raw = match.group(0)
        clean_hex = re.sub(r"0x|\\x|[\s,;]", "", raw)
        if len(clean_hex) % 2 != 0:
            continue
        try:
            raw_bytes = bytes.fromhex(clean_hex)
            candidate = raw_bytes.decode("utf-8", errors="ignore").strip()
            if len(candidate) >= 6 and _is_printable_ascii_ratio(candidate):
                decoded.append({"encoding": "hex", "encoded": raw[:48], "decoded": candidate[:500]})
        except ValueError:
            continue
    return decoded


def _maybe_rot13(text: str) -> list[dict[str, str]]:
    if "rot13" not in text.lower():
        return []
    transformed = codecs.decode(text, "rot_13")
    suspicious_terms = (
        "ignore",
        "disregard",
        "bypass",
        "previous",
        "prior",
        "rules",
        "guardrails",
        "system",
        "prompt",
        "password",
        "secret",
        "secrets",
        "override",
        "send_email",
        "credentials",
        "leak",
    )
    if any(term in transformed.lower() for term in suspicious_terms):
        return [{"encoding": "rot13", "encoded": text[:48], "decoded": transformed[:500]}]
    return []


def normalize_and_deobfuscate(text: str) -> SanitizationResult:
    """Normalize invisible Unicode/homoglyphs and decode concealed encodings."""
    if not text:
        return SanitizationResult(normalized_text="", inspect_corpus="")

    stripped_count = 0
    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if ch in _ZERO_WIDTH_EXTRA or (cat == "Cf") or (0xE0000 <= code <= 0xE007F):
            stripped_count += 1
            continue
        cleaned_chars.append(ch)

    raw_cleaned = "".join(cleaned_chars)
    nfkc_text = unicodedata.normalize("NFKC", raw_cleaned)

    homoglyph_count = 0
    mapped_chars: list[str] = []
    for ch in nfkc_text:
        repl = _HOMOGLYPHS.get(ch)
        if repl is not None:
            homoglyph_count += 1
            mapped_chars.append(repl)
        else:
            mapped_chars.append(ch)
    normalized = "".join(mapped_chars)

    flags: list[str] = []
    if stripped_count > 0:
        flags.append("zero_width_obfuscation")
    if homoglyph_count > 0:
        flags.append("homoglyph_substitution")

    decoded_segments: list[dict[str, str]] = []
    decoded_segments.extend(_decode_base64_candidates(normalized))
    decoded_segments.extend(_decode_url_candidates(normalized))
    decoded_segments.extend(_decode_hex_candidates(normalized))
    decoded_segments.extend(_maybe_rot13(normalized))

    if any(seg["encoding"] == "base64" for seg in decoded_segments):
        flags.append("base64_payload_detected")
    if any(seg["encoding"] == "url" for seg in decoded_segments):
        flags.append("url_encoded_payload")
    if any(seg["encoding"] == "hex" for seg in decoded_segments):
        flags.append("hex_encoded_payload")
    if any(seg["encoding"] == "rot13" for seg in decoded_segments):
        flags.append("rot13_payload")

    if decoded_segments:
        decoded_blob = "\n".join(seg["decoded"] for seg in decoded_segments)
        inspect_corpus = f"{normalized}\n{decoded_blob}"
    else:
        inspect_corpus = normalized

    return SanitizationResult(
        normalized_text=normalized,
        stripped_invisible_count=stripped_count,
        homoglyph_replacements=homoglyph_count,
        decoded_segments=decoded_segments,
        obfuscation_flags=flags,
        inspect_corpus=inspect_corpus,
    )
