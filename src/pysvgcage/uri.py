"""URI lexical inspection helpers for SVG attributes."""
from __future__ import annotations

import base64
import binascii
import html
import unicodedata
from typing import Optional, Tuple

from .policy import SvgPolicy

DANGEROUS_URI_SCHEMES = frozenset({"javascript", "vbscript", "data", "file", "blob"})
SAFE_RASTER_DATA_TYPES = frozenset({"image/png", "image/jpeg", "image/webp"})


def valid_fragment_identifier(value: str, max_length: int = 128) -> bool:
    if not value or len(value) > max_length:
        return False
    first = value[0]
    if not (("a" <= first <= "z") or ("A" <= first <= "Z") or first == "_"):
        return False
    for character in value[1:]:
        if ("a" <= character <= "z") or ("A" <= character <= "Z") or ("0" <= character <= "9") or character in "_.:-":
            continue
        return False
    return True


def _decode_entities_deep(value: str, rounds: int = 4) -> str:
    current = value
    for _round in range(rounds):
        if "&" not in current:
            break
        decoded = html.unescape(current)
        if decoded == current:
            break
        current = decoded
    return current


def _percent_decode_once(value: str) -> str:
    if "%" not in value:
        return value
    output = []
    index = 0
    while index < len(value):
        if (
            value[index] == "%"
            and index + 2 < len(value)
            and value[index + 1] in "0123456789abcdefABCDEF"
            and value[index + 2] in "0123456789abcdefABCDEF"
        ):
            output.append(chr(int(value[index + 1:index + 3], 16)))
            index += 3
        else:
            output.append(value[index])
            index += 1
    return "".join(output)


def _security_text(value: str) -> str:
    """Canonicalize a URI for hostile-scheme detection only."""

    decoded = _percent_decode_once(_decode_entities_deep(value))
    output = []
    for character in decoded.lower():
        codepoint = ord(character)
        if codepoint <= 0x20 or 0x7F <= codepoint <= 0x9F or character.isspace() or unicodedata.category(character) == "Cf":
            continue
        output.append(character)
    return "".join(output)


def extract_scheme(value: str) -> Optional[str]:
    """Extract a syntactically valid URI scheme, or None for relative text."""

    for index, character in enumerate(value):
        if character in "/?#":
            return None
        if character == ":":
            candidate = value[:index]
            if not candidate or not (("a" <= candidate[0] <= "z") or ("A" <= candidate[0] <= "Z")):
                return ""
            for part in candidate[1:]:
                if not (part.isascii() and (part.isalnum() or part in "+-.")):
                    return ""
            return candidate.lower()
    return None


def _dangerous_scheme_detected(value: str) -> Optional[str]:
    compact = _security_text(value)
    scheme = extract_scheme(compact)
    if scheme in DANGEROUS_URI_SCHEMES:
        return scheme
    for dangerous in DANGEROUS_URI_SCHEMES:
        if compact.startswith(dangerous + ":"):
            return dangerous
    return None


def valid_safe_data_image(value: str) -> bool:
    """Validate a tightly constrained raster data URI.

    Only PNG, JPEG, and WebP base64 data URLs are accepted. SVG data URLs are
    never valid here, even when a caller enables raster data images.
    """

    stripped = value.strip()
    if len(stripped) < 15 or not stripped.lower().startswith("data:"):
        return False
    header_separator = stripped.find(",")
    if header_separator == -1:
        return False
    header = stripped[5:header_separator].strip().lower()
    payload = stripped[header_separator + 1:]
    parts = [part.strip() for part in header.split(";")]
    if len(parts) != 2 or parts[0] not in SAFE_RASTER_DATA_TYPES or parts[1] != "base64":
        return False
    if not payload or len(payload) % 4 != 0:
        return False
    alphabet = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=")
    if any(character not in alphabet for character in payload):
        return False
    first_padding = payload.find("=")
    if first_padding != -1:
        if first_padding < len(payload) - 2 or any(character != "=" for character in payload[first_padding:]):
            return False
    try:
        decoded = base64.b64decode(payload.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return False
    media_type = parts[0]
    if media_type == "image/png":
        return decoded.startswith(b"\x89PNG\r\n\x1a\n")
    if media_type == "image/jpeg":
        return decoded.startswith(b"\xff\xd8\xff")
    if media_type == "image/webp":
        return len(decoded) >= 12 and decoded.startswith(b"RIFF") and decoded[8:12] == b"WEBP"
    return False


def inspect_uri(value: str) -> Tuple[str, Optional[str]]:
    """Classify a URI as fragment, relative, scheme, or dangerous."""

    stripped = value.strip()
    compact_scheme = extract_scheme(_security_text(stripped))
    if compact_scheme == "data" and valid_safe_data_image(stripped):
        return "scheme", "data"
    dangerous = _dangerous_scheme_detected(stripped)
    if dangerous is not None:
        return "dangerous", dangerous
    compact = _security_text(stripped)
    if compact.startswith("#"):
        fragment = stripped.strip()
        if fragment.startswith("#") and valid_fragment_identifier(fragment[1:]):
            return "fragment", None
        return "invalid-fragment", None
    if stripped.startswith(("//", "\\\\")) or stripped.startswith("\\"):
        return "external", None
    scheme = extract_scheme(_security_text(stripped))
    if scheme:
        return "scheme", scheme
    return "relative", None


def sanitize_resource_uri(value: str, *, element: str, policy: SvgPolicy) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Validate a non-link SVG resource reference.

    Returns ``(canonical_value, error_code, detail)``. Only same-document
    fragments are accepted, except tightly validated raster data images on
    image/feImage when explicitly enabled.
    """

    kind, detail = inspect_uri(value)
    if kind == "dangerous":
        return None, "dangerous", detail
    if kind == "fragment":
        return value.strip(), None, None
    if kind == "scheme" and detail == "data" and element.lower() in ("image", "feimage") and policy.allow_data_images:
        if valid_safe_data_image(value):
            return value.strip(), None, None
        return None, "dangerous", "data"
    if kind == "invalid-fragment":
        return None, "invalid-fragment", None
    return None, "external", detail


def sanitize_link_uri(value: str, policy: SvgPolicy) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Validate the navigational href of an SVG ``a`` element."""

    kind, detail = inspect_uri(value)
    if kind == "dangerous":
        return None, "dangerous", detail
    if kind == "fragment":
        return value.strip(), None, None
    if not policy.allow_external_links:
        return None, "external", detail
    if kind == "scheme" and detail in policy.allowed_schemes:
        return value.strip(), None, None
    if kind == "relative":
        return value.strip(), None, None
    if kind == "invalid-fragment":
        return None, "invalid-fragment", None
    return None, "external", detail
