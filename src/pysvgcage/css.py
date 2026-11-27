"""Small lexical CSS sanitizer used for SVG style attributes and elements.

CSS is security-sensitive because legacy engines supported script-like values
and modern engines can fetch network resources through several functional
notations. This module does not try to be a browser CSS engine. It tokenizes
just enough CSS to enforce a strict property allowlist, decode escapes before
making security decisions, and permit only same-document fragment URLs.
"""
from __future__ import annotations

from dataclasses import dataclass
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

from ._immutable import harden_frozen_dataclass
from .errors import SVGCAGE_ERROR_CODES as ERROR
from .policy import SvgPolicy

ALLOWED_CSS_PROPERTIES = frozenset({
    "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
    "stroke-linecap", "stroke-linejoin", "stroke-miterlimit",
    "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "opacity",
    "color", "visibility", "display", "overflow", "clip-path", "clip-rule",
    "mask", "filter", "marker-start", "marker-mid", "marker-end",
    "font-family", "font-size", "font-style", "font-weight", "font-stretch",
    "font-variant", "text-anchor", "text-decoration", "letter-spacing",
    "word-spacing", "dominant-baseline", "alignment-baseline",
    "baseline-shift", "stop-color", "stop-opacity", "flood-color",
    "flood-opacity", "lighting-color", "color-interpolation",
    "color-interpolation-filters", "shape-rendering", "text-rendering",
    "image-rendering", "vector-effect", "pointer-events",
})

DANGEROUS_CSS_SCHEMES = frozenset({"javascript", "vbscript", "data", "file", "blob"})


@harden_frozen_dataclass
@dataclass(frozen=True)
class CssIssue:
    code: str
    message: str
    details: Dict[str, Any]


def _issue(code: str, message: str, **details: Any) -> CssIssue:
    return CssIssue(code, message, dict(details))


def _valid_fragment_identifier(value: str) -> bool:
    if not value or len(value) > 128:
        return False
    first = value[0]
    if not (("a" <= first <= "z") or ("A" <= first <= "Z") or first == "_"):
        return False
    for character in value[1:]:
        if ("a" <= character <= "z") or ("A" <= character <= "Z") or ("0" <= character <= "9") or character in "_.:-":
            continue
        return False
    return True


def css_unescape(value: str) -> str:
    """Decode CSS backslash escapes before security inspection."""

    output: List[str] = []
    index = 0
    size = len(value)
    while index < size:
        character = value[index]
        if character != "\\":
            output.append(character)
            index += 1
            continue
        index += 1
        if index >= size:
            break
        escaped = value[index]
        if escaped in "\n\r\f":
            # A backslash followed by a newline is a line continuation.
            if escaped == "\r" and index + 1 < size and value[index + 1] == "\n":
                index += 1
            index += 1
            continue
        hex_digits = []
        scan = index
        while scan < size and len(hex_digits) < 6 and value[scan] in "0123456789abcdefABCDEF":
            hex_digits.append(value[scan])
            scan += 1
        if hex_digits:
            codepoint = int("".join(hex_digits), 16)
            if scan < size and value[scan] in " \t\n\r\f":
                scan += 1
                if value[scan - 1] == "\r" and scan < size and value[scan] == "\n":
                    scan += 1
            if codepoint == 0 or codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                output.append("\ufffd")
            else:
                output.append(chr(codepoint))
            index = scan
            continue
        output.append(escaped)
        index += 1
    return "".join(output)


def contains_css_comment(value: str) -> bool:
    return "/*" in value or "*/" in value


def remove_css_comments(value: str) -> str:
    """Remove CSS comments while respecting quoted strings."""

    output: List[str] = []
    index = 0
    size = len(value)
    quote: Optional[str] = None
    while index < size:
        character = value[index]
        if quote is not None:
            output.append(character)
            if character == "\\" and index + 1 < size:
                output.append(value[index + 1])
                index += 2
                continue
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "\"'":
            quote = character
            output.append(character)
            index += 1
            continue
        if character == "/" and index + 1 < size and value[index + 1] == "*":
            end = value.find("*/", index + 2)
            if end == -1:
                # Unterminated comments consume the rest of the CSS input.
                break
            index = end + 2
            continue
        output.append(character)
        index += 1
    return "".join(output)


def _split_component_text(value: str, delimiter: str) -> List[str]:
    pieces: List[str] = []
    start = 0
    depth = 0
    quote: Optional[str] = None
    index = 0
    while index < len(value):
        character = value[index]
        if quote is not None:
            if character == "\\" and index + 1 < len(value):
                index += 2
                continue
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "\"'":
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")" and depth > 0:
            depth -= 1
        elif character == delimiter and depth == 0:
            pieces.append(value[start:index])
            start = index + 1
        index += 1
    pieces.append(value[start:])
    return pieces


def parse_declarations(style_text: str) -> Optional[List[Tuple[str, str]]]:
    """Split an inline declaration block at top-level semicolons."""

    pieces = _split_component_text(style_text, ";")
    declarations: List[Tuple[str, str]] = []
    for piece in pieces:
        if not piece.strip():
            continue
        subpieces = _split_component_text(piece, ":")
        if len(subpieces) < 2:
            return None
        property_name = subpieces[0].strip().lower()
        value = ":".join(subpieces[1:]).strip()
        if not property_name or not value:
            return None
        if not (("a" <= property_name[0] <= "z") or property_name[0] == "-"):
            return None
        if any(not (("a" <= character <= "z") or ("0" <= character <= "9") or character == "-") for character in property_name):
            return None
        declarations.append((property_name, value))
    return declarations


def _compact_security_text(value: str) -> str:
    output: List[str] = []
    for character in value.lower():
        codepoint = ord(character)
        if codepoint <= 0x20 or 0x7F <= codepoint <= 0x9F or character.isspace() or unicodedata.category(character) == "Cf":
            continue
        output.append(character)
    return "".join(output)


def _find_matching_paren(value: str, opening: int) -> int:
    depth = 1
    quote: Optional[str] = None
    index = opening + 1
    while index < len(value):
        character = value[index]
        if quote is not None:
            if character == "\\" and index + 1 < len(value):
                index += 2
                continue
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "\"'":
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _unquote_css_string(value: str) -> Optional[str]:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] in "\"'" and stripped[-1] == stripped[0]:
        return stripped[1:-1]
    if stripped and stripped[0] not in "\"'":
        return stripped
    return None


def _validate_url_functions(value: str) -> bool:
    """Return True only when every url() is a valid same-document fragment."""

    lower = value.lower()
    search = 0
    found = False
    while True:
        index = lower.find("url", search)
        if index == -1:
            break
        scan = index + 3
        if scan < len(value) and value[scan] == "(":
            found = True
            closing = _find_matching_paren(value, scan)
            if closing == -1:
                return False
            inner = _unquote_css_string(value[scan + 1:closing])
            if inner is None or not inner.startswith("#") or not _valid_fragment_identifier(inner[1:]):
                return False
            search = closing + 1
            continue
        # The letters url followed by whitespace and a parenthesis are not a
        # CSS url token, but treating them as hostile avoids parser-generation
        # differences and has no cost for legitimate SVG paint values.
        while scan < len(value) and value[scan] in " \t\n\r\f":
            scan += 1
        if scan < len(value) and value[scan] == "(":
            return False
        search = index + 3
    return True if found or "url" not in lower else True


def sanitize_css_value(raw_value: str, policy: SvgPolicy) -> Tuple[Optional[str], Optional[CssIssue]]:
    """Return a canonical safe CSS component value or an issue."""

    if len(raw_value) > policy.max_attribute_length:
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS value exceeds the attribute length limit")
    if "\\" in raw_value:
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS backslash escapes are forbidden in sanitized output")
    had_comment = contains_css_comment(raw_value)
    without_comments = remove_css_comments(raw_value)
    decoded = css_unescape(without_comments)
    if any(ord(character) < 0x20 and character not in "\t\n\r" for character in decoded):
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS value contains a forbidden control character")
    lower = decoded.lower()
    compact = _compact_security_text(decoded)
    if "expression(" in compact or compact.startswith("expression"):
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS expression() is forbidden")
    if "-moz-binding" in compact or "behavior:" in compact or "behavior" == lower.strip():
        return None, _issue(ERROR["CSS_DANGEROUS"], "legacy script-binding CSS is forbidden")
    if "@import" in compact:
        return None, _issue(ERROR["CSS_EXTERNAL_RESOURCE"], "CSS @import is forbidden")
    if "progid:" in compact or "-o-link" in compact:
        return None, _issue(ERROR["CSS_DANGEROUS"], "legacy script-capable CSS extensions are forbidden")
    if "var(" in compact or "attr(" in compact:
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS var() and attr() indirection is forbidden")
    for scheme in DANGEROUS_CSS_SCHEMES:
        if scheme + ":" in compact:
            return None, _issue(ERROR["DANGEROUS_URI_SCHEME"], "dangerous URI scheme in CSS value", scheme=scheme)
    if "url" in lower and not _validate_url_functions(decoded):
        return None, _issue(ERROR["CSS_EXTERNAL_RESOURCE"], "only local url(#fragment) references are allowed in CSS")
    dangerous_functions = ("image(", "image-set(", "src(", "cross-fade(", "-webkit-image-set(", "element(", "paint(", "-webkit-canvas(")
    for function_name in dangerous_functions:
        if function_name in compact:
            return None, _issue(ERROR["CSS_EXTERNAL_RESOURCE"], "CSS image loading functions are forbidden")
    if "{" in decoded or "}" in decoded or "<" in decoded or ">" in decoded or "@" in decoded:
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS value contains forbidden structural characters")
    canonical = _canonicalize_component_whitespace(decoded.strip())
    if not canonical:
        return None, _issue(ERROR["CSS_DANGEROUS"], "CSS value is empty after sanitization")
    if had_comment:
        # Comment removal itself is safe, but reporting it lets audit users
        # distinguish authored CSS from comment-obfuscated CSS.
        return canonical, _issue(ERROR["CSS_DANGEROUS"], "CSS comments were removed", benign=True)
    return canonical, None


def _canonicalize_component_whitespace(value: str) -> str:
    output: List[str] = []
    quote: Optional[str] = None
    pending_space = False
    index = 0
    while index < len(value):
        character = value[index]
        if quote is not None:
            output.append(character)
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "\"'":
            if pending_space and output:
                output.append(" ")
            pending_space = False
            quote = character
            output.append(character)
        elif character in " \t\n\r\f":
            pending_space = True
        else:
            if pending_space and output:
                output.append(" ")
            pending_space = False
            output.append(character)
        index += 1
    return "".join(output)


def sanitize_inline_style(style_text: str, policy: SvgPolicy) -> Tuple[str, List[CssIssue]]:
    """Sanitize a semicolon-separated inline style declaration list."""

    issues: List[CssIssue] = []
    declarations = parse_declarations(remove_css_comments(style_text))
    if declarations is None:
        return "", [_issue(ERROR["CSS_DANGEROUS"], "inline CSS declarations are malformed")]
    if len(declarations) > policy.max_css_declarations:
        return "", [_issue(ERROR["CSS_DANGEROUS"], "too many inline CSS declarations", limit=policy.max_css_declarations)]
    output: List[str] = []
    for property_name, raw_value in declarations:
        if property_name not in ALLOWED_CSS_PROPERTIES:
            issues.append(_issue(ERROR["DISALLOWED_ATTRIBUTE"], "CSS property is not in the allowlist", property=property_name))
            continue
        value, issue = sanitize_css_value(raw_value, policy)
        if issue is not None:
            if not issue.details.get("benign"):
                issues.append(issue)
                continue
            issues.append(issue)
        if value is not None:
            output.append(property_name + ": " + value)
    return "; ".join(output), issues


def _valid_selector(selector: str) -> bool:
    if not selector or len(selector) > 256:
        return False
    for character in selector:
        if ("a" <= character <= "z") or ("A" <= character <= "Z") or ("0" <= character <= "9"):
            continue
        if character in "#._* >+~:-":
            continue
        return False
    lowered = selector.lower()
    if "url" in lowered or "expression" in lowered or "@" in lowered:
        return False
    return True


def sanitize_stylesheet(css_text: str, policy: SvgPolicy) -> Tuple[str, List[CssIssue]]:
    """Strictly sanitize a small CSS stylesheet for an opted-in style element.

    Only simple style rules are retained. All at-rules, nested blocks,
    namespaces, imports, complex selectors, comments with hostile effects, and
    unsupported declarations are dropped.
    """

    issues: List[CssIssue] = []
    if "\\" in css_text:
        return "", [_issue(ERROR["CSS_DANGEROUS"], "CSS backslash escapes are forbidden in style elements")]
    without_comments = remove_css_comments(css_text)
    decoded = css_unescape(without_comments)
    rules: List[str] = []
    index = 0
    size = len(decoded)
    while index < size and len(rules) < policy.max_stylesheet_rules:
        while index < size and decoded[index] in " \t\n\r\f":
            index += 1
        if index >= size:
            break
        if decoded[index] == "@":
            end = decoded.find(";", index + 1)
            brace = decoded.find("{", index + 1)
            if brace != -1 and (end == -1 or brace < end):
                closing = _find_matching_brace(decoded, brace)
                if closing == -1:
                    index = size
                else:
                    index = closing + 1
            elif end != -1:
                index = end + 1
            else:
                index = size
            issues.append(_issue(ERROR["CSS_EXTERNAL_RESOURCE"], "CSS at-rule was dropped"))
            continue
        brace = decoded.find("{", index)
        if brace == -1:
            if decoded[index:].strip():
                issues.append(_issue(ERROR["CSS_DANGEROUS"], "malformed trailing CSS was dropped"))
            break
        selector = decoded[index:brace].strip()
        closing = _find_matching_brace(decoded, brace)
        if closing == -1:
            issues.append(_issue(ERROR["CSS_DANGEROUS"], "unterminated CSS rule was dropped"))
            break
        body = decoded[brace + 1:closing]
        index = closing + 1
        selectors = [piece.strip() for piece in selector.split(",")]
        if not selectors or any(not _valid_selector(piece) for piece in selectors):
            issues.append(_issue(ERROR["CSS_DANGEROUS"], "unsupported or unsafe CSS selector was dropped"))
            continue
        declarations, declaration_issues = sanitize_inline_style(body, policy)
        issues.extend(declaration_issues)
        if declarations:
            canonical_selector = ", ".join(selectors)
            rules.append(canonical_selector + " { " + declarations + " }")
    if len(rules) >= policy.max_stylesheet_rules and decoded[index:].strip():
        issues.append(_issue(ERROR["CSS_DANGEROUS"], "stylesheet rule limit was enforced", limit=policy.max_stylesheet_rules))
    return "\n".join(rules), issues


def _find_matching_brace(value: str, opening: int) -> int:
    depth = 1
    quote: Optional[str] = None
    index = opening + 1
    while index < len(value):
        character = value[index]
        if quote is not None:
            if character == "\\" and index + 1 < len(value):
                index += 2
                continue
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "\"'":
            quote = character
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1
