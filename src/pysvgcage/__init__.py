"""pysvgcage: zero-dependency SVG security parsing, sanitization, and audit."""
from __future__ import annotations

__version__ = "1.0.0"
SVGCAGE_VERSION = __version__

from .auditor import audit_svg, is_safe_svg, validate_svg
from .css import ALLOWED_CSS_PROPERTIES, sanitize_inline_style, sanitize_stylesheet
from .errors import CODE, ERROR_CODES, SVGCAGE_ERROR_CODES, SvgCageError
from .model import (
    SvgAttribute,
    SvgAuditReport,
    SvgCageFinding,
    SvgCageStats,
    SvgComment,
    SvgDocument,
    SvgElement,
    SvgSanitizeResult,
    SvgText,
)
from .parser import parse_svg
from .policy import DEFAULT_POLICY, SvgPolicy, normalize_policy
from .sanitizer import sanitize_svg
from .serializer import escape_xml_attribute, escape_xml_text, serialize_document, serialize_svg
from .uri import sanitize_link_uri, sanitize_resource_uri, valid_fragment_identifier


class SvgCage:
    """Reusable policy-bound facade for sanitization, audit, and validation."""

    def __init__(self, policy=None, **options) -> None:
        self.policy = normalize_policy(policy, **options)

    def sanitize(self, source, **overrides) -> SvgSanitizeResult:
        return sanitize_svg(source, policy=self.policy, **overrides)

    def audit(self, source, **overrides) -> SvgAuditReport:
        return audit_svg(source, policy=self.policy, **overrides)

    def validate(self, source, **overrides) -> SvgAuditReport:
        return validate_svg(source, policy=self.policy, **overrides)

    def is_safe(self, source, **overrides) -> bool:
        return is_safe_svg(source, policy=self.policy, **overrides)

    def parse(self, source) -> SvgDocument:
        return parse_svg(source, policy=self.policy)


def create_svg_cage(policy=None, **options) -> SvgCage:
    return SvgCage(policy, **options)


__all__ = (
    "__version__",
    "SVGCAGE_VERSION",
    "SVGCAGE_ERROR_CODES",
    "ERROR_CODES",
    "CODE",
    "ALLOWED_CSS_PROPERTIES",
    "DEFAULT_POLICY",
    "SvgCageError",
    "SvgPolicy",
    "SvgAttribute",
    "SvgAuditReport",
    "SvgCageFinding",
    "SvgCageStats",
    "SvgComment",
    "SvgDocument",
    "SvgElement",
    "SvgSanitizeResult",
    "SvgText",
    "SvgCage",
    "create_svg_cage",
    "sanitize_svg",
    "audit_svg",
    "validate_svg",
    "is_safe_svg",
    "parse_svg",
    "serialize_document",
    "serialize_svg",
    "escape_xml_attribute",
    "escape_xml_text",
    "sanitize_inline_style",
    "sanitize_stylesheet",
    "sanitize_link_uri",
    "sanitize_resource_uri",
    "valid_fragment_identifier",
    "normalize_policy",
)
