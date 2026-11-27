"""Non-mutating SVG security auditor and validation facade."""
from __future__ import annotations

from typing import Dict, Optional

from .errors import SVGCAGE_ERROR_CODES as ERROR
from .errors import SvgCageError
from .model import SvgAuditReport, SvgCageFinding, SvgCageStats
from .parser import parse_document
from .policy import normalize_policy
from .sanitizer import sanitize_document


def _input_size(source: object) -> int:
    if type(source) is str:
        try:
            return len(source.encode("utf-8"))
        except UnicodeEncodeError:
            return len(source)
    if type(source) is bytes:
        return len(source)
    if isinstance(source, (bytearray, memoryview)):
        try:
            return int(source.nbytes) if isinstance(source, memoryview) else len(source)
        except ValueError:
            return 0
    return 0


def _finding_from_error(error: SvgCageError) -> SvgCageFinding:
    details = dict(error.details)
    position = details.pop("position", None)
    line = details.pop("line", None)
    column = details.pop("column", None)
    element = details.pop("element", None)
    attribute = details.pop("attribute", None)
    return SvgCageFinding(
        code=error.code,
        message=error.reason,
        element=element if isinstance(element, str) else None,
        attribute=attribute if isinstance(attribute, str) else None,
        position=position if isinstance(position, int) else None,
        line=line if isinstance(line, int) else None,
        column=column if isinstance(column, int) else None,
        severity="critical",
        details=details,
    )


def _report_for_error(error: SvgCageError, byte_count: int, stats_values: Optional[Dict[str, int]] = None) -> SvgAuditReport:
    values = stats_values or {}
    stats = SvgCageStats(
        bytes=values.get("bytes", byte_count),
        elements=values.get("elements", 0),
        attributes=values.get("attributes", 0),
        text_nodes=values.get("text_nodes", 0),
        comments=values.get("comments", 0),
        cdata_sections=values.get("cdata_sections", 0),
        max_depth_observed=values.get("max_depth_observed", 0),
        findings=1,
    )
    return SvgAuditReport(False, (_finding_from_error(error),), stats)


def audit_svg(source: object, *, policy: object = None, **options: object) -> SvgAuditReport:
    """Inspect SVG without returning or requiring a rewritten document.

    The audit report is safe only when no high or critical severity finding is
    present. Low and medium findings describe lossless canonicalizations or
    inert policy violations that the sanitizer can remove deterministically.
    """

    resolved = normalize_policy(policy, **options)
    byte_count = _input_size(source)
    try:
        document, parse_stats = parse_document(source, resolved)
    except SvgCageError as error:
        return _report_for_error(error, byte_count)

    try:
        result = sanitize_document(document, parse_stats, resolved)
    except SvgCageError as error:
        return _report_for_error(error, byte_count, parse_stats)

    unsafe = [finding for finding in result.findings if finding.severity in ("high", "critical")]
    findings_overflowed = result.stats.findings > len(result.findings)
    stats = result.stats
    return SvgAuditReport(not unsafe and not findings_overflowed, result.findings, stats)


def validate_svg(source: object, *, policy: object = None, **options: object) -> SvgAuditReport:
    """Return a safe audit report or raise the first high-severity failure."""

    report = audit_svg(source, policy=policy, **options)
    if report.safe:
        return report
    unsafe_findings = [finding for finding in report.findings if finding.severity in ("high", "critical")]
    first = unsafe_findings[0] if unsafe_findings else SvgCageFinding(ERROR["INVALID_INPUT"], "SVG is unsafe", severity="critical")
    details: Dict[str, object] = dict(first.details)
    if first.position is not None:
        details["position"] = first.position
    if first.line is not None:
        details["line"] = first.line
    if first.column is not None:
        details["column"] = first.column
    if first.element is not None:
        details["element"] = first.element
    if first.attribute is not None:
        details["attribute"] = first.attribute
    raise SvgCageError(first.code, first.message, details)


def is_safe_svg(source: object, *, policy: object = None, **options: object) -> bool:
    """Return True when audit finds no high or critical severity issue."""

    return audit_svg(source, policy=policy, **options).safe
