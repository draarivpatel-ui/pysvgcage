"""Command-line interface for pysvgcage."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from typing import Any, Dict, Optional, Sequence, Tuple

from . import SVGCAGE_VERSION
from .auditor import audit_svg
from .errors import SvgCageError
from .model import SvgAuditReport, SvgCageFinding, SvgCageStats
from .policy import DEFAULT_POLICY
from .sanitizer import sanitize_svg

_BIDI_CONTROLS = frozenset({
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})


class _UsageError(Exception):
    pass


def neutralize_terminal(value: Any) -> str:
    """Render terminal control, newline, and bidi characters inert."""

    output = []
    for character in str(value):
        codepoint = ord(character)
        if character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            output.append("\\x%02x" % codepoint)
        elif codepoint in _BIDI_CONTROLS:
            output.append("\\u%04x" % codepoint)
        else:
            output.append(character)
    return "".join(output)


def _stderr(value: str) -> None:
    sys.stderr.write(neutralize_terminal(value) + "\n")


def _stdout(value: str) -> None:
    sys.stdout.write(neutralize_terminal(value) + "\n")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _UsageError(message)


def _positive_int(value: str) -> int:
    if not value or any(character < "0" or character > "9" for character in value):
        raise argparse.ArgumentTypeError("must be a positive integer")
    parsed = int(value, 10)
    if parsed < 1 or parsed > 4294967295:
        raise argparse.ArgumentTypeError("must be within the supported integer range")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="pysvgcage",
        description="Strict zero-dependency SVG security sanitizer and auditor.",
    )
    parser.add_argument("--version", action="store_true", help="print the pysvgcage version")
    subparsers = parser.add_subparsers(dest="command")
    for command in ("audit", "validate", "sanitize"):
        sub = subparsers.add_parser(command, help=command + " an SVG document")
        sub.add_argument("input", help="input file, or - for standard input")
        sub.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
        sub.add_argument("--max-bytes", type=_positive_int, default=DEFAULT_POLICY.max_bytes, help="maximum input bytes")
        sub.add_argument("--strict", action="store_true", help="treat every finding, including low severity canonicalization, as unsafe")
        if command == "sanitize":
            sub.add_argument("--out", help="output file, or - for standard output")
    return parser


def _read_all_from_fd(fd: int, max_bytes: int) -> Tuple[bool, int, Optional[bytes]]:
    chunks = []
    total = 0
    while True:
        wanted = min(65536, max_bytes - total + 1)
        if wanted <= 0:
            return True, total + 1, None
        chunk = os.read(fd, wanted)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return True, total, None
        chunks.append(chunk)
    return False, total, b"".join(chunks)


def _read_input(input_path: str, max_bytes: int) -> Tuple[bool, int, Optional[bytes]]:
    if input_path == "-":
        return _read_all_from_fd(0, max_bytes)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd: Optional[int] = None
    try:
        path_stat = os.lstat(input_path)
        if not stat.S_ISREG(path_stat.st_mode):
            raise OSError("input is not a regular file")
        fd = os.open(input_path, flags)
        open_stat = os.fstat(fd)
        if not stat.S_ISREG(open_stat.st_mode):
            raise OSError("input is not a regular file")
        if (path_stat.st_dev, path_stat.st_ino) != (open_stat.st_dev, open_stat.st_ino):
            raise OSError("input changed while opening")
        if open_stat.st_size > max_bytes:
            return True, open_stat.st_size, None
        return _read_all_from_fd(fd, max_bytes)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_output(output_path: Optional[str], data: str) -> None:
    encoded = data.encode("utf-8")
    if output_path in (None, "-"):
        sys.stdout.write(data)
        if not data.endswith("\n"):
            sys.stdout.write("\n")
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(output_path, flags, 0o666)
    try:
        view = memoryview(encoded)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def _error_finding(error: SvgCageError) -> SvgCageFinding:
    details = dict(error.details)
    position = details.pop("position", None)
    line = details.pop("line", None)
    column = details.pop("column", None)
    element = details.pop("element", None)
    attribute = details.pop("attribute", None)
    return SvgCageFinding(
        error.code,
        error.reason,
        element=element if isinstance(element, str) else None,
        attribute=attribute if isinstance(attribute, str) else None,
        position=position if isinstance(position, int) else None,
        line=line if isinstance(line, int) else None,
        column=column if isinstance(column, int) else None,
        severity="critical",
        details=details,
    )


def _error_report(error: SvgCageError, byte_count: int) -> SvgAuditReport:
    return SvgAuditReport(False, (_error_finding(error),), SvgCageStats(bytes=byte_count, findings=1))


def _print_report(command: str, report: SvgAuditReport, json_output: bool) -> None:
    if json_output:
        sys.stdout.write(json.dumps(report.to_dict(), ensure_ascii=True, indent=2, sort_keys=True) + "\n")
        return
    state = "safe" if report.safe else "unsafe"
    _stdout("pysvgcage " + command + ": " + state)
    _stdout(
        "bytes: %d, input elements: %d, output elements: %d, findings: %d"
        % (report.stats.bytes, report.stats.elements, report.stats.output_elements, len(report.findings))
    )
    for finding in report.findings:
        location = ""
        if finding.line is not None and finding.column is not None:
            location = " line %d column %d" % (finding.line, finding.column)
        where = ""
        if finding.element:
            where += " element " + finding.element
        if finding.attribute:
            where += " attribute " + finding.attribute
        _stdout("- " + finding.code + location + where + ": " + finding.message)


def _sanitize_report_json(result: Any, input_unsafe: bool) -> str:
    payload = result.to_dict()
    payload["input_safe"] = not input_unsafe
    payload["output_safe"] = True
    return json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True) + "\n"


def _run_command(args: argparse.Namespace) -> int:
    try:
        oversized, actual, data = _read_input(args.input, args.max_bytes)
    except (OSError, ValueError) as error:
        _stderr("pysvgcage: unable to read input as a regular file or standard input stream: " + error.__class__.__name__)
        return 2
    if oversized or data is None:
        error = SvgCageError("PYSVGCAGE_MAX_BYTES", "maximum SVG byte length exceeded", {"limit": args.max_bytes, "actual": actual})
        report = _error_report(error, actual)
        _print_report(args.command, report, args.json)
        return 1

    options = {"max_bytes": args.max_bytes}
    if args.command == "sanitize":
        try:
            result = sanitize_svg(data, **options)
        except SvgCageError as error:
            report = _error_report(error, len(data))
            _print_report(args.command, report, args.json)
            return 1
        high_findings = [finding for finding in result.findings if finding.severity in ("high", "critical")]
        input_unsafe = bool(result.findings) if args.strict else bool(high_findings)
        if input_unsafe and args.strict:
            if args.json:
                sys.stdout.write(_sanitize_report_json(result, input_unsafe))
            else:
                _stderr("pysvgcage: input is unsafe in strict mode; sanitized output was not written")
            return 1
        try:
            if args.json:
                sys.stdout.write(_sanitize_report_json(result, input_unsafe))
                if args.out not in (None, "-"):
                    _write_output(args.out, result.svg)
            else:
                _write_output(args.out, result.svg)
        except (OSError, ValueError) as error:
            _stderr("pysvgcage: unable to write output: " + error.__class__.__name__)
            return 2
        return 1 if input_unsafe else 0

    report = audit_svg(data, **options)
    if args.strict and report.findings:
        report = SvgAuditReport(False, report.findings, report.stats)
    _print_report(args.command, report, args.json)
    if args.command == "validate" and not report.safe:
        return 1
    return 0 if report.safe else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    except _UsageError as error:
        _stderr("pysvgcage: " + str(error))
        return 2
    except SystemExit as error:
        code = error.code if isinstance(error.code, int) else 2
        return code
    if args.version:
        _stdout("pysvgcage " + SVGCAGE_VERSION)
        return 0
    if args.command is None:
        _stderr("pysvgcage: missing command")
        return 2
    return _run_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
