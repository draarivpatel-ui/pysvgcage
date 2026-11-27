"""Input types, resource limits, coordinate abuse, and use amplification tests."""
from __future__ import annotations

import unittest

from pysvgcage import SvgCageError, audit_svg, parse_svg, sanitize_svg
from pysvgcage.errors import SVGCAGE_ERROR_CODES as ERROR
from helpers import add_generated_tests, svg_document

BYTE_VECTORS = [
    b"<svg>\xff</svg>",
    b"<svg>\xfe</svg>",
    b"<svg>\xc0</svg>",
    b"<svg>\xc1</svg>",
    b"<svg>\xe2\x82</svg>",
    b"<svg>\xf0\x9f\x92</svg>",
    b"<svg>\xed\xa0\x80</svg>",
    b"<svg>\xf4\x90\x80\x80</svg>",
    b"\xff<svg/>",
    b"<svg/>\xff",
]

LIMIT_VECTORS = [
    ("raise", "<svg/>", {"max_bytes": 3}, ERROR["MAX_BYTES"]),
    ("raise", "<svg><rect/></svg>", {"max_bytes": 8}, ERROR["MAX_BYTES"]),
    ("raise", "<svg>雪</svg>", {"max_bytes": 8}, ERROR["MAX_BYTES"]),
    ("raise", "<svg><g><g></g></g></svg>", {"max_depth": 2}, ERROR["MAX_DEPTH"]),
    ("raise", "<svg><g><rect/></g></svg>", {"max_depth": 1}, ERROR["MAX_DEPTH"]),
    ("raise", "<svg><g><g><rect/></g></g></svg>", {"max_depth": 3}, ERROR["MAX_DEPTH"]),
    ("raise", "<svg><rect/><rect/></svg>", {"max_elements": 2}, ERROR["MAX_ELEMENTS"]),
    ("raise", "<svg><g><rect/></g></svg>", {"max_elements": 1}, ERROR["MAX_ELEMENTS"]),
    ("raise", "<svg><rect/><circle/><line/></svg>", {"max_elements": 3}, ERROR["MAX_ELEMENTS"]),
    ("raise", '<svg a="1" b="2"/>', {"max_attributes_per_element": 1}, ERROR["MAX_ATTRIBUTES_PER_ELEMENT"]),
    ("raise", '<svg><rect a="1" b="2" c="3"/></svg>', {"max_attributes_per_element": 2}, ERROR["MAX_ATTRIBUTES_PER_ELEMENT"]),
    ("raise", '<svg width="1234567890"/>', {"max_attribute_length": 4}, ERROR["MAX_ATTRIBUTE_LENGTH"]),
    ("raise", '<svg><rect fill="redbluegreen"/></svg>', {"max_attribute_length": 5}, ERROR["MAX_ATTRIBUTE_LENGTH"]),
    ("raise", "<svg>abcdefghij</svg>", {"max_text_length": 4}, ERROR["MAX_TEXT_LENGTH"]),
    ("raise", "<svg>ab<text>cd</text></svg>", {"max_text_length": 3}, ERROR["MAX_TEXT_LENGTH"]),
    ("raise", "<svg><rect width='12345678901234567890'/></svg>", {"max_output_bytes": 10}, ERROR["MAX_OUTPUT_BYTES"]),
    ("raise", "<svg><g><rect/></g></svg>", {"max_output_bytes": 12}, ERROR["MAX_OUTPUT_BYTES"]),
    ("strip", '<svg><rect id="' + "a" * 20 + '"/></svg>', {"max_id_length": 4}, ERROR["INVALID_ID"]),
    ("strip", '<svg><rect id="valid"/><rect id="valid"/></svg>', {}, ERROR["DUPLICATE_ID"]),
    ("strip", '<svg><rect style="fill:red;stroke:blue;opacity:1"/></svg>', {"max_css_declarations": 2}, ERROR["CSS_DANGEROUS"]),
]

COORDINATE_VECTORS = [
    ("width", "99999999"),
    ("height", "10000001"),
    ("width", "1e30"),
    ("height", "-99999999"),
    ("x", "99999999"),
    ("y", "-10000001"),
    ("cx", "2e10"),
    ("r", "3e10"),
    ("stroke-width", "99999999"),
    ("font-size", "99999999px"),
    ("viewBox", "0 0 99999999 10"),
    ("viewBox", "0 0 10 -1"),
    ("viewBox", "0 0 0 10"),
    ("viewBox", "0 0 10"),
    ("viewBox", "0 0 10 10 10"),
]


def _chain_svg(length):
    parts = ["<svg>"]
    for index in range(length):
        parts.append('<g id="n%d"><use href="#n%d"/></g>' % (index, index + 1))
    parts.append('<g id="n%d"><rect/></g><use href="#n0"/></svg>' % length)
    return "".join(parts)


USE_VECTORS = [
    ("self-nested", '<svg><g id="a"><use href="#a"/></g></svg>', 1000, True),
    ("self-direct", '<svg><use id="a" href="#a"/></svg>', 1000, True),
    ("two-cycle", '<svg><g id="a"><use href="#b"/></g><g id="b"><use href="#a"/></g></svg>', 1000, True),
    ("three-cycle", '<svg><g id="a"><use href="#b"/></g><g id="b"><use href="#c"/></g><g id="c"><use href="#a"/></g></svg>', 1000, True),
    ("four-cycle", '<svg><g id="a"><use href="#b"/></g><g id="b"><use href="#c"/></g><g id="c"><use href="#d"/></g><g id="d"><use href="#a"/></g></svg>', 1000, True),
    ("outer-to-cycle", '<svg><g id="a"><use href="#a"/></g><use href="#a"/></svg>', 1000, True),
    ("diamond-cycle", '<svg><g id="a"><use href="#b"/><use href="#c"/></g><g id="b"><use href="#d"/></g><g id="c"><use href="#d"/></g><g id="d"><use href="#a"/></g></svg>', 1000, True),
    ("cycle-with-display-none", '<svg><g id="a" display="none"><use href="#a"/></g></svg>', 1000, True),
    ("cycle-case-sensitive-id", '<svg><g id="a"><use href="#a"/></g><g id="A"><rect/></g></svg>', 1000, True),
    ("deep-cycle-tail", '<svg><g id="a"><use href="#b"/></g><g id="b"><use href="#c"/></g><g id="c"><use href="#b"/></g><use href="#a"/></svg>', 1000, True),
    ("chain-2-cap-3", _chain_svg(2), 3, True),
    ("chain-3-cap-5", _chain_svg(3), 5, True),
    ("chain-4-cap-8", _chain_svg(4), 8, True),
    ("chain-5-cap-10", _chain_svg(5), 10, True),
    ("chain-8-cap-20", _chain_svg(8), 20, True),
    ("fanout-cap-10", '<svg><g id="x"><rect/></g><g id="y"><use href="#x"/><use href="#x"/><use href="#x"/></g><use href="#y"/><use href="#y"/></svg>', 10, True),
    ("fanout-cap-100", '<svg><g id="x"><rect/></g><g id="y"><use href="#x"/><use href="#x"/></g><use href="#y"/></svg>', 100, False),
    ("simple-use", '<svg><rect id="r"/><use href="#r"/></svg>', 10, False),
    ("missing-target", '<svg><use href="#missing"/></svg>', 10, False),
    ("unreferenced-target", '<svg><rect id="r"/></svg>', 10, False),
    ("duplicate-id-first-kept", '<svg><rect id="r"/><circle id="r"/><use href="#r"/></svg>', 20, False),
    ("two-simple-uses", '<svg><rect id="r"/><use href="#r"/><use href="#r"/></svg>', 20, False),
    ("small-nested-use", '<svg><g id="g"><rect/><use href="#r"/></g><rect id="r"/><use href="#g"/></svg>', 50, False),
    ("deep-small-chain", _chain_svg(4), 1000, False),
    ("fragmentless-use", '<svg><use/></svg>', 1, False),
]


class GeneratedInvalidByteTests(unittest.TestCase):
    pass


def _byte_body(self, payload):
    with self.assertRaises(SvgCageError) as caught:
        parse_svg(payload)
    self.assertIn(caught.exception.code, {ERROR["INVALID_UTF8"], ERROR["INVALID_XML_CHAR"], ERROR["MALFORMED_XML"]})


add_generated_tests(GeneratedInvalidByteTests, "invalid_bytes", BYTE_VECTORS, _byte_body)


class InputTypeTests(unittest.TestCase):
    def test_str_input(self):
        self.assertTrue(sanitize_svg("<svg/>").svg.startswith("<svg"))

    def test_bytes_input(self):
        self.assertTrue(sanitize_svg(b"<svg/>").svg.startswith("<svg"))

    def test_bytearray_input(self):
        self.assertTrue(sanitize_svg(bytearray(b"<svg/>")).svg.startswith("<svg"))

    def test_memoryview_input(self):
        self.assertTrue(sanitize_svg(memoryview(b"<svg/>")).svg.startswith("<svg"))

    def test_released_memoryview_is_typed_error(self):
        view = memoryview(b"<svg/>")
        view.release()
        with self.assertRaises(SvgCageError) as caught:
            parse_svg(view)
        self.assertEqual(caught.exception.code, ERROR["INVALID_INPUT"])
        self.assertFalse(audit_svg(view).safe)

    def test_utf8_bom_input(self):
        self.assertTrue(sanitize_svg(b"\xef\xbb\xbf<svg/>").svg.startswith("<svg"))

    def test_xml_declaration_input(self):
        self.assertTrue(sanitize_svg('<?xml version="1.0"?><svg/>').svg.startswith("<svg"))

    def test_ascii_declaration_input(self):
        self.assertTrue(sanitize_svg('<?xml version="1.0" encoding="ASCII"?><svg/>').svg.startswith("<svg"))

    def test_unicode_text_input(self):
        result = sanitize_svg("<svg><text>π 雪</text></svg>")
        self.assertIn("π 雪", result.svg)

    def test_memoryview_oversize_is_typed(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg(memoryview(bytearray(b"<svg/>")), max_bytes=2)
        self.assertEqual(caught.exception.code, ERROR["MAX_BYTES"])

    def test_invalid_input_type_is_typed(self):
        with self.assertRaises(SvgCageError):
            parse_svg(object())


class GeneratedLimitTests(unittest.TestCase):
    pass


def _limit_body(self, vector):
    mode, payload, options, code = vector
    if mode == "raise":
        with self.assertRaises(SvgCageError) as caught:
            sanitize_svg(payload, **options)
        self.assertEqual(caught.exception.code, code)
    else:
        result = sanitize_svg(payload, **options)
        self.assertIn(code, [finding.code for finding in result.findings])


add_generated_tests(GeneratedLimitTests, "limit", LIMIT_VECTORS, _limit_body)


class DeepTreeAndFindingOverflowTests(unittest.TestCase):
    def test_deep_nesting_within_configured_bound_does_not_recurse(self):
        depth = 1200
        payload = "<svg>" + ("<g>" * (depth - 1)) + ("</g>" * (depth - 1)) + "</svg>"
        result = sanitize_svg(payload, max_depth=depth, max_elements=depth)
        self.assertEqual(result.stats.max_depth_observed, depth)
        self.assertEqual(sanitize_svg(result.svg, max_depth=depth, max_elements=depth).svg, result.svg)

    def test_deep_nesting_beyond_bound_is_typed_error(self):
        depth = 1200
        payload = "<svg>" + ("<g>" * depth) + ("</g>" * depth) + "</svg>"
        with self.assertRaises(SvgCageError) as caught:
            sanitize_svg(payload, max_depth=32, max_elements=depth + 2)
        self.assertEqual(caught.exception.code, ERROR["MAX_DEPTH"])

    def test_zero_finding_limit_cannot_make_malicious_input_safe(self):
        payload = '<svg onload="alert(1)"><script>alert(1)</script></svg>'
        report = audit_svg(payload, max_findings=0)
        result = sanitize_svg(payload, max_findings=0)
        self.assertFalse(report.safe)
        self.assertFalse(result.safe)

    def test_low_findings_cannot_starve_critical_findings_out_of_audit(self):
        payload = "<svg>" + ("<!--x--><rect/>" * 5) + '<rect onload="alert(1)"/></svg>'
        report = audit_svg(payload, max_findings=5)
        self.assertFalse(report.safe)
        self.assertTrue(any(finding.severity in ("high", "critical") for finding in report.findings))


class GeneratedCoordinateTests(unittest.TestCase):
    pass


def _coordinate_body(self, vector):
    attribute, value = vector
    payload = svg_document("<rect " + attribute + '="' + value + '"/>')
    result = sanitize_svg(payload)
    self.assertNotIn(attribute + '="' + value + '"', result.svg)
    self.assertIn(ERROR["COORDINATE_LIMIT"], [finding.code for finding in result.findings])


add_generated_tests(GeneratedCoordinateTests, "coordinate", COORDINATE_VECTORS, _coordinate_body)


class GeneratedUseTests(unittest.TestCase):
    pass


def _use_body(self, vector):
    name, payload, cap, should_strip = vector
    result = sanitize_svg(payload, max_use_expansions=cap)
    if should_strip:
        self.assertIn("use", result.stripped_elements, name)
        self.assertTrue(any(finding.code in (ERROR["USE_CYCLE"], ERROR["USE_AMPLIFICATION"]) for finding in result.findings), name)
        self.assertFalse(audit_svg(payload, max_use_expansions=cap).safe, name)
        second = sanitize_svg(result.svg, max_use_expansions=cap)
        self.assertFalse(any(finding.code in (ERROR["USE_CYCLE"], ERROR["USE_AMPLIFICATION"]) for finding in second.findings), name)
    else:
        if "<use" in payload:
            self.assertIn("<use", result.svg, name)
        self.assertFalse(any(finding.code in (ERROR["USE_CYCLE"], ERROR["USE_AMPLIFICATION"]) for finding in result.findings), name)


add_generated_tests(GeneratedUseTests, "use_graph", USE_VECTORS, _use_body)


if __name__ == "__main__":
    unittest.main()
