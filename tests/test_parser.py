"""Parser correctness, strictness, and resource accounting tests."""
from __future__ import annotations

import unittest

from pysvgcage import SvgCageError, audit_svg, parse_svg, sanitize_svg
from pysvgcage.errors import SVGCAGE_ERROR_CODES as ERROR
from pysvgcage.model import SvgElement, SvgText
from helpers import add_generated_tests, namespaced_svg, svg_document


MALFORMED_VECTORS = [
    "",
    " \t\n",
    "plain text",
    "<!-- only a comment -->",
    "<svg/><svg/>",
    "<svg>",
    "<svg><g></svg>",
    "</svg>",
    "<",
    "< svg></svg>",
    "<1svg></1svg>",
    "<svg",
    '<svg width="10"',
    '<svg width=10></svg>',
    '<svg width "10"></svg>',
    '<svg width="1"height="2"></svg>',
    '<svg width="<"></svg>',
    '<svg width="1" width="2"></svg>',
    '<svg xmlns:p="urn:a" xmlns:q="urn:a" p:x="1" q:x="2"></svg>',
    "<p:svg></p:svg>",
    '<svg p:x="1"></svg>',
    "<svg><!-- unterminated</svg>",
    "<svg><!-- bad -- comment --></svg>",
    "<svg><![CDATA[unterminated</svg>",
    "<![CDATA[x]]><svg/>",
    "<svg>&noSuchEntity;</svg>",
    "<svg>&amp</svg>",
    "<svg>&;</svg>",
    "<svg>&#xZZ;</svg>",
    "<svg>&#x;</svg>",
    "<svg>&#9x;</svg>",
    "<svg>&#0;</svg>",
    "<svg>&#xD800;</svg>",
    "<svg>&#x110000;</svg>",
    "<svg>2 < 3</svg>",
    '<svg><g></g extra="x"></svg>',
    '<svg><?xml version="1.0"?></svg>',
    b"<svg>\xff</svg>",
    "<svg>\x00</svg>",
    "<svg>\ud800</svg>",
]


VALID_VECTORS = [
    "<svg/>",
    "<svg></svg>",
    namespaced_svg(),
    '<?xml version="1.0"?><svg/>',
    "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><svg/>",
    "<svg><rect/></svg>",
    "<svg><g><rect width='1' height=\"2\"/></g></svg>",
    svg_document("<title>title</title><desc>description</desc>"),
    svg_document("<text>hello</text>"),
    svg_document("<text>hello &amp; goodbye</text>"),
    svg_document("<text>&lt;tag&gt;</text>"),
    svg_document("<text>&#0000065;</text>"),
    svg_document("<text>&#x00000041;</text>"),
    svg_document("<text>Unicode π and 雪</text>"),
    svg_document("<rect width='10' fill=\"red\"/>"),
    svg_document("<rect width=\"1\t2\"/>"),
    svg_document("<!-- a comment --><rect/>"),
    svg_document("<text><![CDATA[a < b]]></text>"),
    '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="#a"/></svg>',
    '<svg:svg xmlns:svg="http://www.w3.org/2000/svg"><svg:rect/></svg:svg>',
    "<svg>\n  <g>\n    <rect/>\n  </g>\n</svg>",
    "<svg><path d='M 0 0 L 10 10'/></svg>",
    "<svg><circle cx='1.5' cy='-2' r='3'/></svg>",
    "<svg><text xml-space-preserved='no'>x</text></svg>",
    "<svg><a href='#local'>text</a><rect id='local'/></svg>",
    "<svg><use href='#missing'/></svg>",
    "<svg><style>rect { fill: red }</style></svg>",
    "<svg><script>alert(1)</script></svg>",
    "<svg><foreignObject/></svg>",
    "<svg><rect style='fill: red'/></svg>",
]


class GeneratedMalformedTests(unittest.TestCase):
    pass


def _malformed_body(self, payload):
    with self.assertRaises(SvgCageError):
        parse_svg(payload)
    report = audit_svg(payload)
    self.assertFalse(report.safe)
    self.assertTrue(report.findings)
    self.assertTrue(report.findings[0].code.startswith("PYSVGCAGE_"))


add_generated_tests(GeneratedMalformedTests, "malformed", MALFORMED_VECTORS, _malformed_body)


class GeneratedValidParseTests(unittest.TestCase):
    pass


def _valid_body(self, payload):
    document = parse_svg(payload)
    self.assertIsNotNone(document.root)
    self.assertGreaterEqual(document.bytes_length, 0)
    # Valid XML is parseable even when the sanitizer later strips active or
    # disallowed content. Sanitization itself must not raise for valid XML.
    result = sanitize_svg(payload)
    self.assertTrue(result.svg.startswith("<svg"))
    self.assertEqual(sanitize_svg(result.svg).svg, result.svg)


add_generated_tests(GeneratedValidParseTests, "valid", VALID_VECTORS, _valid_body)


class ParserExplicitTests(unittest.TestCase):
    def test_tree_shape_and_text(self):
        document = parse_svg("<svg><g id='a'><rect/>text</g></svg>", max_attribute_length=20)
        self.assertEqual(document.root.qname, "svg")
        group = document.root.children[0]
        self.assertIsInstance(group, SvgElement)
        self.assertEqual(group.attributes[0].value, "a")
        self.assertIsInstance(group.children[0], SvgElement)
        self.assertIsInstance(group.children[1], SvgText)

    def test_predefined_entities_decode_once(self):
        document = parse_svg("<svg><text>&lt;&amp;&gt;</text></svg>")
        text = document.root.children[0].children[0]
        self.assertEqual(text.text, "<&>")

    def test_numeric_entity_decoding(self):
        document = parse_svg("<svg><text>&#65;&#x42;</text></svg>")
        self.assertEqual(document.root.children[0].children[0].text, "AB")

    def test_attribute_literal_newline_is_normalized(self):
        document = parse_svg('<svg><rect width="1\n2"/></svg>')
        self.assertEqual(document.root.children[0].attributes[0].value, "1 2")

    def test_attribute_character_reference_newline_is_preserved(self):
        document = parse_svg('<svg><rect width="1&#10;2"/></svg>')
        self.assertEqual(document.root.children[0].attributes[0].value, "1\n2")

    def test_error_carries_stable_code_and_position(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg("<svg>\x01</svg>")
        self.assertEqual(caught.exception.code, ERROR["INVALID_XML_CHAR"])
        self.assertIn("position", caught.exception.details)

    def test_parse_error_has_line_and_column(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg("<svg>\n<g></svg>")
        self.assertEqual(caught.exception.details.get("line"), 2)
        self.assertIsInstance(caught.exception.details.get("column"), int)

    def test_bytes_and_bytearray_inputs(self):
        self.assertIsNotNone(parse_svg(b"<svg/>").root)
        self.assertIsNotNone(parse_svg(bytearray(b"<svg/>")).root)

    def test_memoryview_input(self):
        view = memoryview(b"<svg><rect/></svg>")
        self.assertIsNotNone(parse_svg(view).root)

    def test_memoryview_nbytes_is_checked_before_copy(self):
        view = memoryview(bytearray(b"<svg/>"))
        with self.assertRaises(SvgCageError) as caught:
            parse_svg(view, max_bytes=2)
        self.assertEqual(caught.exception.code, ERROR["MAX_BYTES"])
        self.assertEqual(caught.exception.details["actual"], 6)

    def test_string_input_byte_limit_uses_utf8_length(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg("<svg>雪</svg>", max_bytes=8)
        self.assertEqual(caught.exception.code, ERROR["MAX_BYTES"])

    def test_invalid_input_type_is_typed(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg(42)
        self.assertEqual(caught.exception.code, ERROR["INVALID_INPUT"])

    def test_stats_measure_tree(self):
        report = audit_svg("<svg><g id='x'><rect/>text</g><!--c--></svg>")
        self.assertEqual(report.stats.elements, 3)
        self.assertEqual(report.stats.attributes, 1)
        self.assertEqual(report.stats.max_depth_observed, 3)
        self.assertEqual(report.stats.comments, 1)

    def test_canonical_simple_output(self):
        result = sanitize_svg('<svg xmlns="http://www.w3.org/2000/svg"/>')
        self.assertEqual(result.svg, '<svg xmlns="http://www.w3.org/2000/svg"/>')
        self.assertFalse(result.changed)

    def test_serializer_escapes_text_and_attributes(self):
        result = sanitize_svg('<svg><text>&lt;&amp;&gt;</text></svg>')
        self.assertIn("&lt;&amp;&gt;", result.svg)
        self.assertNotIn("<script", result.svg)


    def test_cdata_close_delimiter_in_text_is_malformed(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg("<svg>]]></svg>")
        self.assertEqual(caught.exception.code, ERROR["MALFORMED_XML"])

    def test_blank_processing_instruction_is_typed(self):
        with self.assertRaises(SvgCageError) as caught:
            parse_svg("<? ?><svg/>")
        self.assertEqual(caught.exception.code, ERROR["PROCESSING_INSTRUCTION_FORBIDDEN"])

    def test_reserved_namespace_declarations_are_rejected(self):
        vectors = [
            '<svg xmlns:xmlns="urn:example"/>',
            '<svg xmlns:x=""/>',
            '<svg xmlns:xml="urn:wrong"/>',
            '<svg xmlns:x="http://www.w3.org/XML/1998/namespace"/>',
        ]
        for payload in vectors:
            with self.assertRaises(SvgCageError) as caught:
                parse_svg(payload)
            self.assertEqual(caught.exception.code, ERROR["NAMESPACE_ERROR"])

    def test_correct_xml_namespace_binding_is_accepted(self):
        document = parse_svg('<svg xmlns:xml="http://www.w3.org/XML/1998/namespace"/>')
        self.assertIsNotNone(document.root)

    def test_audit_accepts_bytearray_and_memoryview(self):
        self.assertTrue(audit_svg(bytearray(b"<svg/>")).safe)
        self.assertTrue(audit_svg(memoryview(b"<svg/>")).safe)


if __name__ == "__main__":
    unittest.main()
