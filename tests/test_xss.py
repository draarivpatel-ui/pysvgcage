"""XSS, active content, event handler, and animation abuse tests."""
from __future__ import annotations

import unittest

from pysvgcage import audit_svg, sanitize_svg
from pysvgcage.errors import SVGCAGE_ERROR_CODES as ERROR
from helpers import add_generated_tests, svg_document


DANGEROUS_ELEMENTS = [
    "script", "SCRIPT", "ScRiPt", "foreignObject", "FOREIGNOBJECT",
    "iframe", "object", "embed", "applet", "audio", "video", "canvas",
    "form", "input", "meta", "link", "base", "frame", "frameset",
    "handler", "listener", "math",
]

EVENT_ATTRIBUTES = [
    "onload", "onerror", "onclick", "onbegin", "onend", "onrepeat",
    "onactivate", "onfocusin", "onfocusout", "onmouseover", "onmouseout",
    "onmousedown", "onmouseup", "onmousemove", "onkeydown", "onkeyup",
    "onkeypress", "onsubmit", "onreset", "oninput", "onchange", "onwheel",
    "ontouchstart", "ontouchend", "onpointerdown", "onpointerup",
    "onanimationstart", "onanimationend", "ontransitionend", "onscroll",
    "onzoom", "onLoad", "ONERROR", "xml:onload", "p:onclick",
]

DANGEROUS_URIS = [
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,%3Cscript%3Ealert(1)%3C/script%3E",
    "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+",
    "java\tscript:alert(1)",
    "java&#x09;script:alert(1)",
    "java&#10;script:alert(1)",
    "java&#x0D;script:alert(1)",
    "  javaScript:alert(1)",
    "javascript :alert(1)",
    "j a v a s c r i p t:alert(1)",
    "&#x6a;avascript:alert(1)",
    "&#106;avascript:alert(1)",
    "&amp;#x6a;avascript:alert(1)",
    "%6aavascript:alert(1)",
    "j%61vascript:alert(1)",
    "java%09script:alert(1)",
    "jav\u00a0script:alert(1)",
    "jav\u200bscript:alert(1)",
    "java\x7fscript:alert(1)",
    "jav\u0085script:alert(1)",
    "vbscript :msgbox(1)",
    "v b s c r i p t:msgbox(1)",
    "%76bscript:msgbox(1)",
    "data:text/html;base64,PHNjcmlwdD4=",
    "data:image/svg+xml,%3Csvg%20onload%3Dalert(1)%3E",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "data:image/png;base64,AAAA",
    "file:///etc/passwd",
    "blob:https://evil.example/id",
    "filesystem:https://evil.example/path",
    "//evil.example/resource.svg",
    "\\\\evil.example\\resource.svg",
    "https://evil.example/pixel.png",
    "http://evil.example/pixel.png",
    "//javascript:alert(1)",
    "///evil.example/resource.svg",
    "java&#x73;cript:alert(1)",
    "jav&#x61;script:alert(1)",
    "javascript&#58;alert(1)",
    "&#x4a;avaScript:alert(1)",
    "&#x6A;avascript:alert(1)",
    "%4Aavascript:alert(1)",
    "java%2fscript:alert(1)",
    "java%00script:alert(1)",
    "jav%C3%A0script:alert(1)",
    "data:image/svg+xml",
    "DaTa:TeXt/HtMl,x",
    "javascript:confirm(1)//comment",
]

ANIMATION_VECTORS = [
    '<set attributeName="href" to="javascript:alert(1)"/>',
    '<set attributeName="xlink:href" to="javascript:alert(1)"/>',
    '<set attributeName="HREF" to="javascript:alert(1)"/>',
    '<set attributeName="onload" to="alert(1)"/>',
    '<set attributeName="onclick" to="alert(1)"/>',
    '<animate attributeName="href" values="javascript:alert(1)"/>',
    '<animate attributeName="src" values="https://evil.example/x"/>',
    '<animate attributeName="style" values="fill:red"/>',
    '<animate values="0;1"/>',
    '<animate attributeName="" values="0;1"/>',
    '<animateTransform attributeName="href" values="0;1"/>',
    '<animateTransform attributeName="xlink:href" values="0;1"/>',
    '<animateTransform attributeName="onbegin" values="0;1"/>',
    '<set attributeName="x" to="javascript:alert(1)"/>',
    '<animate attributeName="x" values="javascript:alert(1)"/>',
    '<animate attributeName="x" from="javascript:alert(1)"/>',
    '<animate attributeName="x" by="javascript:alert(1)"/>',
    '<animate attributeName="fill" values="url(https://evil.example/x)"/>',
    '<animate attributeName="transform" values="expression(alert(1))"/>',
    '<animate attributeName="x" values="data:text/html,x"/>',
    '<set ATTRIBUTENAME="href" to="javascript:alert(1)"/>',
    '<animate attributename="HREF" values="x"/>',
    '<animate attributeName="xlink:HREF" values="x"/>',
]


class GeneratedDangerousElementTests(unittest.TestCase):
    pass


def _element_body(self, tag):
    payload = "<" + tag + ">x</" + tag + ">"
    result = sanitize_svg(svg_document(payload))
    lowered = result.svg.lower()
    self.assertNotIn("<" + tag.lower(), lowered)
    self.assertTrue(result.stripped_elements)
    report = audit_svg(svg_document(payload))
    self.assertFalse(report.safe)


add_generated_tests(GeneratedDangerousElementTests, "dangerous_element", DANGEROUS_ELEMENTS, _element_body)


class GeneratedEventTests(unittest.TestCase):
    pass


def _event_body(self, attribute):
    attrs = attribute + '="alert(1)"'
    if attribute.startswith("p:"):
        attrs += ' xmlns:p="urn:example"'
    payload = svg_document("<rect " + attrs + "/>")
    result = sanitize_svg(payload)
    self.assertNotIn("alert(1)", result.svg)
    self.assertTrue(any(finding.code == ERROR["EVENT_HANDLER_ATTRIBUTE"] for finding in result.findings))
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedEventTests, "event_attribute", EVENT_ATTRIBUTES, _event_body)


class GeneratedDangerousUriTests(unittest.TestCase):
    pass


def _uri_body(self, uri):
    payload = svg_document('<a href="' + uri + '">link</a>')
    result = sanitize_svg(payload)
    self.assertNotIn('href="', result.svg)
    self.assertTrue(result.stripped_attributes)
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedDangerousUriTests, "dangerous_uri", DANGEROUS_URIS, _uri_body)


class GeneratedAnimationTests(unittest.TestCase):
    pass


def _animation_body(self, inner):
    payload = svg_document(inner)
    result = sanitize_svg(payload)
    lowered = result.svg.lower()
    self.assertNotIn("javascript:", lowered)
    self.assertNotIn("data:text/html", lowered)
    self.assertNotIn("url(https://evil", lowered)
    self.assertTrue(result.findings)
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedAnimationTests, "animation", ANIMATION_VECTORS, _animation_body)


class MutationAndNamespaceXssTests(unittest.TestCase):
    def test_entity_encoded_script_text_is_escaped(self):
        result = sanitize_svg(svg_document("<text>&lt;script&gt;alert(1)&lt;/script&gt;</text>"))
        self.assertNotIn("<script", result.svg)
        self.assertIn("&lt;script&gt;", result.svg)

    def test_xhtml_namespaced_script_is_blocked(self):
        payload = '<svg><script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script></svg>'
        result = sanitize_svg(payload)
        self.assertNotIn("script", result.svg.lower())
        self.assertIn(ERROR["SCRIPT_ELEMENT"], [finding.code for finding in result.findings])

    def test_uppercase_href_is_canonicalized_and_removed(self):
        result = sanitize_svg(svg_document('<a HREF="javascript:alert(1)">x</a>'))
        self.assertNotIn("href", result.svg.lower())
        self.assertIn("a/@HREF", result.stripped_attributes)

    def test_xlink_href_is_canonicalized_then_validated(self):
        payload = '<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="javascript:alert(1)"/></svg>'
        result = sanitize_svg(payload)
        self.assertNotIn("href", result.svg.lower())
        self.assertIn(ERROR["DANGEROUS_URI_SCHEME"], [finding.code for finding in result.findings])

    def test_conflicting_href_namespace_variants_cannot_create_parser_differential(self):
        payload = '<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use href="#safe" xlink:href="javascript:alert(1)"/></svg>'
        result = sanitize_svg(payload)
        self.assertNotIn("javascript:", result.svg)
        self.assertNotIn('href="javascript:', result.svg)

    def test_nested_svg_script_is_blocked(self):
        result = sanitize_svg(svg_document("<svg><script>alert(1)</script></svg>"))
        self.assertNotIn("<script", result.svg.lower())

    def test_comment_cannot_reassemble_script_tag(self):
        result = sanitize_svg(svg_document("<!-- <script>alert(1)</script> --><rect/>"))
        self.assertNotIn("<script", result.svg.lower())

    def test_interleaved_script_spelling_is_malformed_xml(self):
        report = audit_svg("<svg><scr<script>ipt>alert(1)</script></svg>")
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MALFORMED_XML"], [finding.code for finding in report.findings])

    def test_script_inside_cdata_remains_inert_escaped_text(self):
        result = sanitize_svg(svg_document("<text><![CDATA[<script>alert(1)</script>]]></text>"))
        self.assertNotIn("<script", result.svg.lower())
        self.assertIn("&lt;script&gt;", result.svg)

    def test_sanitized_output_is_safe_on_second_audit(self):
        payload = svg_document('<rect onload="alert(1)" fill="red"/><script>alert(1)</script>')
        result = sanitize_svg(payload)
        self.assertTrue(audit_svg(result.svg).safe)
        self.assertEqual(sanitize_svg(result.svg).svg, result.svg)


if __name__ == "__main__":
    unittest.main()
