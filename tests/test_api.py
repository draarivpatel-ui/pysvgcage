"""Public API, idempotence, policy validation, and namespace tests."""
from __future__ import annotations

import dataclasses
import unittest

from pysvgcage import (
    SvgCage,
    SvgCageError,
    SvgPolicy,
    audit_svg,
    create_svg_cage,
    is_safe_svg,
    sanitize_svg,
    validate_svg,
)
from pysvgcage.errors import SVGCAGE_ERROR_CODES as ERROR
from pysvgcage.policy import normalize_policy
from helpers import add_generated_tests, namespaced_svg, svg_document

IDEMPOTENCE_VECTORS = [
    "<svg/>",
    "<svg></svg>",
    namespaced_svg(),
    namespaced_svg('<rect width="10" height="20" fill="red"/>'),
    "<svg><rect width='10' height='20'/></svg>",
    "<svg>\n  <g><rect/></g>\n</svg>",
    svg_document("<text>hello &amp; goodbye</text>"),
    svg_document("<text><![CDATA[x < y]]></text>"),
    svg_document("<!--comment--><rect/>"),
    svg_document("<rect style='fill:red;stroke:blue'/>"),
    svg_document("<rect style='fill: red'/>"),
    svg_document("<rect fill='url(#a) red'/><linearGradient id='a'/>"),
    svg_document("<rect id='a'/><use href='#a'/>"),
    svg_document("<rect id='a'/><use href='#missing'/>"),
    svg_document("<animate attributeName='x' values='0;1' dur='1s'/>"),
    svg_document("<set attributeName='x' to='4'/>"),
    svg_document("<script>alert(1)</script><rect/>"),
    svg_document("<rect onload='alert(1)'/>"),
    svg_document("<a href='javascript:alert(1)'>x</a>"),
    svg_document("<image href='https://evil.example/x'/>"),
    '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><rect id="a"/><use xlink:href="#a"/></svg>',
    '<svg:svg xmlns:svg="http://www.w3.org/2000/svg"><svg:rect/></svg:svg>',
    svg_document("<style>rect { fill: red }</style><rect/>"),
    svg_document("<foo/><rect/>"),
    svg_document("<rect width='1&#10;2'/>"),
]

POLICY_VECTORS = [
    ({"max_bytes": 0},),
    ({"max_bytes": -1},),
    ({"max_bytes": True},),
    ({"max_depth": 0},),
    ({"max_elements": "10"},),
    ({"max_attributes_per_element": 0},),
    ({"max_attribute_length": 0},),
    ({"max_text_length": 0},),
    ({"max_use_expansions": 0},),
    ({"max_id_length": 0},),
    ({"max_coordinate_magnitude": 0},),
    ({"max_coordinate_magnitude": float("nan")},),
    ({"max_coordinate_magnitude": 10 ** 10000},),
    ({"allow_data_images": "yes"},),
    ({"allowed_schemes": {"javascript"}},),
    ({"unknown_option": True},),
]


class GeneratedIdempotenceTests(unittest.TestCase):
    pass


def _idempotence_body(self, payload):
    result = sanitize_svg(payload)
    second = sanitize_svg(result.svg)
    self.assertEqual(second.svg, result.svg)
    self.assertTrue(audit_svg(result.svg).safe)
    self.assertNotIn("<script", result.svg.lower())
    self.assertNotIn("javascript:", result.svg.lower())


add_generated_tests(GeneratedIdempotenceTests, "idempotence", IDEMPOTENCE_VECTORS, _idempotence_body)


class GeneratedPolicyValidationTests(unittest.TestCase):
    pass


def _policy_body(self, vector):
    (options,) = vector
    with self.assertRaises(SvgCageError) as caught:
        normalize_policy(options)
    self.assertEqual(caught.exception.code, ERROR["INVALID_POLICY"])


add_generated_tests(GeneratedPolicyValidationTests, "invalid_policy", POLICY_VECTORS, _policy_body)


class NamespaceTests(unittest.TestCase):
    def test_prefixed_svg_root_is_canonicalized(self):
        result = sanitize_svg('<svg:svg xmlns:svg="http://www.w3.org/2000/svg"/>')
        self.assertTrue(result.svg.startswith("<svg "))
        self.assertIn('xmlns="http://www.w3.org/2000/svg"', result.svg)

    def test_prefixed_svg_child_is_canonicalized(self):
        result = sanitize_svg('<svg xmlns:svg="http://www.w3.org/2000/svg"><svg:rect/></svg>')
        self.assertIn("<rect/>", result.svg)

    def test_foreign_namespace_element_is_stripped(self):
        result = sanitize_svg('<svg><x:rect xmlns:x="urn:example"/></svg>')
        self.assertNotIn("rect", result.svg)

    def test_wrong_namespace_uri_is_rejected_at_root(self):
        with self.assertRaises(SvgCageError) as caught:
            sanitize_svg('<svg xmlns="urn:wrong"><rect/></svg>')
        self.assertEqual(caught.exception.code, ERROR["ROOT_NOT_SVG"])

    def test_namespaced_attribute_is_stripped(self):
        result = sanitize_svg('<svg><rect xmlns:p="urn:example" p:fill="red"/></svg>')
        self.assertNotIn("fill", result.svg)

    def test_xlink_href_is_canonicalized(self):
        payload = '<svg xmlns:xlink="http://www.w3.org/1999/xlink"><rect id="a"/><use xlink:href="#a"/></svg>'
        result = sanitize_svg(payload)
        self.assertIn('href="#a"', result.svg)
        self.assertNotIn("xlink", result.svg)

    def test_alternate_prefix_bound_to_xlink_is_canonicalized(self):
        payload = '<svg xmlns:x="http://www.w3.org/1999/xlink"><rect id="a"/><use x:href="#a"/></svg>'
        result = sanitize_svg(payload)
        self.assertIn('href="#a"', result.svg)

    def test_wrong_xlink_namespace_is_stripped(self):
        payload = '<svg xmlns:xlink="urn:wrong"><use xlink:href="#a"/></svg>'
        result = sanitize_svg(payload)
        self.assertNotIn("href", result.svg)

    def test_duplicate_expanded_names_are_rejected(self):
        payload = '<svg xmlns:a="urn:x" xmlns:b="urn:x"><rect a:href="1" b:href="2"/></svg>'
        with self.assertRaises(SvgCageError):
            sanitize_svg(payload)

    def test_unbound_prefixed_element_is_rejected(self):
        with self.assertRaises(SvgCageError) as caught:
            sanitize_svg("<x:svg/>")
        self.assertEqual(caught.exception.code, ERROR["UNBOUND_PREFIX"])


class PublicApiTests(unittest.TestCase):
    def test_policy_is_immutable(self):
        policy = SvgPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.max_bytes = 1

    def test_object_setattr_cannot_mutate_policy(self):
        policy = SvgPolicy()
        original = policy.max_bytes
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(policy, "max_bytes", 1)
        self.assertEqual(policy.max_bytes, original)

    def test_object_setattr_cannot_mutate_result_objects(self):
        result = sanitize_svg("<svg/>")
        report = audit_svg("<svg/>")
        original_svg = result.svg
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(result, "svg", "<script>alert(1)</script>")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(report, "safe", False)
        self.assertEqual(result.svg, original_svg)
        self.assertTrue(report.safe)

    def test_policy_replace_returns_new_object(self):
        policy = SvgPolicy()
        changed = policy.replace(max_bytes=100)
        self.assertNotEqual(policy.max_bytes, changed.max_bytes)
        self.assertEqual(changed.max_bytes, 100)

    def test_facade_uses_bound_policy(self):
        cage = SvgCage(max_bytes=4)
        with self.assertRaises(SvgCageError):
            cage.sanitize("<svg/>")

    def test_create_svg_cage(self):
        cage = create_svg_cage()
        self.assertTrue(cage.is_safe("<svg/>"))

    def test_validate_svg_returns_report_for_safe_input(self):
        report = validate_svg("<svg/>")
        self.assertTrue(report.safe)

    def test_validate_svg_raises_for_unsafe_input(self):
        with self.assertRaises(SvgCageError) as caught:
            validate_svg('<svg onload="alert(1)"/>')
        self.assertEqual(caught.exception.code, ERROR["EVENT_HANDLER_ATTRIBUTE"])

    def test_is_safe_svg_boolean(self):
        self.assertTrue(is_safe_svg("<svg/>"))
        self.assertFalse(is_safe_svg('<svg onload="alert(1)"/>'))

    def test_result_and_report_are_immutable_dataclasses(self):
        result = sanitize_svg("<svg/>")
        report = audit_svg("<svg/>")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.svg = "changed"
        with self.assertRaises(dataclasses.FrozenInstanceError):
            report.safe = False

    def test_result_to_dict_shape(self):
        data = sanitize_svg('<svg onload="x"/>').to_dict()
        self.assertIn("svg", data)
        self.assertIn("changed", data)
        self.assertIn("stripped_attributes", data)
        self.assertIn("findings", data)
        self.assertIn("stats", data)

    def test_finding_details_are_immutable(self):
        finding = sanitize_svg('<svg onload="x"/>').findings[0]
        with self.assertRaises(TypeError):
            finding.details["x"] = 1


if __name__ == "__main__":
    unittest.main()
