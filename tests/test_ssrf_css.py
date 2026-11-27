"""SSRF, external-resource, CSS injection, and stylesheet tests."""
from __future__ import annotations

import unittest

from pysvgcage import audit_svg, sanitize_svg
from pysvgcage.errors import SVGCAGE_ERROR_CODES as ERROR
from helpers import add_generated_tests, svg_document

_RESOURCE_URIS = [
    "https://evil.example/x.svg",
    "http://evil.example/x.png",
    "//evil.example/x.svg",
    "images/x.svg",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "%68ttps://evil.example/x.svg",
    "https://evil.example/x.svg#fragment",
]

EXTERNAL_RESOURCE_VECTORS = []
for _element in ("use", "image", "feImage"):
    for _uri in _RESOURCE_URIS:
        EXTERNAL_RESOURCE_VECTORS.append((_element, _uri))
EXTERNAL_RESOURCE_VECTORS.extend([
    ("mpath", "https://evil.example/path.svg"),
    ("mpath", "//evil.example/path.svg"),
    ("textPath", "https://evil.example/text.svg"),
    ("a", "https://evil.example/"),
    ("a", "//evil.example/"),
])

CSS_URL_ATTRIBUTES = ["fill", "stroke", "filter", "clip-path", "mask"]
CSS_URL_VALUES = [
    "url(http://evil.example/x)",
    "url(https://evil.example/x)",
    "URL(//evil.example/x)",
    "url('https://evil.example/x')",
    'url("https://evil.example/x")',
    "url(data:image/svg+xml,x)",
    "url(javascript:alert(1))",
    "url(#valid) url(https://evil.example/x)",
    "u/**/rl(https://evil.example/x)",
]
CSS_URL_VECTORS = [
    (attribute, value)
    for attribute in CSS_URL_ATTRIBUTES
    for value in CSS_URL_VALUES
]

CSS_LEGACY_VECTORS = [
    "fill: expression(alert(1))",
    "fill: exp\\72 ession(alert(1))",
    "behavior: url(x)",
    "fill: red; behavior: url(x)",
    "-moz-binding: url(x)",
    "fill: -moz-binding",
    "fill: red; @import url(https://evil.example/x)",
    "fill: javascript:alert(1)",
    "fill: data:text/html,x",
    "fill: var(--x)",
    "fill: attr(href)",
    "filter: progid:DXImageTransform.Microsoft.Alpha(opacity=50)",
    "fill: image(https://evil.example/x)",
    "fill: image-set(https://evil.example/x 1x)",
    "fill: src(https://evil.example/x)",
    "fill: cross-fade(url(https://evil.example/x), red, 50%)",
    "fill: u/**/rl(https://evil.example/x)",
    "fill: exp/**/ression(alert(1))",
    "fill: jav/**/ascript:alert(1)",
    "fill: {red}",
    "fill: red}stroke:blue",
    "fill: @media",
    "fill: -o-link(https://evil.example/x)",
    "fill: element(#x)",
    "fill: paint(x)",
]

STYLESHEET_VECTORS = [
    "rect { fill: red }",
    "rect, circle { fill: red; stroke: #000 }",
    "#shape { opacity: 0.5 }",
    ".cls:hover { fill: blue }",
    "rect { fill: url(#local) }",
    "rect { fill: url(https://evil.example/x) }",
    "@import url(https://evil.example/x); rect { fill: red }",
    "@namespace x url(http://evil.example); rect { fill: red }",
    "rect { behavior: url(x) }",
    "rect { fill: expression(alert(1)) }",
    "rect { fill: exp\\72 ession(alert(1)) }",
    "rect[href] { fill: red }",
    "rect { fill: red; width: expression(alert(1)) }",
    "rect { fill: red; z-index: 1 }",
    "rect { fill: red }",
]


class GeneratedExternalResourceTests(unittest.TestCase):
    pass


def _resource_body(self, vector):
    element, uri = vector
    payload = svg_document('<' + element + ' href="' + uri + '">text</' + element + '>')
    result = sanitize_svg(payload)
    self.assertNotIn(uri.split(":", 1)[-1][:12], result.svg)
    self.assertNotIn('href="' + uri + '"', result.svg)
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedExternalResourceTests, "external_resource", EXTERNAL_RESOURCE_VECTORS, _resource_body)


class FragmentAndDataImageTests(unittest.TestCase):
    def test_use_local_fragment_is_retained(self):
        result = sanitize_svg(svg_document('<rect id="shape"/><use href="#shape"/>'))
        self.assertIn('href="#shape"', result.svg)

    def test_image_local_fragment_is_retained(self):
        result = sanitize_svg(svg_document('<image href="#shape"/><rect id="shape"/>'))
        self.assertIn('href="#shape"', result.svg)

    def test_fragment_with_space_is_rejected(self):
        result = sanitize_svg(svg_document('<use href="#bad id"/>'))
        self.assertNotIn('href=', result.svg)

    def test_empty_fragment_is_rejected(self):
        result = sanitize_svg(svg_document('<use href="#"/>'))
        self.assertNotIn('href=', result.svg)

    def test_percent_encoded_fragment_is_rejected(self):
        result = sanitize_svg(svg_document('<use href="#a%20b"/>'))
        self.assertNotIn('href=', result.svg)

    def test_control_obfuscated_fragment_is_rejected(self):
        result = sanitize_svg(svg_document('<use href="#a\tb"/>'))
        self.assertNotIn('href=', result.svg)

    def test_raster_png_data_image_is_opt_in(self):
        uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        payload = svg_document('<image href="' + uri + '"/>')
        denied = sanitize_svg(payload)
        self.assertNotIn("data:image/png", denied.svg)
        allowed = sanitize_svg(payload, allow_data_images=True)
        self.assertIn(uri, allowed.svg)

    def test_raster_jpeg_data_image_is_opt_in(self):
        uri = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2w=="
        result = sanitize_svg(svg_document('<image href="' + uri + '"/>'), allow_data_images=True)
        self.assertIn(uri, result.svg)

    def test_raster_webp_data_image_is_opt_in(self):
        uri = "data:image/webp;base64,UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA"
        result = sanitize_svg(svg_document('<feImage href="' + uri + '"/>'), allow_data_images=True)
        self.assertIn(uri, result.svg)

    def test_svg_data_image_is_never_allowed(self):
        uri = "data:image/svg+xml;base64,PHN2Zz4="
        result = sanitize_svg(svg_document('<image href="' + uri + '"/>'), allow_data_images=True)
        self.assertNotIn("data:image/svg", result.svg)
        self.assertIn(ERROR["DANGEROUS_URI_SCHEME"], [finding.code for finding in result.findings])

    def test_html_data_image_is_never_allowed(self):
        uri = "data:text/html;base64,PHNjcmlwdD4="
        result = sanitize_svg(svg_document('<image href="' + uri + '"/>'), allow_data_images=True)
        self.assertNotIn("data:text/html", result.svg)

    def test_malformed_base64_data_image_is_rejected(self):
        uri = "data:image/png;base64,A"
        result = sanitize_svg(svg_document('<image href="' + uri + '"/>'), allow_data_images=True)
        self.assertNotIn("data:image/png", result.svg)

    def test_whitespace_in_data_payload_is_rejected(self):
        uri = "data:image/png;base64,AA AA"
        result = sanitize_svg(svg_document('<image href="' + uri + '"/>'), allow_data_images=True)
        self.assertNotIn("data:image/png", result.svg)

    def test_data_image_on_use_is_rejected(self):
        uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        result = sanitize_svg(svg_document('<use href="' + uri + '"/>'), allow_data_images=True)
        self.assertNotIn("data:image/png", result.svg)

    def test_data_image_on_link_is_rejected(self):
        uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        result = sanitize_svg(svg_document('<a href="' + uri + '">x</a>'), allow_data_images=True, allow_external_links=True)
        self.assertNotIn("data:image/png", result.svg)


class GeneratedCssUrlTests(unittest.TestCase):
    pass


def _css_url_body(self, vector):
    attribute, value = vector
    quote = "'" if '"' in value else '"'
    payload = svg_document("<rect " + attribute + "=" + quote + value + quote + "/>")
    result = sanitize_svg(payload)
    self.assertNotIn("evil.example", result.svg)
    self.assertNotIn("javascript:", result.svg.lower())
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedCssUrlTests, "css_url", CSS_URL_VECTORS, _css_url_body)


class GeneratedCssLegacyTests(unittest.TestCase):
    pass


def _css_legacy_body(self, declaration):
    escaped = declaration.replace('"', "&quot;")
    payload = svg_document('<rect style="' + escaped + '"/>')
    result = sanitize_svg(payload)
    lowered = result.svg.lower()
    for token in ("evil.example", "expression", "javascript:", "behavior", "-moz-binding", "progid", "@import", "var(", "attr(", "image-set", "cross-fade", "-o-link"):
        self.assertNotIn(token, lowered)
    self.assertFalse(audit_svg(payload).safe)


add_generated_tests(GeneratedCssLegacyTests, "css_legacy", CSS_LEGACY_VECTORS, _css_legacy_body)


class GeneratedStylesheetTests(unittest.TestCase):
    pass


def _stylesheet_body(self, css):
    payload = svg_document("<style>" + css.replace("&", "&amp;").replace("<", "&lt;") + "</style><rect id='shape' class='cls'/>")
    blocked = sanitize_svg(payload)
    self.assertNotIn("<style", blocked.svg)
    enabled = sanitize_svg(payload, allow_style_elements=True)
    self.assertNotIn("evil.example", enabled.svg)
    self.assertNotIn("expression", enabled.svg.lower())
    self.assertNotIn("behavior", enabled.svg.lower())
    self.assertNotIn("z-index", enabled.svg.lower())
    if "url(https" not in css and "expression" not in css and "behavior" not in css and "@" not in css and "[" not in css and "z-index" not in css and "\\" not in css:
        self.assertIn("<style>", enabled.svg)
    self.assertEqual(sanitize_svg(enabled.svg, allow_style_elements=True).svg, enabled.svg)


add_generated_tests(GeneratedStylesheetTests, "stylesheet", STYLESHEET_VECTORS, _stylesheet_body)


class RasterDataImageValidationTests(unittest.TestCase):
    def test_invalid_base64_raster_payload_is_rejected(self):
        payload = svg_document('<image href="data:image/png;base64,AAAA"/>')
        result = sanitize_svg(payload, allow_data_images=True)
        self.assertNotIn("data:image/png", result.svg)
        self.assertFalse(audit_svg(payload, allow_data_images=True).safe)

    def test_mismatched_raster_signature_is_rejected(self):
        jpeg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2w=="
        payload = svg_document('<image href="data:image/png;base64,' + jpeg + '"/>')
        result = sanitize_svg(payload, allow_data_images=True)
        self.assertNotIn("data:image/png", result.svg)


if __name__ == "__main__":
    unittest.main()
