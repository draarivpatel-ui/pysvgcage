"""Shared test helpers for pysvgcage."""
from __future__ import annotations

SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"


def svg_document(inner="", attrs=""):
    if attrs:
        return "<svg " + attrs + ">" + inner + "</svg>"
    return "<svg>" + inner + "</svg>"


def namespaced_svg(inner="", attrs=""):
    namespace = 'xmlns="http://www.w3.org/2000/svg"'
    if attrs:
        namespace += " " + attrs
    return "<svg " + namespace + ">" + inner + "</svg>"


def add_generated_tests(cls, prefix, values, body):
    """Attach one unittest method per value while preserving closure safety."""

    for index, value in enumerate(values):
        method_name = "test_%s_%03d" % (prefix, index)

        def test_method(self, payload=value):
            body(self, payload)

        test_method.__name__ = method_name
        test_method.__doc__ = "generated vector %d" % index
        setattr(cls, method_name, test_method)
    return cls
