"""Immutable sanitizer policy objects and validated presets."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, FrozenSet, Iterable, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass
from .errors import SVGCAGE_ERROR_CODES as ERROR
from .errors import SvgCageError

SVG_NAMESPACE = "http://www.w3.org/2000/svg"
XLINK_NAMESPACE = "http://www.w3.org/1999/xlink"
XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace"
XMLNS_NAMESPACE = "http://www.w3.org/2000/xmlns/"

# Element names are stored lowercase internally. CANONICAL_ELEMENTS restores
# the capitalization expected by SVG XML during serialization.
CANONICAL_ELEMENTS = {
    "svg": "svg",
    "a": "a",
    "animate": "animate",
    "animatemotion": "animateMotion",
    "animatetransform": "animateTransform",
    "circle": "circle",
    "clippath": "clipPath",
    "defs": "defs",
    "desc": "desc",
    "discard": "discard",
    "ellipse": "ellipse",
    "feblend": "feBlend",
    "fecolormatrix": "feColorMatrix",
    "fecomponenttransfer": "feComponentTransfer",
    "fecomposite": "feComposite",
    "feconvolvematrix": "feConvolveMatrix",
    "fediffuselighting": "feDiffuseLighting",
    "fedisplacementmap": "feDisplacementMap",
    "fedistantlight": "feDistantLight",
    "fedropshadow": "feDropShadow",
    "feflood": "feFlood",
    "fefunca": "feFuncA",
    "fefuncb": "feFuncB",
    "fefuncg": "feFuncG",
    "fefuncr": "feFuncR",
    "fegaussianblur": "feGaussianBlur",
    "feimage": "feImage",
    "femerge": "feMerge",
    "femergenode": "feMergeNode",
    "femorphology": "feMorphology",
    "feoffset": "feOffset",
    "fepointlight": "fePointLight",
    "fespecularlighting": "feSpecularLighting",
    "fespotlight": "feSpotLight",
    "fetile": "feTile",
    "feturbulence": "feTurbulence",
    "filter": "filter",
    "g": "g",
    "image": "image",
    "line": "line",
    "lineargradient": "linearGradient",
    "marker": "marker",
    "mask": "mask",
    "mpath": "mpath",
    "path": "path",
    "pattern": "pattern",
    "polygon": "polygon",
    "polyline": "polyline",
    "radialgradient": "radialGradient",
    "rect": "rect",
    "set": "set",
    "stop": "stop",
    "style": "style",
    "svg": "svg",
    "switch": "switch",
    "symbol": "symbol",
    "text": "text",
    "textpath": "textPath",
    "title": "title",
    "tspan": "tspan",
    "use": "use",
    "view": "view",
}

DEFAULT_ALLOWED_ELEMENTS = frozenset(CANONICAL_ELEMENTS)

# Elements that are never enabled, even by a custom policy. Some are HTML
# embedding primitives that can appear in malicious SVG files; others are SVG
# or XML-events features with script or network behavior.
HARD_BLOCKED_ELEMENTS = frozenset({
    "script",
    "foreignobject",
    "iframe",
    "object",
    "embed",
    "applet",
    "audio",
    "video",
    "canvas",
    "form",
    "input",
    "meta",
    "link",
    "base",
    "frame",
    "frameset",
    "handler",
    "listener",
    "html",
    "body",
    "head",
    "math",
    "annotation-xml",
})

DEFAULT_ALLOWED_ATTRIBUTES = frozenset({
    "id", "class", "style", "lang", "tabindex", "role", "focusable",
    "aria-label", "aria-hidden", "aria-labelledby", "aria-describedby",
    "x", "y", "width", "height", "dx", "dy", "rx", "ry", "cx", "cy", "r",
    "x1", "x2", "y1", "y2", "d", "points", "pathlength", "viewbox",
    "preserveaspectratio", "zoomandpan", "transform", "gradienttransform",
    "patterntransform", "filterres", "filterunits", "primitiveunits",
    "gradientunits", "spreadmethod", "patternunits", "patterncontentunits",
    "markerwidth", "markerheight", "markerunits", "orient", "refx", "refy",
    "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
    "stroke-linecap", "stroke-linejoin", "stroke-miterlimit",
    "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "opacity",
    "color", "visibility", "display", "overflow", "clip-path", "clip-rule",
    "mask", "filter", "marker-start", "marker-mid", "marker-end",
    "font-family", "font-size", "font-size-adjust", "font-stretch",
    "font-style", "font-variant", "font-weight", "text-anchor",
    "text-decoration", "text-rendering", "letter-spacing", "word-spacing",
    "dominant-baseline", "alignment-baseline", "baseline-shift",
    "stop-color", "stop-opacity", "offset", "flood-color", "flood-opacity",
    "lighting-color", "color-interpolation", "color-interpolation-filters",
    "color-rendering", "shape-rendering", "image-rendering", "vector-effect",
    "pointer-events", "textlength", "lengthadjust", "rotate",
    "in", "in2", "result", "mode", "type", "values", "stddeviation",
    "kernelmatrix", "divisor", "bias", "targetx", "targety", "edgemode",
    "kernelunitlength", "preservealpha", "surfacescale", "diffuseconstant",
    "specularconstant", "specularexponent", "limitingconeangle",
    "pointsatx", "pointsaty", "pointsatz", "azimuth", "elevation",
    "xchannelselector", "ychannelselector", "scale", "basefrequency",
    "numoctaves", "seed", "stitchtiles", "radius", "operator", "k1", "k2",
    "k3", "k4", "attributename", "attributetype", "begin", "dur", "end",
    "min", "max", "restart", "repeatcount", "repeatdur", "keytimes",
    "keysplines", "keypoints", "calcmode", "additive", "accumulate",
    "from", "to", "by", "path", "origin", "href", "target", "rel",
    "requiredextensions", "requiredfeatures", "systemlanguage",
})

# Attributes whose values are interpreted as URI-bearing paint servers or CSS
# reference values. They are scanned with the CSS component tokenizer even
# when they appear as XML attributes rather than inside a style declaration.
REFERENCE_ATTRIBUTES = frozenset({
    "fill", "stroke", "filter", "clip-path", "mask", "marker-start",
    "marker-mid", "marker-end", "color-profile",
})

# Numeric dimensions where extremely large coordinates can consume memory or
# CPU in downstream rasterizers. These values are presentation hints, so the
# sanitizer strips out-of-range attributes rather than rejecting the document.
COORDINATE_ATTRIBUTES = frozenset({
    "width", "height", "x", "y", "x1", "x2", "y1", "y2", "cx", "cy", "r",
    "rx", "ry", "stroke-width", "font-size", "filterres",
})

ANIMATION_ELEMENTS = frozenset({"animate", "animatemotion", "animatetransform", "set"})
ANIMATION_VALUE_ATTRIBUTES = frozenset({"from", "to", "by", "values", "keypoints"})
SAFE_ANIMATION_TARGETS = frozenset({
    "x", "y", "width", "height", "dx", "dy", "rx", "ry", "cx", "cy", "r",
    "x1", "x2", "y1", "y2", "opacity", "fill", "fill-opacity", "stroke",
    "stroke-opacity", "stroke-width", "stroke-dasharray", "stroke-dashoffset",
    "color", "visibility", "display", "transform", "gradienttransform",
    "patterntransform", "points", "d", "rotate", "scale", "translate",
    "stop-color", "stop-opacity", "offset", "stddeviation", "radius",
    "basefrequency", "seed", "surfacescale", "specularexponent",
})

_URI_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789+-.")


def _invalid_policy(message: str, field_name: Optional[str] = None) -> SvgCageError:
    return SvgCageError(ERROR["INVALID_POLICY"], message, {"field": field_name})


def _freeze_names(value: Iterable[str], label: str) -> FrozenSet[str]:
    if isinstance(value, str):
        raw_items = (value,)
    else:
        try:
            raw_items = tuple(value)
        except TypeError:
            raise _invalid_policy(label + " must be an iterable of names", label)
    items = []
    for item in raw_items:
        if type(item) is not str:
            raise _invalid_policy(label + " entries must be strings", label)
        normalized = item.strip().lower()
        if not normalized:
            raise _invalid_policy(label + " entries must not be empty", label)
        if any(ord(character) < 0x21 or ord(character) > 0x7E for character in normalized):
            raise _invalid_policy(label + " entries must be printable ASCII names", label)
        items.append(normalized)
    return frozenset(items)


def _freeze_schemes(value: Iterable[str]) -> FrozenSet[str]:
    schemes = _freeze_names(value, "allowed_schemes")
    for scheme in schemes:
        if not scheme or not ("a" <= scheme[0] <= "z"):
            raise _invalid_policy("allowed_schemes entries must be valid URI schemes", "allowed_schemes")
        if any(character not in _URI_SCHEME_CHARS for character in scheme):
            raise _invalid_policy("allowed_schemes entries must be valid URI schemes", "allowed_schemes")
        if scheme in ("javascript", "vbscript", "data", "file", "blob"):
            raise _invalid_policy("dangerous URI schemes cannot be enabled", "allowed_schemes")
    return schemes


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise _invalid_policy(name + " must be a boolean", name)
    return value


def _validate_int(name: str, value: Any, minimum: int = 1) -> int:
    if type(value) is not int or value < minimum or value > 4294967295:
        raise _invalid_policy(name + " must be an integer within the supported range", name)
    return value


def _validate_float(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _invalid_policy(name + " must be a positive number", name)
    try:
        converted = float(value)
    except (OverflowError, ValueError):
        raise _invalid_policy(name + " must be a finite positive number", name)
    if converted <= 0 or converted != converted or converted in (float("inf"), float("-inf")):
        raise _invalid_policy(name + " must be a finite positive number", name)
    return converted


@harden_frozen_dataclass
@dataclass(frozen=True)
class SvgPolicy:
    """Immutable validation and sanitization policy.

    The defaults are deliberately restrictive: no external resource loads, no
    data SVG payloads, no style elements, local fragment references only, and
    hard limits on input size, tree complexity, text, and use amplification.
    """

    allowed_elements: FrozenSet[str] = field(default=DEFAULT_ALLOWED_ELEMENTS)
    allowed_attributes: FrozenSet[str] = field(default=DEFAULT_ALLOWED_ATTRIBUTES)
    allowed_schemes: FrozenSet[str] = field(default=frozenset({"http", "https", "mailto"}))
    allow_external_links: bool = False
    allow_data_images: bool = False
    allow_inline_styles: bool = True
    allow_style_elements: bool = False
    allow_xml_declaration: bool = True
    xml_declaration: bool = False
    max_bytes: int = 1048576
    max_output_bytes: int = 1048576
    max_depth: int = 32
    max_elements: int = 5000
    max_attributes_per_element: int = 64
    max_attribute_length: int = 8192
    max_text_length: int = 65536
    max_use_expansions: int = 1000
    max_id_length: int = 128
    max_css_declarations: int = 256
    max_stylesheet_rules: int = 128
    max_findings: int = 1024
    max_coordinate_magnitude: float = 10000000.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_elements", _freeze_names(self.allowed_elements, "allowed_elements"))
        object.__setattr__(self, "allowed_attributes", _freeze_names(self.allowed_attributes, "allowed_attributes"))
        object.__setattr__(self, "allowed_schemes", _freeze_schemes(self.allowed_schemes))
        for name in (
            "allow_external_links",
            "allow_data_images",
            "allow_inline_styles",
            "allow_style_elements",
            "allow_xml_declaration",
            "xml_declaration",
        ):
            _validate_bool(name, getattr(self, name))
        for name in (
            "max_bytes",
            "max_output_bytes",
            "max_depth",
            "max_elements",
            "max_attributes_per_element",
            "max_attribute_length",
            "max_text_length",
            "max_use_expansions",
            "max_id_length",
            "max_css_declarations",
            "max_stylesheet_rules",
        ):
            _validate_int(name, getattr(self, name))
        _validate_int("max_findings", self.max_findings, minimum=0)
        object.__setattr__(
            self,
            "max_coordinate_magnitude",
            _validate_float("max_coordinate_magnitude", self.max_coordinate_magnitude),
        )

    def replace(self, **changes: Any) -> "SvgPolicy":
        return dataclasses.replace(self, **changes)


DEFAULT_POLICY = SvgPolicy()
_POLICY_FIELDS = frozenset(field.name for field in dataclasses.fields(SvgPolicy))


def normalize_policy(policy: Any = None, **overrides: Any) -> SvgPolicy:
    """Return a validated policy from a policy, mapping, or keyword overrides."""

    if policy is None:
        values = {}
    elif isinstance(policy, SvgPolicy):
        values = {name: getattr(policy, name) for name in _POLICY_FIELDS}
    elif isinstance(policy, Mapping):
        values = dict(policy)
    else:
        raise _invalid_policy("policy must be an SvgPolicy, mapping, or None")
    for key in overrides:
        if key not in _POLICY_FIELDS:
            raise _invalid_policy("unknown policy option " + repr(key), key)
    for key in values:
        if key not in _POLICY_FIELDS:
            raise _invalid_policy("unknown policy option " + repr(key), key)
    values.update(overrides)
    if isinstance(policy, SvgPolicy) and not overrides and not isinstance(policy, Mapping):
        return policy
    merged = {name: getattr(DEFAULT_POLICY, name) for name in _POLICY_FIELDS}
    merged.update(values)
    return SvgPolicy(**merged)


def policy_for_options(policy: Any = None, **options: Any) -> SvgPolicy:
    """Compatibility helper used by the public APIs."""

    return normalize_policy(policy, **options)
