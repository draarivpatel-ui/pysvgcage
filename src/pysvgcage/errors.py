"""Typed errors and stable machine-readable codes for pysvgcage."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

SVGCAGE_ERROR_CODES: Dict[str, str] = {
    "INVALID_INPUT": "PYSVGCAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYSVGCAGE_INVALID_POLICY",
    "INVALID_UTF8": "PYSVGCAGE_INVALID_UTF8",
    "INVALID_XML_CHAR": "PYSVGCAGE_INVALID_XML_CHAR",
    "MALFORMED_XML": "PYSVGCAGE_MALFORMED_XML",
    "XML_DECLARATION_INVALID": "PYSVGCAGE_XML_DECLARATION_INVALID",
    "DOCTYPE_FORBIDDEN": "PYSVGCAGE_DOCTYPE_FORBIDDEN",
    "ENTITY_FORBIDDEN": "PYSVGCAGE_ENTITY_FORBIDDEN",
    "ELEMENT_DECLARATION_FORBIDDEN": "PYSVGCAGE_ELEMENT_DECLARATION_FORBIDDEN",
    "ATTLIST_FORBIDDEN": "PYSVGCAGE_ATTLIST_FORBIDDEN",
    "NOTATION_FORBIDDEN": "PYSVGCAGE_NOTATION_FORBIDDEN",
    "PROCESSING_INSTRUCTION_FORBIDDEN": "PYSVGCAGE_PROCESSING_INSTRUCTION_FORBIDDEN",
    "UNKNOWN_ENTITY": "PYSVGCAGE_UNKNOWN_ENTITY",
    "ILLEGAL_CHAR_REF": "PYSVGCAGE_ILLEGAL_CHAR_REF",
    "DUPLICATE_ATTRIBUTE": "PYSVGCAGE_DUPLICATE_ATTRIBUTE",
    "UNBOUND_PREFIX": "PYSVGCAGE_UNBOUND_PREFIX",
    "NAMESPACE_ERROR": "PYSVGCAGE_NAMESPACE_ERROR",
    "ROOT_NOT_SVG": "PYSVGCAGE_ROOT_NOT_SVG",
    "MAX_BYTES": "PYSVGCAGE_MAX_BYTES",
    "MAX_OUTPUT_BYTES": "PYSVGCAGE_MAX_OUTPUT_BYTES",
    "MAX_DEPTH": "PYSVGCAGE_MAX_DEPTH",
    "MAX_ELEMENTS": "PYSVGCAGE_MAX_ELEMENTS",
    "MAX_ATTRIBUTES_PER_ELEMENT": "PYSVGCAGE_MAX_ATTRIBUTES_PER_ELEMENT",
    "MAX_ATTRIBUTE_LENGTH": "PYSVGCAGE_MAX_ATTRIBUTE_LENGTH",
    "MAX_TEXT_LENGTH": "PYSVGCAGE_MAX_TEXT_LENGTH",
    "MAX_USE_EXPANSIONS": "PYSVGCAGE_MAX_USE_EXPANSIONS",
    "MAX_FINDINGS": "PYSVGCAGE_MAX_FINDINGS",
    "SERIALIZATION_ERROR": "PYSVGCAGE_SERIALIZATION_ERROR",
    "SCRIPT_ELEMENT": "PYSVGCAGE_SCRIPT_ELEMENT",
    "ACTIVE_CONTENT_ELEMENT": "PYSVGCAGE_ACTIVE_CONTENT_ELEMENT",
    "DISALLOWED_ELEMENT": "PYSVGCAGE_DISALLOWED_ELEMENT",
    "DISALLOWED_ATTRIBUTE": "PYSVGCAGE_DISALLOWED_ATTRIBUTE",
    "EVENT_HANDLER_ATTRIBUTE": "PYSVGCAGE_EVENT_HANDLER_ATTRIBUTE",
    "DANGEROUS_URI_SCHEME": "PYSVGCAGE_DANGEROUS_URI_SCHEME",
    "EXTERNAL_RESOURCE": "PYSVGCAGE_EXTERNAL_RESOURCE",
    "INVALID_FRAGMENT": "PYSVGCAGE_INVALID_FRAGMENT",
    "CSS_DANGEROUS": "PYSVGCAGE_CSS_DANGEROUS",
    "CSS_EXTERNAL_RESOURCE": "PYSVGCAGE_CSS_EXTERNAL_RESOURCE",
    "STYLE_ELEMENT": "PYSVGCAGE_STYLE_ELEMENT",
    "COMMENT_STRIPPED": "PYSVGCAGE_COMMENT_STRIPPED",
    "CDATA_STRIPPED": "PYSVGCAGE_CDATA_STRIPPED",
    "NAMESPACE_CONFUSION": "PYSVGCAGE_NAMESPACE_CONFUSION",
    "DUPLICATE_ID": "PYSVGCAGE_DUPLICATE_ID",
    "INVALID_ID": "PYSVGCAGE_INVALID_ID",
    "USE_CYCLE": "PYSVGCAGE_USE_CYCLE",
    "USE_AMPLIFICATION": "PYSVGCAGE_USE_AMPLIFICATION",
    "ANIMATION_TARGET": "PYSVGCAGE_ANIMATION_TARGET",
    "COORDINATE_LIMIT": "PYSVGCAGE_COORDINATE_LIMIT",
}

CODE = SVGCAGE_ERROR_CODES
ERROR_CODES = SVGCAGE_ERROR_CODES

for _constant_name, _constant_value in SVGCAGE_ERROR_CODES.items():
    globals()[_constant_value] = _constant_value


class SvgCageError(ValueError):
    """Security-policy, input-validation, or well-formedness failure.

    ``code`` is stable and machine-readable. ``reason`` is the human-readable
    message without the code prefix. Additional structured values live in the
    immutable ``details`` mapping.
    """

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None) -> None:
        self.code = code
        self.reason = message
        clean_details: Dict[str, Any] = {}
        if details:
            for key, value in details.items():
                if value is not None:
                    clean_details[key] = value
        self.details = MappingProxyType(clean_details)
        for key, value in clean_details.items():
            attribute_name = "svg_name" if key == "name" else key
            if attribute_name.isidentifier() and not hasattr(type(self), attribute_name):
                object.__setattr__(self, attribute_name, value)
        super().__init__(code + ": " + message)

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "name": type(self).__name__,
            "code": self.code,
            "reason": self.reason,
        }
        for key, value in self.details.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                output[key] = value
        return output


def error_details(position: Optional[int] = None, line: Optional[int] = None, column: Optional[int] = None, **extra: Any) -> Dict[str, Any]:
    details: Dict[str, Any] = {}
    if position is not None:
        details["position"] = position
    if line is not None:
        details["line"] = line
    if column is not None:
        details["column"] = column
    for key, value in extra.items():
        if value is not None:
            details[key] = value
    return details
