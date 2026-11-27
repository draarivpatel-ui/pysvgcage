"""Canonical XML serializer for sanitized SVG trees."""
from __future__ import annotations

from typing import List

from .errors import SVGCAGE_ERROR_CODES as ERROR
from .errors import SvgCageError
from .model import SvgComment, SvgDocument, SvgElement, SvgText
from .parser import is_valid_xml_char, is_valid_xml_name
from .policy import SvgPolicy, XML_NAMESPACE, XMLNS_NAMESPACE, normalize_policy


def escape_xml_text(value: str) -> str:
    """Escape character data for canonical XML output."""

    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def escape_xml_attribute(value: str) -> str:
    """Escape an attribute value and preserve significant whitespace."""

    output: List[str] = []
    for character in value:
        if character == "&":
            output.append("&amp;")
        elif character == "<":
            output.append("&lt;")
        elif character == ">":
            output.append("&gt;")
        elif character == '"':
            output.append("&quot;")
        elif character == "\t":
            output.append("&#9;")
        elif character == "\n":
            output.append("&#10;")
        elif character == "\r":
            output.append("&#13;")
        else:
            output.append(character)
    return "".join(output)


def _valid_text(value: str) -> bool:
    return all(is_valid_xml_char(character) for character in value)


def _serialize_element(element: SvgElement, output: List[str], depth: int, policy: SvgPolicy, inherited_scope: object = None) -> None:
    if depth > policy.max_depth:
        raise SvgCageError(
            ERROR["MAX_DEPTH"],
            "maximum output depth exceeded",
            {"limit": policy.max_depth, "actual": depth},
        )
    if not is_valid_xml_name(element.qname):
        raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "element name is not a valid XML name", {"element": element.qname})
    scope = dict(inherited_scope or {})
    seen_attributes = set()
    for attribute in element.attributes:
        if not is_valid_xml_name(attribute.qname):
            raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "attribute name is not a valid XML name", {"attribute": attribute.qname})
        if attribute.qname in seen_attributes:
            raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "duplicate attribute in output tree", {"attribute": attribute.qname})
        seen_attributes.add(attribute.qname)
        if not _valid_text(attribute.value):
            raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "attribute value contains an invalid XML character", {"attribute": attribute.qname})
        if len(attribute.value) > policy.max_attribute_length:
            raise SvgCageError(ERROR["MAX_ATTRIBUTE_LENGTH"], "attribute value exceeds the configured length bound", {"attribute": attribute.qname})
        if attribute.qname == "xmlns":
            scope[""] = attribute.value
        elif attribute.qname.startswith("xmlns:") and len(attribute.qname) > 6:
            scope[attribute.qname[6:]] = attribute.value
    if element.prefix and element.prefix not in scope:
        raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "element prefix is not bound in the output tree", {"element": element.qname})
    for attribute in element.attributes:
        if attribute.prefix and attribute.prefix not in ("xml", "xmlns") and attribute.prefix not in scope:
            raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "attribute prefix is not bound in the output tree", {"attribute": attribute.qname})

    output.append("<")
    output.append(element.qname)
    attributes = sorted(element.attributes, key=lambda attribute: attribute.qname)
    for attribute in attributes:
        output.append(" ")
        output.append(attribute.qname)
        output.append('="')
        output.append(escape_xml_attribute(attribute.value))
        output.append('"')
    meaningful_children = [child for child in element.children if not isinstance(child, SvgComment)]
    if not meaningful_children:
        output.append("/>")
        return
    output.append(">")
    for child in meaningful_children:
        if isinstance(child, SvgElement):
            _serialize_element(child, output, depth + 1, policy, scope)
        elif isinstance(child, SvgText):
            if not _valid_text(child.text):
                raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "text contains an invalid XML character")
            output.append(escape_xml_text(child.text))
    output.append("</")
    output.append(element.qname)
    output.append(">")


def serialize_document(document: SvgDocument, *, policy: object = None, xml_declaration: object = None, **options: object) -> str:
    """Serialize a tree in a deterministic, canonical XML form.

    Comments and CDATA markers never survive serialization. CDATA content that
    was accepted as text is emitted as ordinary escaped character data.
    """

    resolved = normalize_policy(policy, **options)
    if document.root is None:
        raise SvgCageError(ERROR["SERIALIZATION_ERROR"], "document has no root element")
    output: List[str] = []
    include_declaration = resolved.xml_declaration if xml_declaration is None else bool(xml_declaration)
    if include_declaration:
        output.append('<?xml version="1.0"?>')
    _serialize_element(document.root, output, 1, resolved)
    serialized = "".join(output)
    output_bytes = len(serialized.encode("utf-8"))
    if output_bytes > resolved.max_output_bytes:
        raise SvgCageError(
            ERROR["MAX_OUTPUT_BYTES"],
            "maximum serialized SVG byte length exceeded",
            {"limit": resolved.max_output_bytes, "actual": output_bytes},
        )
    return serialized


def serialize_svg(document: SvgDocument, *, policy: object = None, **options: object) -> str:
    return serialize_document(document, policy=policy, **options)
