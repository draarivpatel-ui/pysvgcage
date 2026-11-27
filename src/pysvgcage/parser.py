"""Dedicated, strict, bounded XML parser for SVG documents.

This module intentionally implements its own lexical scanner and tree builder.
It performs no entity expansion beyond XML's five predefined entities and
numeric character references, rejects document type declarations and
processing instructions, and never performs error recovery. The sanitizer can
therefore reason about one canonical tree rather than browser-specific parse
repair behavior.
"""
from __future__ import annotations

import bisect
from typing import Dict, List, Optional, Tuple

from .errors import SVGCAGE_ERROR_CODES as ERROR
from .errors import SvgCageError, error_details
from .model import SvgAttribute, SvgComment, SvgDocument, SvgElement, SvgText
from .policy import SvgPolicy, XML_NAMESPACE, XMLNS_NAMESPACE, normalize_policy

_XML_SPACE = " \t\n\r"
_PREDEFINED_ENTITIES = {
    "lt": "<",
    "gt": ">",
    "amp": "&",
    "quot": '"',
    "apos": "'",
}


def is_valid_xml_char(character: str) -> bool:
    codepoint = ord(character)
    return (
        character in "\t\n\r"
        or 0x20 <= codepoint <= 0xD7FF
        or 0xE000 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0x10FFFF
    )


def _validate_xml_chars(text: str, position_offset: int = 0) -> None:
    for index, character in enumerate(text):
        if not is_valid_xml_char(character):
            codepoint = ord(character)
            raise SvgCageError(
                ERROR["INVALID_XML_CHAR"],
                "input contains a character that is not valid in XML 1.0",
                {"position": position_offset + index, "codepoint": codepoint},
            )


def _is_name_start(character: str) -> bool:
    codepoint = ord(character)
    return (
        character in "_:"
        or "A" <= character <= "Z"
        or "a" <= character <= "z"
        or 0xC0 <= codepoint <= 0xD6
        or 0xD8 <= codepoint <= 0xF6
        or 0xF8 <= codepoint <= 0x2FF
        or 0x370 <= codepoint <= 0x37D
        or 0x37F <= codepoint <= 0x1FFF
        or 0x200C <= codepoint <= 0x200D
        or 0x2070 <= codepoint <= 0x218F
        or 0x2C00 <= codepoint <= 0x2FEF
        or 0x3001 <= codepoint <= 0xD7FF
        or 0xF900 <= codepoint <= 0xFDCF
        or 0xFDF0 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0xEFFFF
    )


def _is_name_character(character: str) -> bool:
    codepoint = ord(character)
    return (
        _is_name_start(character)
        or character in ".-·"
        or "0" <= character <= "9"
        or 0x0300 <= codepoint <= 0x036F
        or 0x203F <= codepoint <= 0x2040
    )


def _is_valid_xml_name(name: str) -> bool:
    if not name or not _is_name_start(name[0]):
        return False
    if name.count(":") > 1 or name.startswith(":") or name.endswith(":"):
        return False
    return all(_is_name_character(character) for character in name[1:])


def is_valid_xml_name(name: str) -> bool:
    """Return True for the conservative XML 1.0 name subset accepted here."""

    return _is_valid_xml_name(name)


def _split_qname(qname: str) -> Tuple[Optional[str], str]:
    if ":" in qname:
        prefix, local = qname.split(":", 1)
        return prefix, local
    return None, qname


def _line_column(newlines: List[int], position: int) -> Tuple[int, int]:
    line_index = bisect.bisect_right(newlines, position)
    if line_index == 0:
        column = position + 1
    else:
        column = position - newlines[line_index - 1]
    return line_index + 1, column


def _decode_entities(raw: str, base_position: int, newlines: List[int]) -> str:
    """Decode XML's fixed entity set exactly once, with strict validation."""

    if "&" not in raw:
        return raw
    output: List[str] = []
    index = 0
    while index < len(raw):
        amp = raw.find("&", index)
        if amp == -1:
            output.append(raw[index:])
            break
        output.append(raw[index:amp])
        semicolon = raw.find(";", amp + 1)
        if semicolon == -1:
            line, column = _line_column(newlines, base_position + amp)
            raise SvgCageError(
                ERROR["UNKNOWN_ENTITY"],
                "unterminated entity reference",
                error_details(base_position + amp, line, column),
            )
        body = raw[amp + 1:semicolon]
        absolute = base_position + amp
        if not body:
            line, column = _line_column(newlines, absolute)
            raise SvgCageError(ERROR["UNKNOWN_ENTITY"], "empty entity reference", error_details(absolute, line, column))
        if body in _PREDEFINED_ENTITIES:
            output.append(_PREDEFINED_ENTITIES[body])
        elif body.startswith("#x") or body.startswith("#X"):
            digits = body[2:]
            significant = digits.lstrip("0") or "0"
            if not digits or len(significant) > 6 or any(character not in "0123456789abcdefABCDEF" for character in digits):
                line, column = _line_column(newlines, absolute)
                raise SvgCageError(ERROR["ILLEGAL_CHAR_REF"], "invalid hexadecimal character reference", error_details(absolute, line, column))
            codepoint = int(significant, 16)
            output.append(_chr_xml(codepoint, absolute, newlines))
        elif body.startswith("#"):
            digits = body[1:]
            significant = digits.lstrip("0") or "0"
            if not digits or len(significant) > 7 or any(character not in "0123456789" for character in digits):
                line, column = _line_column(newlines, absolute)
                raise SvgCageError(ERROR["ILLEGAL_CHAR_REF"], "invalid decimal character reference", error_details(absolute, line, column))
            codepoint = int(significant, 10)
            output.append(_chr_xml(codepoint, absolute, newlines))
        else:
            line, column = _line_column(newlines, absolute)
            raise SvgCageError(
                ERROR["UNKNOWN_ENTITY"],
                "unknown entity reference; DTD entities are forbidden",
                error_details(absolute, line, column, entity=body[:64]),
            )
        index = semicolon + 1
    return "".join(output)


def _chr_xml(codepoint: int, position: int, newlines: List[int]) -> str:
    if codepoint > 0x10FFFF:
        line, column = _line_column(newlines, position)
        raise SvgCageError(ERROR["ILLEGAL_CHAR_REF"], "character reference is outside Unicode", error_details(position, line, column))
    character = chr(codepoint)
    if not is_valid_xml_char(character):
        line, column = _line_column(newlines, position)
        raise SvgCageError(ERROR["ILLEGAL_CHAR_REF"], "character reference produces a forbidden XML character", error_details(position, line, column, codepoint=codepoint))
    return character


def coerce_source(source: object, policy: SvgPolicy) -> Tuple[str, int]:
    """Coerce str or bytes-like input to text before parsing.

    For mutable bytes-like objects, ``nbytes`` is checked before any copying
    occurs. UTF-8 is the only supported byte encoding because the sanitizer is
    deliberately self-contained and deterministic.
    """

    if type(source) is str:
        try:
            _validate_xml_chars(source)
            encoded = source.encode("utf-8")
        except UnicodeEncodeError:
            raise SvgCageError(ERROR["INVALID_XML_CHAR"], "input contains an unpaired surrogate")
        byte_count = len(encoded)
        if byte_count > policy.max_bytes:
            raise SvgCageError(ERROR["MAX_BYTES"], "maximum SVG byte length exceeded", {"limit": policy.max_bytes, "actual": byte_count})
        text = source
    elif type(source) is bytes:
        byte_count = len(source)
        if byte_count > policy.max_bytes:
            raise SvgCageError(ERROR["MAX_BYTES"], "maximum SVG byte length exceeded", {"limit": policy.max_bytes, "actual": byte_count})
        try:
            text = source.decode("utf-8", "strict")
        except UnicodeDecodeError as error:
            raise SvgCageError(ERROR["INVALID_UTF8"], "input is not valid UTF-8", {"position": error.start})
    elif isinstance(source, (bytearray, memoryview)):
        # memoryview exposes nbytes directly; bytearray length is likewise
        # available without copying or materializing its contents.
        try:
            byte_count = int(source.nbytes) if isinstance(source, memoryview) else len(source)
        except ValueError:
            raise SvgCageError(ERROR["INVALID_INPUT"], "memoryview input is released or unreadable", {"input_type": type(source).__name__})
        if byte_count > policy.max_bytes:
            raise SvgCageError(ERROR["MAX_BYTES"], "maximum SVG byte length exceeded", {"limit": policy.max_bytes, "actual": byte_count})
        try:
            copied = bytes(source)
        except (TypeError, ValueError):
            raise SvgCageError(ERROR["INVALID_INPUT"], "bytes-like input cannot be read", {"input_type": type(source).__name__})
        try:
            text = copied.decode("utf-8", "strict")
        except UnicodeDecodeError as error:
            raise SvgCageError(ERROR["INVALID_UTF8"], "input is not valid UTF-8", {"position": error.start})
    else:
        raise SvgCageError(ERROR["INVALID_INPUT"], "source must be str, bytes, bytearray, or memoryview", {"input_type": type(source).__name__})

    if text.startswith("\ufeff"):
        text = text[1:]
    _validate_xml_chars(text)
    # XML line-end normalization. Positions refer to the normalized stream,
    # which is also the stream represented by the canonical tree.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text, byte_count


class _SvgXmlParser:
    def __init__(self, source: str, byte_count: int, policy: SvgPolicy) -> None:
        self.source = source
        self.size = len(source)
        self.byte_count = byte_count
        self.policy = policy
        self.pos = 0
        self.newlines = [index for index, character in enumerate(source) if character == "\n"]
        self.document = SvgDocument(root=None, bytes_length=byte_count)
        self.stack: List[SvgElement] = []
        self.element_count = 0
        self.attribute_count = 0
        self.text_node_count = 0
        self.comment_count = 0
        self.cdata_count = 0
        self.total_text_length = 0
        self.max_depth_observed = 0

    def error(self, code: str, message: str, position: Optional[int] = None, **extra: object) -> SvgCageError:
        actual = self.pos if position is None else position
        line, column = _line_column(self.newlines, max(0, min(actual, self.size)))
        return SvgCageError(code, message, error_details(actual, line, column, **extra))

    def parse(self) -> SvgDocument:
        if self.size == 0:
            raise self.error(ERROR["MALFORMED_XML"], "empty input is not an SVG document", 0)
        if self._starts_xml_declaration():
            self._parse_xml_declaration()
        while self.pos < self.size:
            if self.source[self.pos] == "<":
                self._parse_markup()
            else:
                self._parse_text()
        if self.stack:
            raise self.error(ERROR["MALFORMED_XML"], "unclosed element " + repr(self.stack[-1].qname), self.stack[-1].position)
        if self.document.root is None:
            raise self.error(ERROR["MALFORMED_XML"], "document has no root element", self.size)
        self._resolve_namespaces()
        return self.document

    def stats_values(self) -> Dict[str, int]:
        return {
            "bytes": self.byte_count,
            "elements": self.element_count,
            "attributes": self.attribute_count,
            "text_nodes": self.text_node_count,
            "comments": self.comment_count,
            "cdata_sections": self.cdata_count,
            "max_depth_observed": self.max_depth_observed,
        }

    def _starts_xml_declaration(self) -> bool:
        if not self.source.startswith("<?xml", 0):
            return False
        if self.size <= 5:
            return True
        return self.source[5] in _XML_SPACE or self.source.startswith("?>", 5)

    def _parse_xml_declaration(self) -> None:
        if not self.policy.allow_xml_declaration:
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declarations are disabled by policy", 0)
        end = self.source.find("?>", 5)
        if end == -1 or end > 1024:
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "missing or oversized XML declaration terminator", 0)
        body = self.source[5:end]
        if not body or body[0] not in _XML_SPACE:
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declaration is malformed", 0)
        attributes = self._parse_declaration_attributes(body, 5)
        names = [name for name, _value in attributes]
        if not names or names[0] != "version":
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declaration must begin with version", 0)
        values = dict(attributes)
        if len(values) != len(attributes):
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declaration contains a duplicate pseudo-attribute", 0)
        if values.get("version") != "1.0":
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "only XML version 1.0 is supported", 0)
        allowed_order = ("version", "encoding", "standalone")
        positions = []
        for name in names:
            if name not in allowed_order:
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "unexpected XML declaration pseudo-attribute " + repr(name), 0)
            positions.append(allowed_order.index(name))
        if positions != sorted(positions):
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declaration pseudo-attributes are out of order", 0)
        encoding = values.get("encoding")
        if encoding is not None:
            if not encoding or not encoding[0].isalpha() or any(not (character.isalnum() or character in "._-") for character in encoding[1:]):
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML encoding name is malformed", 0)
            if encoding.lower() not in ("utf-8", "utf8", "us-ascii", "ascii"):
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "only UTF-8 compatible input encodings are supported", 0)
            if encoding.lower() in ("us-ascii", "ascii") and any(ord(character) > 0x7F for character in self.source):
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "ASCII declaration conflicts with non-ASCII input", 0)
        standalone = values.get("standalone")
        if standalone is not None and standalone not in ("yes", "no"):
            raise self.error(ERROR["XML_DECLARATION_INVALID"], "standalone must be yes or no", 0)
        self.document.had_xml_declaration = True
        self.document.version = "1.0"
        self.document.encoding = encoding
        self.document.standalone = True if standalone == "yes" else False if standalone == "no" else None
        self.pos = end + 2

    def _parse_declaration_attributes(self, body: str, base_position: int) -> List[Tuple[str, str]]:
        output: List[Tuple[str, str]] = []
        index = 0
        size = len(body)
        while index < size:
            while index < size and body[index] in _XML_SPACE:
                index += 1
            if index >= size:
                break
            start = index
            while index < size and body[index] not in _XML_SPACE + "=":
                index += 1
            name = body[start:index]
            if not _is_valid_xml_name(name):
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "malformed XML declaration pseudo-attribute", base_position + start)
            while index < size and body[index] in _XML_SPACE:
                index += 1
            if index >= size or body[index] != "=":
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "missing equals sign in XML declaration", base_position + index)
            index += 1
            while index < size and body[index] in _XML_SPACE:
                index += 1
            if index >= size or body[index] not in "\"'":
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "XML declaration values must be quoted", base_position + index)
            quote = body[index]
            index += 1
            value_start = index
            end = body.find(quote, index)
            if end == -1:
                raise self.error(ERROR["XML_DECLARATION_INVALID"], "unterminated XML declaration value", base_position + value_start)
            output.append((name, body[value_start:end]))
            index = end + 1
        return output

    def _parse_markup(self) -> None:
        start = self.pos
        if self.source.startswith("<!--", start):
            self._parse_comment()
        elif self.source.startswith("<![CDATA[", start):
            self._parse_cdata()
        elif self.source.startswith("<!", start):
            self._parse_forbidden_declaration()
        elif self.source.startswith("<?", start):
            target_end = self.source.find("?>", start + 2)
            target_text = self.source[start + 2:target_end if target_end != -1 else start + 20].strip()
            target = target_text.split(None, 1)[0] if target_text else ""
            raise self.error(
                ERROR["PROCESSING_INSTRUCTION_FORBIDDEN"],
                "processing instructions are forbidden",
                start,
                target=target[:64],
            )
        elif self.source.startswith("</", start):
            self._parse_end_tag()
        elif self.pos + 1 < self.size and _is_name_start(self.source[self.pos + 1]):
            self._parse_start_tag()
        else:
            raise self.error(ERROR["MALFORMED_XML"], "malformed markup delimiter", start)

    def _parse_forbidden_declaration(self) -> None:
        start = self.pos
        tail = self.source[start:start + 16].lower()
        if tail.startswith("<!doctype"):
            code = ERROR["DOCTYPE_FORBIDDEN"]
            message = "DOCTYPE declarations are forbidden"
        elif tail.startswith("<!entity"):
            code = ERROR["ENTITY_FORBIDDEN"]
            message = "ENTITY declarations are forbidden"
        elif tail.startswith("<!element"):
            code = ERROR["ELEMENT_DECLARATION_FORBIDDEN"]
            message = "ELEMENT declarations are forbidden"
        elif tail.startswith("<!attlist"):
            code = ERROR["ATTLIST_FORBIDDEN"]
            message = "ATTLIST declarations are forbidden"
        elif tail.startswith("<!notation"):
            code = ERROR["NOTATION_FORBIDDEN"]
            message = "NOTATION declarations are forbidden"
        else:
            code = ERROR["MALFORMED_XML"]
            message = "unsupported markup declaration"
        raise self.error(code, message, start)

    def _parse_comment(self) -> None:
        start = self.pos
        index = start + 4
        while True:
            end = self.source.find("-->", index)
            if end == -1:
                raise self.error(ERROR["MALFORMED_XML"], "unterminated comment", start)
            content = self.source[start + 4:end]
            double_hyphen = content.find("--")
            if double_hyphen != -1:
                raise self.error(ERROR["MALFORMED_XML"], "XML comments must not contain a double hyphen", start + 4 + double_hyphen)
            self.comment_count += 1
            node = SvgComment(content, position=start)
            self._append_node(node, allow_outside_root=True)
            self.pos = end + 3
            return

    def _parse_cdata(self) -> None:
        start = self.pos
        end = self.source.find("]]>", start + 9)
        if end == -1:
            raise self.error(ERROR["MALFORMED_XML"], "unterminated CDATA section", start)
        content = self.source[start + 9:end]
        if not self.stack:
            raise self.error(ERROR["MALFORMED_XML"], "CDATA is not allowed outside the root element", start)
        self.cdata_count += 1
        self.text_node_count += 1
        self._check_text_length(content, start)
        node = SvgText(content, position=start, cdata=True)
        self._append_node(node, allow_outside_root=False)
        self.pos = end + 3

    def _parse_text(self) -> None:
        start = self.pos
        end = self.source.find("<", start)
        if end == -1:
            end = self.size
        raw = self.source[start:end]
        cdata_close = raw.find("]]>")
        if cdata_close != -1:
            raise self.error(ERROR["MALFORMED_XML"], "character data must not contain the CDATA closing delimiter", start + cdata_close)
        decoded = _decode_entities(raw, start, self.newlines)
        _validate_xml_chars(decoded, start)
        if not self.stack:
            if decoded.strip(" \t\n"):
                raise self.error(ERROR["MALFORMED_XML"], "character data outside the root element", start)
        else:
            self.text_node_count += 1
            self._check_text_length(decoded, start)
            self._append_node(SvgText(decoded, position=start), allow_outside_root=False)
        self.pos = end

    def _check_text_length(self, text: str, position: int) -> None:
        length = len(text)
        self.total_text_length += length
        if length > self.policy.max_text_length or self.total_text_length > self.policy.max_text_length:
            raise self.error(
                ERROR["MAX_TEXT_LENGTH"],
                "maximum SVG text length exceeded",
                position,
                limit=self.policy.max_text_length,
                actual=max(length, self.total_text_length),
            )

    def _read_name(self) -> str:
        start = self.pos
        if self.pos >= self.size or not _is_name_start(self.source[self.pos]):
            raise self.error(ERROR["MALFORMED_XML"], "expected an XML name", start)
        self.pos += 1
        while self.pos < self.size and _is_name_character(self.source[self.pos]):
            self.pos += 1
        name = self.source[start:self.pos]
        if not _is_valid_xml_name(name):
            raise self.error(ERROR["MALFORMED_XML"], "invalid XML name", start)
        if len(name) > 256:
            raise self.error(ERROR["MALFORMED_XML"], "XML name length exceeds the supported bound", start, limit=256, actual=len(name))
        return name

    def _skip_space(self) -> bool:
        start = self.pos
        while self.pos < self.size and self.source[self.pos] in _XML_SPACE:
            self.pos += 1
        return self.pos != start

    def _parse_start_tag(self) -> None:
        start = self.pos
        self.pos += 1
        qname = self._read_name()
        attributes: List[SvgAttribute] = []
        seen = set()
        self_closing = False
        while True:
            had_space = self._skip_space()
            if self.pos >= self.size:
                raise self.error(ERROR["MALFORMED_XML"], "unterminated start tag", start)
            if self.source.startswith("/>", self.pos):
                self.pos += 2
                self_closing = True
                break
            if self.source[self.pos] == ">":
                self.pos += 1
                break
            if not had_space:
                raise self.error(ERROR["MALFORMED_XML"], "missing whitespace before attribute", self.pos)
            attribute_start = self.pos
            attribute_name = self._read_name()
            if attribute_name in seen:
                raise self.error(ERROR["DUPLICATE_ATTRIBUTE"], "duplicate attribute " + repr(attribute_name), attribute_start, attribute=attribute_name)
            seen.add(attribute_name)
            self._skip_space()
            if self.pos >= self.size or self.source[self.pos] != "=":
                raise self.error(ERROR["MALFORMED_XML"], "missing equals sign after attribute name", self.pos)
            self.pos += 1
            self._skip_space()
            if self.pos >= self.size or self.source[self.pos] not in "\"'":
                raise self.error(ERROR["MALFORMED_XML"], "attribute values must be quoted", self.pos)
            quote = self.source[self.pos]
            self.pos += 1
            value_start = self.pos
            pieces: List[str] = []
            while True:
                if self.pos >= self.size:
                    raise self.error(ERROR["MALFORMED_XML"], "unterminated attribute value", value_start)
                character = self.source[self.pos]
                if character == quote:
                    break
                if character == "<":
                    raise self.error(ERROR["MALFORMED_XML"], "attribute values must not contain a literal less-than sign", self.pos)
                pieces.append(character)
                self.pos += 1
            raw_value = "".join(pieces)
            self.pos += 1
            # Literal whitespace is normalized before entity decoding, matching
            # the XML attribute-value normalization rule while preserving
            # whitespace produced by numeric character references.
            raw_normalized = raw_value.replace("\t", " ").replace("\n", " ")
            value = _decode_entities(raw_normalized, value_start, self.newlines)
            if len(value) > self.policy.max_attribute_length:
                raise self.error(
                    ERROR["MAX_ATTRIBUTE_LENGTH"],
                    "maximum attribute length exceeded",
                    value_start,
                    attribute=attribute_name,
                    limit=self.policy.max_attribute_length,
                    actual=len(value),
                )
            prefix, local = _split_qname(attribute_name)
            attributes.append(SvgAttribute(attribute_name, value, prefix=prefix, local=local, position=attribute_start))
            self.attribute_count += 1
            if len(attributes) > self.policy.max_attributes_per_element:
                raise self.error(
                    ERROR["MAX_ATTRIBUTES_PER_ELEMENT"],
                    "maximum attributes per element exceeded",
                    start,
                    limit=self.policy.max_attributes_per_element,
                    actual=len(attributes),
                )
        prefix, local = _split_qname(qname)
        element = SvgElement(qname, attributes=attributes, prefix=prefix, local=local, position=start, self_closing=self_closing)
        self.element_count += 1
        if self.element_count > self.policy.max_elements:
            raise self.error(ERROR["MAX_ELEMENTS"], "maximum element count exceeded", start, limit=self.policy.max_elements, actual=self.element_count)
        depth = len(self.stack) + 1
        self.max_depth_observed = max(self.max_depth_observed, depth)
        if depth > self.policy.max_depth:
            raise self.error(ERROR["MAX_DEPTH"], "maximum XML depth exceeded", start, limit=self.policy.max_depth, actual=depth)
        if not self.stack:
            if self.document.root is not None:
                raise self.error(ERROR["MALFORMED_XML"], "document has multiple root elements", start)
            self.document.root = element
        else:
            self.stack[-1].append(element)
        if not self_closing:
            self.stack.append(element)

    def _parse_end_tag(self) -> None:
        start = self.pos
        self.pos += 2
        qname = self._read_name()
        self._skip_space()
        if self.pos >= self.size or self.source[self.pos] != ">":
            raise self.error(ERROR["MALFORMED_XML"], "malformed end tag", start)
        self.pos += 1
        if not self.stack:
            raise self.error(ERROR["MALFORMED_XML"], "end tag without a matching start tag", start, element=qname)
        expected = self.stack.pop()
        if expected.qname != qname:
            raise self.error(
                ERROR["MALFORMED_XML"],
                "end tag does not match open element " + repr(expected.qname),
                start,
                element=qname,
                expected=expected.qname,
            )

    def _append_node(self, node: object, allow_outside_root: bool) -> None:
        if self.stack:
            self.stack[-1].append(node)  # type: ignore[arg-type]
        elif allow_outside_root:
            # Prolog and epilog comments are intentionally not retained. They
            # are counted so the auditor can report their removal, but they do
            # not affect the canonical document tree.
            return
        else:
            raise self.error(ERROR["MALFORMED_XML"], "node outside the root element", getattr(node, "position", self.pos))

    def _resolve_namespaces(self) -> None:
        if self.document.root is None:
            return
        stack: List[Tuple[SvgElement, Dict[str, str]]] = [(self.document.root, {})]
        while stack:
            element, inherited = stack.pop()
            scope = self._resolve_element_namespaces(element, inherited)
            for child in reversed(element.children):
                if isinstance(child, SvgElement):
                    stack.append((child, scope))

    def _resolve_element_namespaces(self, element: SvgElement, inherited: Dict[str, str]) -> Dict[str, str]:
        scope = dict(inherited)
        for attribute in element.attributes:
            if attribute.qname == "xmlns":
                if attribute.value in (XML_NAMESPACE, XMLNS_NAMESPACE):
                    raise self.error(ERROR["NAMESPACE_ERROR"], "the default namespace must not be a reserved XML namespace", attribute.position, attribute=attribute.qname)
                scope[""] = attribute.value
                attribute.namespace = XMLNS_NAMESPACE
            elif attribute.qname.startswith("xmlns:") and len(attribute.qname) > 6:
                declared_prefix = attribute.qname[6:]
                if declared_prefix == "xmlns":
                    raise self.error(ERROR["NAMESPACE_ERROR"], "the xmlns prefix must not be declared", attribute.position, attribute=attribute.qname)
                if not attribute.value:
                    raise self.error(ERROR["NAMESPACE_ERROR"], "a prefixed namespace must not be empty", attribute.position, attribute=attribute.qname)
                if declared_prefix == "xml" and attribute.value != XML_NAMESPACE:
                    raise self.error(ERROR["NAMESPACE_ERROR"], "the xml prefix has an incorrect namespace binding", attribute.position, attribute=attribute.qname)
                if declared_prefix != "xml" and attribute.value == XML_NAMESPACE:
                    raise self.error(ERROR["NAMESPACE_ERROR"], "the reserved XML namespace must not be rebound", attribute.position, attribute=attribute.qname)
                if attribute.value == XMLNS_NAMESPACE:
                    raise self.error(ERROR["NAMESPACE_ERROR"], "the xmlns namespace must not be used as a namespace binding", attribute.position, attribute=attribute.qname)
                scope[declared_prefix] = attribute.value
                attribute.namespace = XMLNS_NAMESPACE

        if element.prefix:
            if element.prefix not in scope:
                raise self.error(ERROR["UNBOUND_PREFIX"], "unbound element namespace prefix " + repr(element.prefix), element.position, prefix=element.prefix)
            element.namespace = scope[element.prefix]
        else:
            element.namespace = scope.get("") or None

        expanded_seen = set()
        for attribute in element.attributes:
            if attribute.namespace == XMLNS_NAMESPACE:
                expanded_key = (XMLNS_NAMESPACE, attribute.qname)
            elif attribute.prefix is None:
                attribute.namespace = None
                expanded_key = (None, attribute.local)
            elif attribute.prefix == "xml":
                attribute.namespace = XML_NAMESPACE
                expanded_key = (XML_NAMESPACE, attribute.local)
            elif attribute.prefix == "xmlns":
                attribute.namespace = XMLNS_NAMESPACE
                expanded_key = (XMLNS_NAMESPACE, attribute.local)
            else:
                if attribute.prefix not in scope:
                    raise self.error(ERROR["UNBOUND_PREFIX"], "unbound attribute namespace prefix " + repr(attribute.prefix), attribute.position, prefix=attribute.prefix)
                attribute.namespace = scope[attribute.prefix]
                expanded_key = (attribute.namespace, attribute.local)
            if expanded_key in expanded_seen:
                raise self.error(ERROR["NAMESPACE_ERROR"], "duplicate attribute after namespace expansion", attribute.position, attribute=attribute.qname)
            expanded_seen.add(expanded_key)

        return scope


def parse_document(source: object, policy: SvgPolicy) -> Tuple[SvgDocument, Dict[str, int]]:
    text, byte_count = coerce_source(source, policy)
    parser = _SvgXmlParser(text, byte_count, policy)
    document = parser.parse()
    document.source_text = text
    return document, parser.stats_values()


def parse_svg(source: object, *, policy: object = None, **options: object) -> SvgDocument:
    """Parse a strictly bounded SVG XML document and return its tree."""

    resolved = normalize_policy(policy, **options)
    document, _stats = parse_document(source, resolved)
    return document
