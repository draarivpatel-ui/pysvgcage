"""Document tree and public result models for pysvgcage."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from ._immutable import harden_frozen_dataclass


@dataclass
class SvgAttribute:
    """An XML attribute as parsed, before sanitizer canonicalization."""

    qname: str
    value: str
    prefix: Optional[str] = None
    local: str = ""
    namespace: Optional[str] = None
    position: int = 0

    def __post_init__(self) -> None:
        if not self.local:
            if ":" in self.qname:
                self.prefix, self.local = self.qname.split(":", 1)
            else:
                self.prefix = None
                self.local = self.qname


@dataclass
class SvgText:
    text: str
    position: int = 0
    cdata: bool = False


@dataclass
class SvgComment:
    text: str
    position: int = 0


SvgNode = Union["SvgElement", SvgText, SvgComment]


@dataclass
class SvgElement:
    """A mutable SVG/XML element node used internally by the tree builder."""

    qname: str
    attributes: List[SvgAttribute] = field(default_factory=list)
    children: List[SvgNode] = field(default_factory=list)
    prefix: Optional[str] = None
    local: str = ""
    namespace: Optional[str] = None
    position: int = 0
    self_closing: bool = False

    def __post_init__(self) -> None:
        if not self.local:
            if ":" in self.qname:
                self.prefix, self.local = self.qname.split(":", 1)
            else:
                self.prefix = None
                self.local = self.qname

    def append(self, node: SvgNode) -> None:
        self.children.append(node)

    def iter_elements(self) -> Iterable["SvgElement"]:
        stack = [self]
        while stack:
            current = stack.pop()
            yield current
            for child in reversed(current.children):
                if isinstance(child, SvgElement):
                    stack.append(child)

    def get_attribute(self, local: str) -> Optional[SvgAttribute]:
        lowered = local.lower()
        for attribute in self.attributes:
            if attribute.local.lower() == lowered:
                return attribute
        return None


@dataclass
class SvgDocument:
    """A parsed XML document with an optional XML declaration."""

    root: Optional[SvgElement]
    version: str = "1.0"
    encoding: Optional[str] = None
    standalone: Optional[bool] = None
    bytes_length: int = 0
    had_xml_declaration: bool = False
    source_text: str = ""

    def iter_elements(self) -> Iterable[SvgElement]:
        if self.root is not None:
            yield from self.root.iter_elements()


@harden_frozen_dataclass
@dataclass(frozen=True)
class SvgCageFinding:
    """One non-fatal security or conformance finding."""

    code: str
    message: str
    element: Optional[str] = None
    attribute: Optional[str] = None
    position: Optional[int] = None
    line: Optional[int] = None
    column: Optional[int] = None
    severity: str = "high"
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", MappingProxyType(dict(self.details)))

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.element is not None:
            output["element"] = self.element
        if self.attribute is not None:
            output["attribute"] = self.attribute
        if self.line is not None:
            output["line"] = self.line
        if self.column is not None:
            output["column"] = self.column
        if self.position is not None:
            output["position"] = self.position
        if self.details:
            output["details"] = dict(self.details)
        return output


@harden_frozen_dataclass
@dataclass(frozen=True)
class SvgCageStats:
    """Input, output, and tree-size measurements."""

    bytes: int = 0
    output_bytes: int = 0
    elements: int = 0
    output_elements: int = 0
    attributes: int = 0
    output_attributes: int = 0
    text_nodes: int = 0
    comments: int = 0
    cdata_sections: int = 0
    max_depth_observed: int = 0
    ids: int = 0
    use_references: int = 0
    use_expansion_estimate: int = 0
    findings: int = 0
    stripped_elements: int = 0
    stripped_attributes: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "bytes": self.bytes,
            "output_bytes": self.output_bytes,
            "elements": self.elements,
            "output_elements": self.output_elements,
            "attributes": self.attributes,
            "output_attributes": self.output_attributes,
            "text_nodes": self.text_nodes,
            "comments": self.comments,
            "cdata_sections": self.cdata_sections,
            "max_depth_observed": self.max_depth_observed,
            "ids": self.ids,
            "use_references": self.use_references,
            "use_expansion_estimate": self.use_expansion_estimate,
            "findings": self.findings,
            "stripped_elements": self.stripped_elements,
            "stripped_attributes": self.stripped_attributes,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class SvgSanitizeResult:
    """Result returned by :func:`pysvgcage.sanitize_svg`."""

    svg: str
    changed: bool
    stripped_elements: Tuple[str, ...]
    stripped_attributes: Tuple[str, ...]
    findings: Tuple[SvgCageFinding, ...]
    stats: SvgCageStats

    @property
    def safe(self) -> bool:
        return (
            not any(finding.severity in ("high", "critical") for finding in self.findings)
            and self.stats.findings == len(self.findings)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "svg": self.svg,
            "changed": self.changed,
            "stripped_elements": list(self.stripped_elements),
            "stripped_attributes": list(self.stripped_attributes),
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class SvgAuditReport:
    """Non-mutating audit result returned by audit and validation APIs."""

    safe: bool
    findings: Tuple[SvgCageFinding, ...]
    stats: SvgCageStats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }
