"""Allowlist SVG sanitizer and canonical tree rewriter."""
from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from .css import sanitize_inline_style, sanitize_css_value, sanitize_stylesheet
from .errors import SVGCAGE_ERROR_CODES as ERROR
from .errors import SvgCageError
from .model import (
    SvgAttribute,
    SvgCageFinding,
    SvgCageStats,
    SvgComment,
    SvgDocument,
    SvgElement,
    SvgNode,
    SvgSanitizeResult,
    SvgText,
)
from .parser import parse_document
from .policy import (
    ANIMATION_ELEMENTS,
    ANIMATION_VALUE_ATTRIBUTES,
    CANONICAL_ELEMENTS,
    COORDINATE_ATTRIBUTES,
    HARD_BLOCKED_ELEMENTS,
    REFERENCE_ATTRIBUTES,
    SAFE_ANIMATION_TARGETS,
    SVG_NAMESPACE,
    XLINK_NAMESPACE,
    SvgPolicy,
    normalize_policy,
)
from .serializer import serialize_document
from .uri import sanitize_link_uri, sanitize_resource_uri, valid_fragment_identifier

CANONICAL_ATTRIBUTES = {
    "pathlength": "pathLength",
    "viewbox": "viewBox",
    "preserveaspectratio": "preserveAspectRatio",
    "zoomandpan": "zoomAndPan",
    "gradienttransform": "gradientTransform",
    "patterntransform": "patternTransform",
    "filterres": "filterRes",
    "filterunits": "filterUnits",
    "primitiveunits": "primitiveUnits",
    "gradientunits": "gradientUnits",
    "spreadmethod": "spreadMethod",
    "patternunits": "patternUnits",
    "patterncontentunits": "patternContentUnits",
    "markerwidth": "markerWidth",
    "markerheight": "markerHeight",
    "markerunits": "markerUnits",
    "refx": "refX",
    "refy": "refY",
    "textlength": "textLength",
    "lengthadjust": "lengthAdjust",
    "stddeviation": "stdDeviation",
    "kernelmatrix": "kernelMatrix",
    "targetx": "targetX",
    "targety": "targetY",
    "edgemode": "edgeMode",
    "kernelunitlength": "kernelUnitLength",
    "preservealpha": "preserveAlpha",
    "surfacescale": "surfaceScale",
    "diffuseconstant": "diffuseConstant",
    "specularconstant": "specularConstant",
    "specularexponent": "specularExponent",
    "limitingconeangle": "limitingConeAngle",
    "pointsatx": "pointsAtX",
    "pointsaty": "pointsAtY",
    "pointsatz": "pointsAtZ",
    "xchannelselector": "xChannelSelector",
    "ychannelselector": "yChannelSelector",
    "basefrequency": "baseFrequency",
    "numoctaves": "numOctaves",
    "stitchtiles": "stitchTiles",
    "attributename": "attributeName",
    "attributetype": "attributeType",
    "repeatcount": "repeatCount",
    "repeatdur": "repeatDur",
    "keytimes": "keyTimes",
    "keysplines": "keySplines",
    "keypoints": "keyPoints",
    "calcmode": "calcMode",
    "requiredextensions": "requiredExtensions",
    "requiredfeatures": "requiredFeatures",
    "systemlanguage": "systemLanguage",
}

ALWAYS_BLOCKED_ATTRIBUTES = frozenset({
    "src", "action", "formaction", "poster", "background", "nonce",
    "externalresourcesrequired", "contentscripttype",
})

EXTENDED_COORDINATE_ATTRIBUTES = frozenset(set(COORDINATE_ATTRIBUTES) | {"d", "points", "transform", "viewbox"})
SAFE_TARGETS = frozenset({"_blank", "_self", "_parent", "_top"})


def canonical_element_name(lowered: str) -> str:
    return CANONICAL_ELEMENTS.get(lowered, lowered)


def canonical_attribute_name(lowered: str) -> str:
    return CANONICAL_ATTRIBUTES.get(lowered, lowered)


def _count_elements(element: SvgElement) -> int:
    return sum(1 for _element in element.iter_elements())


def _valid_id(value: str, policy: SvgPolicy) -> bool:
    return valid_fragment_identifier(value, policy.max_id_length)


def _extract_numbers(value: str) -> List[float]:
    numbers: List[float] = []
    index = 0
    size = len(value)
    while index < size:
        character = value[index]
        if not (character.isdigit() or character in "+-." ):
            index += 1
            continue
        start = index
        if character in "+-":
            index += 1
        digits_before = 0
        while index < size and value[index].isdigit():
            digits_before += 1
            index += 1
        digits_after = 0
        if index < size and value[index] == ".":
            index += 1
            while index < size and value[index].isdigit():
                digits_after += 1
                index += 1
        if digits_before + digits_after == 0:
            index = start + 1
            continue
        exponent_end = index
        if index < size and value[index] in "eE":
            scan = index + 1
            if scan < size and value[scan] in "+-":
                scan += 1
            exponent_digits = scan
            while scan < size and value[scan].isdigit():
                scan += 1
            if scan > exponent_digits:
                exponent_end = scan
        token = value[start:exponent_end]
        index = max(exponent_end, start + 1)
        try:
            converted = float(token)
        except ValueError:
            continue
        numbers.append(converted)
    return numbers


def _coordinate_value_safe(value: str, policy: SvgPolicy) -> bool:
    numbers = _extract_numbers(value)
    limit = policy.max_coordinate_magnitude
    return all(number == number and abs(number) <= limit for number in numbers)


def _viewbox_safe(value: str, policy: SvgPolicy) -> bool:
    pieces = value.replace(",", " ").split()
    if len(pieces) != 4:
        return False
    numbers: List[float] = []
    for piece in pieces:
        extracted = _extract_numbers(piece)
        if len(extracted) != 1:
            return False
        numbers.append(extracted[0])
    if not all(number == number and abs(number) <= policy.max_coordinate_magnitude for number in numbers):
        return False
    return numbers[2] > 0 and numbers[3] > 0


class _SanitizeState:
    def __init__(self, policy: SvgPolicy) -> None:
        self.policy = policy
        self.findings: List[SvgCageFinding] = []
        self.stripped_elements: List[str] = []
        self.stripped_attributes: List[str] = []
        self.changed = False
        self.seen_ids: Set[str] = set()
        self.output_id_count = 0
        self.finding_overflow = False

    def add_finding(
        self,
        code: str,
        message: str,
        *,
        element: Optional[str] = None,
        attribute: Optional[str] = None,
        position: Optional[int] = None,
        severity: str = "high",
        details: Optional[Dict[str, object]] = None,
    ) -> None:
        if len(self.findings) >= self.policy.max_findings:
            if not self.finding_overflow and self.findings:
                self.findings[-1] = SvgCageFinding(
                    code=ERROR["MAX_FINDINGS"],
                    message="finding limit was reached; later findings are omitted",
                    severity="high",
                    details={"limit": self.policy.max_findings},
                )
            self.finding_overflow = True
            return
        self.findings.append(
            SvgCageFinding(
                code=code,
                message=message,
                element=element,
                attribute=attribute,
                position=position,
                severity=severity,
                details=details or {},
            )
        )

    def strip_element(
        self,
        source: SvgElement,
        canonical: str,
        code: str,
        message: str,
        severity: str = "high",
        details: Optional[Dict[str, object]] = None,
    ) -> None:
        self.changed = True
        self.stripped_elements.append(canonical)
        self.add_finding(code, message, element=canonical, position=source.position, severity=severity, details=details)

    def strip_attribute(
        self,
        source: SvgElement,
        element_name: str,
        attribute_name: str,
        position: int,
        code: str,
        message: str,
        severity: str = "high",
        details: Optional[Dict[str, object]] = None,
    ) -> None:
        self.changed = True
        self.stripped_attributes.append(element_name + "/@" + attribute_name)
        self.add_finding(
            code,
            message,
            element=element_name,
            attribute=attribute_name,
            position=position,
            severity=severity,
            details=details,
        )


def _copy_text(text: SvgText) -> SvgText:
    return SvgText(text.text, position=text.position, cdata=False)


def _text_content(element: SvgElement) -> str:
    pieces: List[str] = []
    for child in element.children:
        if isinstance(child, SvgText):
            pieces.append(child.text)
    return "".join(pieces)


def _has_svg_namespace_or_none(element: SvgElement) -> bool:
    return element.namespace in (None, SVG_NAMESPACE)


def _namespace_stripping_reason(element: SvgElement) -> bool:
    return element.namespace not in (None, SVG_NAMESPACE)


def _prepare_attributes(source: SvgElement, element_name: str, state: _SanitizeState) -> List[SvgAttribute]:
    prepared: List[SvgAttribute] = []
    for attribute in source.attributes:
        if attribute.qname == "xmlns" or attribute.qname.startswith("xmlns:"):
            # Namespace declarations are consumed by the parser. The sanitizer
            # emits only the standard SVG default namespace when it is needed.
            continue
        if attribute.local.lower().startswith("on"):
            state.strip_attribute(
                source,
                element_name,
                attribute.qname,
                attribute.position,
                ERROR["EVENT_HANDLER_ATTRIBUTE"],
                "event handler attributes are forbidden",
                severity="critical",
            )
            continue
        if attribute.namespace == XLINK_NAMESPACE and attribute.local.lower() == "href":
            prepared.append(SvgAttribute("href", attribute.value, prefix=None, local="href", namespace=None, position=attribute.position))
            state.changed = True
            state.add_finding(
                ERROR["NAMESPACE_CONFUSION"],
                "xlink href was canonicalized to SVG2 href",
                element=element_name,
                attribute=attribute.qname,
                position=attribute.position,
                severity="medium",
            )
            continue
        if attribute.prefix is not None:
            state.strip_attribute(
                source,
                element_name,
                attribute.qname,
                attribute.position,
                ERROR["NAMESPACE_CONFUSION"],
                "namespaced attributes are not allowed",
                severity="high",
            )
            continue
        prepared.append(attribute)
    return prepared


def _animation_target_is_safe(element: SvgElement, element_name: str, state: _SanitizeState) -> bool:
    if element_name not in ANIMATION_ELEMENTS:
        return True
    if element_name == "animatemotion":
        return True
    target_attribute = None
    for attribute in element.attributes:
        if attribute.prefix is None and attribute.local.lower() == "attributename":
            target_attribute = attribute
            break
    if target_attribute is None or not target_attribute.value.strip():
        state.strip_element(
            element,
            element_name,
            ERROR["ANIMATION_TARGET"],
            "animation element has no safe explicit attributeName target",
        )
        return False
    target = target_attribute.value.strip().lower()
    if ":" in target:
        target = target.split(":", 1)[1]
    target = target.replace(" ", "").replace("\t", "")
    if target not in SAFE_ANIMATION_TARGETS or target in ("href", "src") or target.startswith("on"):
        state.strip_element(
            element,
            element_name,
            ERROR["ANIMATION_TARGET"],
            "animation element targets a forbidden attribute",
            details={"target": target[:80]},
        )
        return False
    return True


def _sanitize_animation_value(value: str, policy: SvgPolicy) -> Tuple[bool, Optional[str], Optional[object]]:
    sanitized, issue = sanitize_css_value(value, policy)
    if issue is not None and not issue.details.get("benign"):
        return False, None, issue
    if sanitized is None:
        return False, None, issue
    return True, sanitized, issue


def _sanitize_attributes(source: SvgElement, element_name: str, state: _SanitizeState) -> List[SvgAttribute]:
    output: List[SvgAttribute] = []
    prepared = _prepare_attributes(source, element_name, state)
    seen_normalized: Set[str] = set()

    for attribute in prepared:
        original_name = attribute.qname
        lowered = attribute.local.lower()
        if lowered in seen_normalized:
            state.strip_attribute(
                source,
                element_name,
                original_name,
                attribute.position,
                ERROR["NAMESPACE_CONFUSION"],
                "duplicate attribute after ASCII case and namespace canonicalization",
                severity="high",
            )
            continue
        seen_normalized.add(lowered)
        canonical_name = canonical_attribute_name(lowered)

        if lowered.startswith("on"):
            state.strip_attribute(
                source,
                element_name,
                original_name,
                attribute.position,
                ERROR["EVENT_HANDLER_ATTRIBUTE"],
                "event handler attributes are forbidden",
                severity="critical",
            )
            continue
        if lowered in ALWAYS_BLOCKED_ATTRIBUTES:
            state.strip_attribute(
                source,
                element_name,
                original_name,
                attribute.position,
                ERROR["DISALLOWED_ATTRIBUTE"],
                "active-content attribute is forbidden",
            )
            continue
        if lowered not in state.policy.allowed_attributes:
            state.strip_attribute(
                source,
                element_name,
                original_name,
                attribute.position,
                ERROR["DISALLOWED_ATTRIBUTE"],
                "attribute is not in the SVG allowlist",
                severity="medium",
            )
            continue

        value = attribute.value
        keep = True
        canonical_value = value

        if lowered == "id":
            if not _valid_id(value, state.policy):
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["INVALID_ID"],
                    "id must be a strict ASCII fragment identifier",
                )
                keep = False
            elif value in state.seen_ids:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["DUPLICATE_ID"],
                    "duplicate id values are forbidden",
                )
                keep = False
            else:
                state.seen_ids.add(value)
                state.output_id_count += 1
        elif lowered == "style":
            if not state.policy.allow_inline_styles:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["CSS_DANGEROUS"],
                    "inline styles are disabled by policy",
                )
                keep = False
            else:
                sanitized_style, issues = sanitize_inline_style(value, state.policy)
                for issue in issues:
                    state.add_finding(
                        issue.code,
                        issue.message,
                        element=element_name,
                        attribute=original_name,
                        position=attribute.position,
                        severity="high" if not issue.details.get("benign") else "low",
                        details=issue.details,
                    )
                if not sanitized_style:
                    state.strip_attribute(
                        source,
                        element_name,
                        original_name,
                        attribute.position,
                        ERROR["CSS_DANGEROUS"],
                        "inline style contained no safe declarations",
                    )
                    keep = False
                else:
                    canonical_value = sanitized_style
                    if canonical_value != value:
                        state.changed = True
        elif lowered == "href":
            if element_name == "a":
                canonical_uri, problem, detail = sanitize_link_uri(value, state.policy)
            else:
                canonical_uri, problem, detail = sanitize_resource_uri(value, element=element_name, policy=state.policy)
            if problem is not None or canonical_uri is None:
                if problem == "dangerous":
                    code = ERROR["DANGEROUS_URI_SCHEME"]
                    message = "dangerous URI scheme in href"
                    severity = "critical"
                elif problem == "invalid-fragment":
                    code = ERROR["INVALID_FRAGMENT"]
                    message = "href fragment identifier is invalid"
                    severity = "high"
                else:
                    code = ERROR["EXTERNAL_RESOURCE"]
                    message = "external resource or link is forbidden by policy"
                    severity = "high"
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    code,
                    message,
                    severity=severity,
                    details={"scheme": detail} if detail else None,
                )
                keep = False
            else:
                canonical_value = canonical_uri
                if canonical_value != value:
                    state.changed = True
        elif lowered in ANIMATION_VALUE_ATTRIBUTES:
            safe, sanitized, issue = _sanitize_animation_value(value, state.policy)
            if not safe or sanitized is None:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    getattr(issue, "code", ERROR["CSS_DANGEROUS"]),
                    "animation value contains a forbidden construct",
                    severity="critical",
                )
                keep = False
            else:
                canonical_value = str(sanitized)
                if canonical_value != value:
                    state.changed = True
        elif lowered in REFERENCE_ATTRIBUTES:
            sanitized_reference, issue = sanitize_css_value(value, state.policy)
            if issue is not None and not issue.details.get("benign"):
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    issue.code,
                    issue.message,
                    severity="high",
                    details=issue.details,
                )
                keep = False
            elif sanitized_reference is None:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["CSS_DANGEROUS"],
                    "reference attribute is empty or malformed",
                )
                keep = False
            else:
                canonical_value = sanitized_reference
                if canonical_value != value:
                    state.changed = True
        elif lowered in EXTENDED_COORDINATE_ATTRIBUTES:
            safe_coordinate = _viewbox_safe(value, state.policy) if lowered == "viewbox" else _coordinate_value_safe(value, state.policy)
            if not safe_coordinate:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["COORDINATE_LIMIT"],
                    "coordinate magnitude or viewBox geometry exceeds the configured bound",
                    severity="high",
                    details={"limit": state.policy.max_coordinate_magnitude},
                )
                keep = False
        elif lowered == "target":
            if element_name != "a" or value not in SAFE_TARGETS:
                state.strip_attribute(
                    source,
                    element_name,
                    original_name,
                    attribute.position,
                    ERROR["DISALLOWED_ATTRIBUTE"],
                    "unsafe or unsupported link target",
                    severity="medium",
                )
                keep = False

        if not keep:
            continue
        if len(canonical_value) > state.policy.max_attribute_length:
            state.strip_attribute(
                source,
                element_name,
                original_name,
                attribute.position,
                ERROR["MAX_ATTRIBUTE_LENGTH"],
                "attribute value exceeds the configured length bound",
                details={"limit": state.policy.max_attribute_length, "actual": len(canonical_value)},
            )
            continue
        output.append(SvgAttribute(canonical_name, canonical_value, prefix=None, local=canonical_name, namespace=None, position=attribute.position))

    # If target="_blank" survived on a link, rel must contain opener isolation.
    if element_name == "a" and any(attribute.qname == "target" and attribute.value == "_blank" for attribute in output):
        rel_attribute = next((attribute for attribute in output if attribute.qname == "rel"), None)
        if rel_attribute is None:
            output.append(SvgAttribute("rel", "noopener noreferrer", local="rel"))
            state.changed = True
        else:
            tokens = set(rel_attribute.value.lower().split())
            needed = {"noopener", "noreferrer"}
            if not needed.issubset(tokens):
                merged = sorted(tokens | needed)
                rel_attribute.value = " ".join(merged)
                state.changed = True
    return output


def _open_sanitized_element(source: SvgElement, state: _SanitizeState) -> Optional[Tuple[SvgElement, bool]]:
    lowered = source.local.lower()
    canonical_name = canonical_element_name(lowered)

    if lowered in HARD_BLOCKED_ELEMENTS:
        code = ERROR["SCRIPT_ELEMENT"] if lowered == "script" else ERROR["ACTIVE_CONTENT_ELEMENT"]
        message = "script elements are forbidden" if lowered == "script" else "active embedding or HTML integration element is forbidden"
        severity = "critical" if lowered in ("script", "foreignobject", "iframe", "object", "embed", "applet") else "high"
        state.strip_element(source, canonical_name, code, message, severity=severity)
        return None
    if _namespace_stripping_reason(source):
        state.strip_element(
            source,
            canonical_name,
            ERROR["NAMESPACE_CONFUSION"],
            "element is outside the SVG namespace",
            severity="high",
        )
        return None
    if lowered not in state.policy.allowed_elements or lowered not in CANONICAL_ELEMENTS:
        state.strip_element(
            source,
            canonical_name,
            ERROR["DISALLOWED_ELEMENT"],
            "element is not in the SVG allowlist",
            severity="medium",
        )
        return None
    if lowered == "style" and not state.policy.allow_style_elements:
        state.strip_element(
            source,
            canonical_name,
            ERROR["STYLE_ELEMENT"],
            "style elements are disabled by policy",
            severity="high",
        )
        return None
    if not _animation_target_is_safe(source, lowered, state):
        return None

    if source.prefix is not None:
        state.changed = True
        state.add_finding(
            ERROR["NAMESPACE_CONFUSION"],
            "prefixed SVG element was canonicalized to an unprefixed element",
            element=canonical_name,
            position=source.position,
            severity="medium",
        )

    sanitized = SvgElement(canonical_name, position=source.position)
    sanitized.attributes = _sanitize_attributes(source, canonical_name, state)

    if lowered == "style":
        css_text = _text_content(source)
        stylesheet, issues = sanitize_stylesheet(css_text, state.policy)
        for issue in issues:
            state.add_finding(
                issue.code,
                issue.message,
                element=canonical_name,
                position=source.position,
                severity="high" if not issue.details.get("benign") else "low",
                details=issue.details,
            )
        if stylesheet:
            sanitized.children.append(SvgText(stylesheet, position=source.position))
        else:
            state.strip_element(source, canonical_name, ERROR["CSS_DANGEROUS"], "style element contained no safe rules")
            return None
        return sanitized, False
    return sanitized, True


def _sanitize_element(source: SvgElement, state: _SanitizeState, is_root: bool = False) -> Optional[SvgElement]:
    opened = _open_sanitized_element(source, state)
    if opened is None:
        return None
    clean_root, traverse_root = opened
    if not traverse_root:
        return clean_root

    stack: List[List[object]] = [[source, clean_root, 0]]
    while stack:
        frame = stack[-1]
        source_element = frame[0]
        clean_element = frame[1]
        index = frame[2]
        if index >= len(source_element.children):
            stack.pop()
            if stack:
                stack[-1][1].children.append(clean_element)
            continue

        frame[2] = index + 1
        child = source_element.children[index]
        if isinstance(child, SvgComment):
            state.changed = True
            state.add_finding(
                ERROR["COMMENT_STRIPPED"],
                "XML comment was stripped",
                element=clean_element.qname,
                position=child.position,
                severity="low",
            )
            continue
        if isinstance(child, SvgText):
            if child.cdata:
                state.changed = True
                state.add_finding(
                    ERROR["CDATA_STRIPPED"],
                    "CDATA section was canonicalized as escaped text",
                    element=clean_element.qname,
                    position=child.position,
                    severity="low",
                )
            clean_element.children.append(_copy_text(child))
            continue
        if isinstance(child, SvgElement):
            opened_child = _open_sanitized_element(child, state)
            if opened_child is None:
                continue
            clean_child, traverse_child = opened_child
            if traverse_child:
                stack.append([child, clean_child, 0])
            else:
                clean_element.children.append(clean_child)
    return clean_root


def _attribute_value(element: SvgElement, local_name: str) -> Optional[str]:
    lowered = local_name.lower()
    for attribute in element.attributes:
        if attribute.local.lower() == lowered:
            return attribute.value
    return None


def _fragment_target(element: SvgElement) -> Optional[str]:
    value = _attribute_value(element, "href")
    if value is not None and value.startswith("#") and valid_fragment_identifier(value[1:]):
        return value[1:]
    return None


def _build_id_map(root: SvgElement) -> Dict[str, SvgElement]:
    result: Dict[str, SvgElement] = {}
    for element in root.iter_elements():
        element_id = _attribute_value(element, "id")
        if element_id is not None and element_id not in result:
            result[element_id] = element
    return result


def _use_elements(root: SvgElement) -> List[SvgElement]:
    return [element for element in root.iter_elements() if element.qname == "use"]


def _uses_inside(element: SvgElement) -> List[SvgElement]:
    return [descendant for descendant in element.iter_elements() if descendant.qname == "use"]


def _analyze_use_graph(root: SvgElement, state: _SanitizeState) -> Tuple[Set[int], int, int]:
    id_map = _build_id_map(root)
    uses = _use_elements(root)
    target_edges: Dict[str, List[str]] = {}
    use_targets: Dict[int, str] = {}
    for use in uses:
        target = _fragment_target(use)
        if target is not None:
            use_targets[id(use)] = target

    for target_id in id_map:
        edges: List[str] = []
        for use in _uses_inside(id_map[target_id]):
            use_target = use_targets.get(id(use))
            if use_target is not None:
                edges.append(use_target)
        target_edges[target_id] = edges

    # Iterative depth-first cycle detection. A long chain of sibling symbol
    # references is not bounded by XML nesting depth, so recursion would itself
    # be a resource-exhaustion surface.
    cyclic_targets: Set[str] = set()
    color: Dict[str, int] = {}
    for start_id in target_edges:
        if color.get(start_id, 0) != 0:
            continue
        color[start_id] = 1
        stack: List[Tuple[str, object]] = [(start_id, iter(target_edges[start_id]))]
        while stack:
            node, edge_iterator = stack[-1]
            descended = False
            for child in edge_iterator:  # type: ignore[union-attr]
                child_color = color.get(child, 0)
                if child not in target_edges:
                    continue
                if child_color == 0:
                    color[child] = 1
                    stack.append((child, iter(target_edges[child])))
                    descended = True
                    break
                if child_color == 1:
                    nodes_in_stack = [item[0] for item in stack]
                    if child in nodes_in_stack:
                        cyclic_targets.update(nodes_in_stack[nodes_in_stack.index(child):])
                    else:
                        cyclic_targets.add(child)
            if not descended:
                color[node] = 2
                stack.pop()

    bad_uses: Set[int] = set()
    for use in uses:
        target = use_targets.get(id(use))
        if target in cyclic_targets:
            bad_uses.add(id(use))

    subtree_sizes = {target_id: _count_elements(element) for target_id, element in id_map.items()}
    cap = state.policy.max_use_expansions + 1
    memo: Dict[str, int] = {target_id: 0 for target_id in cyclic_targets}

    # Iterative postorder dynamic evaluation. Duplicate edges are significant:
    # two uses of the same target really do double the expansion cost.
    for start_id in target_edges:
        if start_id in memo:
            continue
        stack2: List[Tuple[str, bool]] = [(start_id, False)]
        while stack2:
            node, expanded = stack2.pop()
            if node in memo:
                continue
            if not expanded:
                stack2.append((node, True))
                for child in target_edges.get(node, []):
                    if child not in memo and child in target_edges:
                        stack2.append((child, False))
                continue
            cost = subtree_sizes.get(node, 1)
            for child in target_edges.get(node, []):
                cost += memo.get(child, 0)
                if cost >= cap:
                    cost = cap
                    break
            memo[node] = min(cost, cap)

    estimate = 0
    for use in uses:
        target = use_targets.get(id(use))
        if target is not None:
            estimate += memo.get(target, 0)
            if estimate >= cap:
                estimate = cap
                break

    if estimate > state.policy.max_use_expansions:
        for use in uses:
            bad_uses.add(id(use))
    return bad_uses, estimate, len(uses)


def _prune_bad_uses(element: SvgElement, bad_uses: Set[int], state: _SanitizeState, reason_code: str) -> None:
    stack: List[SvgElement] = [element]
    while stack:
        current = stack.pop()
        kept: List[SvgNode] = []
        for child in current.children:
            if isinstance(child, SvgElement):
                if id(child) in bad_uses:
                    state.strip_element(child, "use", reason_code, "use reference cycle or amplification limit was enforced", severity="critical")
                    continue
                stack.append(child)
            kept.append(child)
        current.children = kept


def _ensure_root_namespace(document: SvgDocument, root: SvgElement, state: _SanitizeState) -> None:
    if document.root is None:
        return
    original_root = document.root
    needs_namespace = original_root.namespace == SVG_NAMESPACE
    if not needs_namespace:
        return
    if not any(attribute.qname == "xmlns" and attribute.value == SVG_NAMESPACE for attribute in root.attributes):
        root.attributes.append(SvgAttribute("xmlns", SVG_NAMESPACE, local="xmlns"))
        if not any(attribute.qname == "xmlns" and attribute.value == SVG_NAMESPACE for attribute in original_root.attributes):
            state.changed = True


def _count_output(root: SvgElement) -> Tuple[int, int]:
    elements = 0
    attributes = 0
    for element in root.iter_elements():
        elements += 1
        attributes += len(element.attributes)
    return elements, attributes


def sanitize_document(document: SvgDocument, parse_stats: Dict[str, int], policy: SvgPolicy) -> SvgSanitizeResult:
    if document.root is None:
        raise SvgCageError(ERROR["ROOT_NOT_SVG"], "document has no root element")
    root_local = document.root.local.lower()
    if root_local != "svg" or document.root.namespace not in (None, SVG_NAMESPACE):
        raise SvgCageError(
            ERROR["ROOT_NOT_SVG"],
            "root element must be an SVG svg element",
            {"element": document.root.qname, "namespace": document.root.namespace},
        )

    state = _SanitizeState(policy)
    clean_root = _sanitize_element(document.root, state, is_root=True)
    if clean_root is None:
        raise SvgCageError(ERROR["ROOT_NOT_SVG"], "SVG root element was rejected")
    _ensure_root_namespace(document, clean_root, state)

    bad_uses, expansion_estimate, use_count = _analyze_use_graph(clean_root, state)
    if bad_uses:
        amplification_bad = expansion_estimate > policy.max_use_expansions
        reason_code = ERROR["USE_AMPLIFICATION"] if amplification_bad else ERROR["USE_CYCLE"]
        _prune_bad_uses(clean_root, bad_uses, state, reason_code)
        if expansion_estimate > policy.max_use_expansions:
            state.add_finding(
                ERROR["USE_AMPLIFICATION"],
                "use expansion estimate exceeds the configured bound",
                element="use",
                severity="critical",
                details={"limit": policy.max_use_expansions, "actual": expansion_estimate},
            )

    clean_document = SvgDocument(root=clean_root, bytes_length=document.bytes_length, source_text=document.source_text)
    serialized = serialize_document(clean_document, policy=policy)
    output_elements, output_attributes = _count_output(clean_root)
    stats = SvgCageStats(
        bytes=parse_stats.get("bytes", document.bytes_length),
        output_bytes=len(serialized.encode("utf-8")),
        elements=parse_stats.get("elements", 0),
        output_elements=output_elements,
        attributes=parse_stats.get("attributes", 0),
        output_attributes=output_attributes,
        text_nodes=parse_stats.get("text_nodes", 0),
        comments=parse_stats.get("comments", 0),
        cdata_sections=parse_stats.get("cdata_sections", 0),
        max_depth_observed=parse_stats.get("max_depth_observed", 0),
        ids=state.output_id_count,
        use_references=use_count,
        use_expansion_estimate=expansion_estimate,
        findings=len(state.findings) + (1 if state.finding_overflow else 0),
        stripped_elements=len(state.stripped_elements),
        stripped_attributes=len(state.stripped_attributes),
    )
    changed = state.changed or serialized != document.source_text
    return SvgSanitizeResult(
        svg=serialized,
        changed=changed,
        stripped_elements=tuple(state.stripped_elements),
        stripped_attributes=tuple(state.stripped_attributes),
        findings=tuple(state.findings),
        stats=stats,
    )


def sanitize_svg(source: object, *, policy: object = None, **options: object) -> SvgSanitizeResult:
    """Sanitize SVG XML and return canonical, idempotent output.

    Malformed XML, forbidden DTD syntax, invalid characters, and parser-level
    resource exhaustion raise :class:`SvgCageError`. Active content that can be
    removed safely is stripped and reported in the result.
    """

    resolved = normalize_policy(policy, **options)
    document, parse_stats = parse_document(source, resolved)
    return sanitize_document(document, parse_stats, resolved)
