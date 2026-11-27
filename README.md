# pysvgcage

`pysvgcage` is a zero-dependency Python library for strict SVG XML parsing,
security auditing, allowlist sanitization, and canonical serialization. It is
designed for applications that accept SVG artwork, icons, diagrams, or uploads
from untrusted users and need a deterministic safe SVG document in return.

The package uses only the Python standard library and supports Python 3.9
through 3.13.

## Security model

SVG is active XML, not just an image format. Unsafe SVG can contain scripts,
event handlers, HTML embedding primitives, external resource references, XML
entity attacks, processing instructions, CSS network loads, and recursive
`<use>` amplification. `pysvgcage` therefore uses a layered design:

1. A dedicated lexical XML scanner rejects malformed markup instead of applying
   browser-style error recovery.
2. Document type declarations, entity declarations, processing instructions,
   invalid XML characters, duplicate attributes, unbound namespace prefixes,
   and oversized inputs fail with typed `SvgCageError` exceptions.
3. A tree sanitizer applies explicit element and attribute allowlists.
4. URI values are decoded for security decisions and reduced to strict local
   fragment references unless a policy explicitly allows safe raster data
   images or external navigational links.
5. Inline CSS and opted-in style elements are parsed lexically, property
   allowlisted, stripped of comments and legacy script constructs, and limited
   to local `url(#fragment)` references.
6. `<use>` references are checked for cycles and amplification before output.
7. The output tree is canonically serialized. Comments, CDATA syntax, event
   attributes, scripts, dangerous elements, malformed input recovery artifacts,
   and parser-differential ambiguity cannot survive round trips.

Sanitization is idempotent:

```python
first = sanitize_svg(untrusted)
second = sanitize_svg(first.svg)
assert second.svg == first.svg
```

## Install

```console
python -m pip install pysvgcage
```

For local development:

```console
python -m pip install .
```

## Python API

```python
from pysvgcage import audit_svg, is_safe_svg, sanitize_svg, validate_svg

untrusted = '''
<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
  <rect width="20" height="20" fill="red"/>
</svg>
'''

result = sanitize_svg(untrusted)
print(result.svg)
print(result.changed)
print(result.stripped_attributes)
print([finding.code for finding in result.findings])

report = audit_svg(untrusted)
print(report.safe)

try:
    validate_svg(untrusted)
except Exception as error:
    print(type(error).__name__, error)

print(is_safe_svg('<svg xmlns="http://www.w3.org/2000/svg"/>'))
```

`sanitize_svg(source, *, policy=None, **options)` accepts `str`, `bytes`,
`bytearray`, or `memoryview` input. Bytes-like lengths are checked before
copying. The returned `SvgSanitizeResult` contains:

- `svg`: canonical sanitized XML as text
- `changed`: whether canonical output differs from the input or content was
  removed or rewritten
- `stripped_elements`: element names removed by the sanitizer
- `stripped_attributes`: `element/@attribute` entries removed by the sanitizer
- `findings`: immutable structured security findings
- `stats`: input, output, tree, identifier, and `<use>` measurements

`audit_svg` is non-mutating and never returns rewritten markup. `validate_svg`
returns a safe report or raises the first high-severity failure.
`is_safe_svg` is the boolean convenience form.

## Policy configuration

The immutable `SvgPolicy` dataclass controls allowlists and resource limits:

```python
from pysvgcage import SvgPolicy, sanitize_svg

policy = SvgPolicy(
    max_bytes=256 * 1024,
    max_depth=24,
    max_elements=1000,
    max_use_expansions=100,
    allow_data_images=False,
    allow_external_links=False,
)
result = sanitize_svg(source, policy=policy)
```

The same fields can be supplied as keyword options:

```python
result = sanitize_svg(source, max_bytes=256 * 1024, max_depth=24)
```

Important defaults:

- external resource references are forbidden
- only same-document `#fragment` references are allowed
- raster `data:image/png`, `data:image/jpeg`, and `data:image/webp` values are
  disabled unless `allow_data_images=True`
- SVG data images are never allowed, including when raster data images are on
- external navigational links on `<a>` are disabled unless
  `allow_external_links=True`
- inline styles are enabled but strictly property allowlisted
- `<style>` elements are disabled unless `allow_style_elements=True`
- input and output are each limited to 1 MiB by default
- XML depth, element count, attribute count, text size, coordinate magnitude,
  identifier shape, CSS size, and `<use>` expansion are all bounded

Applications with different requirements should construct an explicit policy
rather than editing global state. Policies are immutable and validated at
construction time.

## Command line

```console
pysvgcage audit icon.svg
pysvgcage audit icon.svg --json
pysvgcage validate icon.svg --strict
pysvgcage sanitize icon.svg --out clean.svg
cat icon.svg | pysvgcage sanitize - --out -
```

Exit codes:

- `0`: input is safe, or sanitized output was produced from a safe input
- `1`: input is unsafe or violates the selected policy
- `2`: command-line usage, input, or output error

The CLI neutralizes terminal control characters, newlines, carriage returns,
and bidirectional override characters in error messages. JSON output is ASCII
escaped.

## What is rejected versus stripped

Malformed XML, DTD syntax, processing instructions, invalid UTF-8, invalid XML
characters, unknown entity references, duplicate attributes, namespace binding
errors, and parser resource-limit violations are rejection failures. They raise
`SvgCageError` in the Python API and make audit reports unsafe.

Scripts, event handlers, active embedding elements, unknown attributes,
dangerous URLs, external resources, unsafe CSS, duplicate IDs, invalid IDs,
unsafe animation targets, and `<use>` cycles are stripped when a safe remainder
exists. Every removal is represented in `findings`, `stripped_elements`, or
`stripped_attributes`.

## Scope and deployment guidance

`pysvgcage` is a sanitizer for SVG XML input. It is not a rasterizer and does
not attempt to execute or visually verify SVG. Applications should still use
normal defense in depth:

- serve user-controlled images with a restrictive content security policy
- use a separate asset domain where practical
- avoid inline embedding when passive `<img>` delivery is sufficient
- keep image decoding and rendering software up to date
- enforce application-level file size and rate limits

The sanitizer never fetches external resources, evaluates scripts, expands DTD
entities, imports modules, or uses third-party parsers.

## Development

Run the test suite:

```console
PYTHONPATH=src python3 -m unittest discover -s tests
```

Build and inspect distributions:

```console
python3 -m build
python3 scripts/check_dist.py dist
```

Contributions must preserve the zero-runtime-dependency requirement, typed
error behavior, canonical round-trip properties, and tests for every security
regression.
