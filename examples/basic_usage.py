"""Minimal pysvgcage API example."""
from pysvgcage import audit_svg, sanitize_svg

source = '''<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
  <rect width="32" height="32" fill="red"/>
</svg>'''

result = sanitize_svg(source)
print(result.svg)
print("changed:", result.changed)
print("stripped:", result.stripped_attributes)

report = audit_svg(source)
print("input safe:", report.safe)
print("finding codes:", [finding.code for finding in report.findings])
