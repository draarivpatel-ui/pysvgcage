"""Policy customization example."""
from pysvgcage import SvgPolicy, sanitize_svg

policy = SvgPolicy(
    max_bytes=64 * 1024,
    max_depth=16,
    max_elements=250,
    max_use_expansions=50,
    allow_data_images=False,
    allow_external_links=False,
)

source = '<svg xmlns="http://www.w3.org/2000/svg"><circle cx="8" cy="8" r="6"/></svg>'
result = sanitize_svg(source, policy=policy)
print(result.svg)
