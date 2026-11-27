# Security policy

## Supported versions

Security fixes are applied to the current 1.x release line. Users should run
the newest published release.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability. Report it
through the GitHub private vulnerability reporting interface for
`draarivpatel-ui/pysvgcage` when available. If private reporting is not
available, open a minimal public issue asking for a private contact without
including a proof of concept, payload, exploit chain, or sensitive data.

Include the following information when possible:

- affected version and Python version
- whether the issue affects parsing, sanitization, audit accuracy,
  serialization, or the command-line interface
- a minimal input that demonstrates the behavior
- whether the output survives one or two sanitization round trips
- impact and deployment context

## Security expectations

The library is intended to sanitize untrusted SVG XML before storage,
rendering, or embedding. It rejects DTDs, entity declarations, processing
instructions, malformed XML, invalid characters, and oversized inputs. It
strips active content and external resource references according to policy.

The library does not rasterize SVG and does not protect an application that
ignores its findings, mutates the returned SVG, or reintroduces stripped
content. Applications should use a restrictive content security policy and
separate asset hosting for untrusted files.

## Coordinated disclosure

Please allow maintainers reasonable time to reproduce, patch, test, and release
a fix before public disclosure. Credit will be given in release notes when the
reporter requests it.
