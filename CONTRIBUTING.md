# Contributing

Contributions are welcome. Please keep the project zero-dependency at runtime,
compatible with Python 3.9 through 3.13, and focused on strict SVG security
parsing, sanitization, audit, and canonical serialization.

## Development rules

- Add regression tests for every security fix and behavior change.
- Preserve sanitization idempotence.
- Do not add regular-expression-only sanitization. Security decisions need
  lexical parsing or tree inspection.
- Do not fetch network resources during parsing, sanitization, tests, or audit.
- Do not weaken the default policy. Opt-in behavior belongs in `SvgPolicy`.
- Keep public errors typed and stable through `SvgCageError` and
  `PYSVGCAGE_*` codes.
- Keep the CLI terminal-safe and machine-readable output deterministic.

## Test and build

```console
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

## Pull requests

A useful pull request includes the threat model or interoperability reason for
the change, the smallest safe implementation, test evidence, and documentation
when public behavior changes. Large refactors should be split into reviewable
steps.
