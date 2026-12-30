# Development

The repository contains a Python plugin and a TypeScript dashboard. Run checks from the relevant
package directory.

## Python plugin

```bash
cd python
python -m pip install -e '.[dev]'
pip-audit --skip-editable --progress-spinner off
pytest
ruff check src tests
ruff format --check src tests
mypy
```

## TypeScript dashboard

```bash
npm ci
npm run typecheck
npm test
npm run build
npm audit
```

UI tests do not establish reverse-proxy TLS, browser authentication, or deployed security headers.
Python tests do not establish behavior against a deployed SQL provider or object store. Report local
checks, hosted CI, and provider/browser evidence separately, including runtime versions and external
services used.

## Contributions

Add focused regression coverage for behavior changes. Update the README and relevant guide when a
public contract, configuration option, security property, lifecycle rule, or operating assumption
changes. Keep the TypeScript dashboard and Python plugin's compatibility and validation evidence
separate.
