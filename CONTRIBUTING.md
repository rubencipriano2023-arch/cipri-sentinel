# Contributing to CIPRI SENTINEL

CIPRI SENTINEL is an independent research software prototype. Contributions should preserve security, reproducibility and scientific transparency.

## Before opening an issue

- Search existing issues to avoid duplicates.
- Do not include passwords, API keys, access tokens, private URLs, customer data or internal vulnerability reports.
- For a suspected security vulnerability, follow SECURITY.md instead of opening a public issue.
- For research-data questions, include source, collection date, licence/terms and a minimal reproducible example.

## Development setup

1. Use Python 3.11+ and Node.js 20+.
2. Follow COMEÇAR_AQUI_PT.md or the quick-start section in README.md.
3. Run python -m pytest -q from the repository root.
4. Run python -m compileall -q backend ml-engine scripts.
5. In frontend/, run npm install and npm run build.
6. Use python scripts/verify_release.py --write to create a local release manifest after changing release files, then verify it with python scripts/verify_release.py.

## Pull requests

- Use focused changes and descriptive commit messages.
- Add or update tests for behaviour changes.
- Update documentation and changelog where relevant.
- Do not commit credentials, database files, raw research snapshots, local artefacts or synthetic metrics presented as findings.
- Record protocol deviations before evaluation; do not tune against the held-out test partition.
- Do not claim model superiority without a sourced, frozen and held-out experiment.

## Scope

The project does not perform active scanning, exploitation, credential attacks or automatic remediation.
