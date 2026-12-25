# Changelog

## 0.1.0

### Added

- Initial release: zero-dependency Python >=3.12 converter from ratch JSON
  report schema_version 1 to SARIF 2.1.0 (default) and GitHub
  workflow-command annotations (`--format github`).
- Strict report-v1 validation, deterministic SARIF rules/results,
  identity-based partialFingerprints (`ratchIdentity/v1`), physical vs
  pseudo-path locations, synthesized results for VACUOUS/ERROR/empty-FAIL,
  GitHub annotation escaping, stdin/file input, `-o/--output`, `--version`,
  and exit 2 on invalid input/CLI errors.
- CI (Python 3.12/3.13), tag-gated PyPI trusted publishing workflow, tests,
  README mapping and dual-format GitHub Actions recipe.
