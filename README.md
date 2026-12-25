# ratch-sarif

Zero-dependency converter from the ratch JSON report (`schema_version: 1`,
contract: https://github.com/wan9yu/ratch/blob/main/CONTRACT.md) to:

- **SARIF 2.1.0** (`--format sarif`, default) for GitHub code scanning,
  reviewdog, and other SARIF consumers;
- **GitHub workflow-command annotations** (`--format github`) for inline
  error/warning/notice annotations without `security-events: write`, code
  scanning entitlement, or fork-PR upload problems.

The converter is read-only: it parses JSON, never imports ratch, and never
executes manifests.

Published as `ratch-sarif` 0.1.0 on PyPI and GitHub Releases (Apache-2.0,
Python >=3.12, zero runtime dependencies); listed in ratch's adopters
registry as a maintainer report-consuming tool. Contract:
https://github.com/wan9yu/ratch/blob/main/CONTRACT.md and schema:
https://github.com/wan9yu/ratch/blob/main/schema/report-v1.json.

## Install and use

```bash
pip install ratch-sarif
ratch check --format json > ratch-report.json
ratch-sarif ratch-report.json > ratch.sarif
ratch-sarif ratch-report.json --format github
```

The input argument defaults to `-` (stdin); `-o/--output` writes to a file;
exit code is 0 on success and 2 on invalid input/CLI errors.

## Mapping

- One SARIF rule per ratch entry `label` (labels are globally unique), with
  `check_id`/`kind` in rule properties; `ruleId` is the label.
- Gate/meta findings are `error`; eye findings are `note`; `VACUOUS` entries
  produce a `warning` synthetic result; `ERROR`/empty-`FAIL` entries produce
  `error` synthetic results; `PASS`/`NOT_APPLICABLE` emit no results.
- Repo-relative file paths become `physicalLocation` (with `region.startLine`
  when `line` is present). Pseudo-path locators (`<commit>`, `<allow>`,
  `<git>`, `<tag>`, or bare owner/check labels) become `logicalLocations`
  only.
- `partialFingerprints["ratchIdentity/v1"]` is
  `sha256(label\0rule_id\0path\0anchor)` so alerts stay stable when lines or
  messages change and stable count anchors (`over-cap`, `over-budget`)
  track count changes on the same alert.
- Output is deterministic (sorted rules/results, `sort_keys=True`).
- GitHub annotations escape `%`, newlines, commas, and colons per workflow
  command rules; pseudo-paths omit `file`/`line` properties.

## GitHub Actions (dual format)

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@<pinned-sha>
    with: { persist-credentials: false, fetch-depth: 0 }
  - uses: actions/setup-python@<pinned-sha>
    with: { python-version: "3.12" }
  - run: pip install ratch==0.2.10 ratch-sarif==0.1.0
  - name: Run ratch
    id: ratch
    run: |
      set +e
      python -m ratch check --format json > ratch-report.json
      echo "exit_code=$?" >> "$GITHUB_OUTPUT"
  - name: Convert and annotate
    if: always() && hashFiles('ratch-report.json') != ''
    run: |
      ratch-sarif ratch-report.json -o ratch.sarif
      ratch-sarif ratch-report.json --format github
  - name: Upload SARIF
    if: always() && hashFiles('ratch.sarif') != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
    uses: github/codeql-action/upload-sarif@<pinned-sha>
    with:
      sarif_file: ratch.sarif
  - name: Enforce ratch gate
    if: steps.ratch.outputs.exit_code != '0'
    run: exit "${{ steps.ratch.outputs.exit_code }}"
```

Use `--format github` alone when code scanning is unavailable (private repo
without GitHub Code Security, fork PRs) or when only inline annotations are
wanted.

## License

Apache License 2.0.
