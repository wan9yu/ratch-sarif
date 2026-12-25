"""Read ratch report schema v1 and emit SARIF 2.1.0 or GitHub annotations.

The converter is read-only: it parses JSON, never imports ratch, and never
executes manifests. External consumers tolerate additive fields but reject
unknown schema_version values and unknown states.
"""
import hashlib
import json
import urllib.parse

STATES = {"PASS", "FAIL", "VACUOUS", "NOT_APPLICABLE", "ERROR"}
KINDS = {"gate", "eye", "meta"}
MEASURED_STATES = {"MEASURED", "ABSENT", "PARTIAL", "VACUOUS"}
IDENTITY_KEY = "ratchIdentity/v1"


class ReportError(ValueError):
    """Input report is malformed or outside schema v1."""


def _require(condition, message):
    if not condition:
        raise ReportError(message)


def _is_str(value):
    return isinstance(value, str)


def _is_int(value, minimum=None):
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    return minimum is None or value >= minimum


def validate_report(data):
    _require(isinstance(data, dict), "report must be a JSON object")
    version = data.get("schema_version")
    _require(
        isinstance(version, int)
        and not isinstance(version, bool)
        and version == 1,
        f"unsupported schema_version: {version!r}",
    )
    if "error" in data:
        raise ReportError(f"report is an error document: {data['error']}")
    _require(_is_str(data.get("ratch_version")), "ratch_version must be a string")
    _require(
        data.get("view") in ("worktree", "index"),
        "view must be worktree or index",
    )
    _require(
        _is_int(data.get("exit_code"), 0) and data["exit_code"] <= 3,
        "exit_code must be an integer 0..3",
    )
    entries = data.get("entries")
    _require(isinstance(entries, list), "entries must be a list")
    seen_labels = set()
    for entry in entries:
        _require(isinstance(entry, dict), "entry must be an object")
        for key in (
            "check_id", "label", "kind", "state", "examined_n", "skipped_n",
            "unparseable_n", "findings", "measured", "diagnostic",
        ):
            _require(key in entry, f"entry missing {key}")
        _require(_is_str(entry["check_id"]), "check_id must be a string")
        _require(
            _is_str(entry["label"]) and entry["label"],
            "label must be a nonempty string",
        )
        _require(entry["label"] not in seen_labels, "duplicate entry label")
        seen_labels.add(entry["label"])
        _require(entry["kind"] in KINDS, f"unknown kind: {entry['kind']!r}")
        _require(entry["state"] in STATES, f"unknown state: {entry['state']!r}")
        for key in ("examined_n", "skipped_n", "unparseable_n"):
            _require(_is_int(entry[key], 0), f"{key} must be an integer >= 0")
        _require(_is_str(entry["diagnostic"]), "diagnostic must be a string")
        measured = entry["measured"]
        if measured is not None:
            _require(isinstance(measured, dict), "measured must be object or null")
            for key in ("value", "state", "source", "measured_at", "threshold"):
                _require(key in measured, f"measured missing {key}")
            _require(
                measured["state"] in MEASURED_STATES,
                f"unknown measured state: {measured['state']!r}",
            )
            _require(_is_str(measured["source"]), "measured.source must be a string")
            _require(
                measured["measured_at"] is None or _is_str(measured["measured_at"]),
                "measured.measured_at must be string or null",
            )
        findings = entry["findings"]
        _require(isinstance(findings, list), "findings must be a list")
        for finding in findings:
            _require(isinstance(finding, dict), "finding must be an object")
            for key in ("rule_id", "path", "anchor", "line", "count", "message"):
                _require(key in finding, f"finding missing {key}")
            for key in ("rule_id", "path", "anchor", "message"):
                _require(_is_str(finding[key]), f"finding.{key} must be a string")
            line = finding["line"]
            _require(
                line is None or _is_int(line, 1),
                "finding.line must be integer >= 1 or null",
            )
            _require(
                _is_int(finding["count"], 1),
                "finding.count must be an integer >= 1",
            )
    return data


def load_report(text):
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ReportError(f"invalid JSON: {exc}") from exc
    return validate_report(data)


def _is_pseudo(path, labels=()):
    if path.startswith("<"):
        return True
    return path in labels


def _fingerprint(label, rule_id, path, anchor):
    payload = f"{label}\0{rule_id}\0{path}\0{anchor}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _finding_location(path, line, labels=()):
    if _is_pseudo(path, labels):
        return {"logicalLocations": [{"name": path, "kind": "resource"}]}
    uri = urllib.parse.quote(path, safe="/:@")
    physical = {"artifactLocation": {"uri": uri}}
    if line is not None:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def _entry_level(entry):
    if entry["kind"] == "eye":
        return "note"
    return "error"


def _synthetic_result(entry):
    state = entry["state"]
    if entry["kind"] == "eye":
        level = "note"
    elif state == "VACUOUS":
        level = "warning"
    else:
        level = "error"
    message = entry["diagnostic"] or (
        f"{entry['label']}: {state} (examined_n={entry['examined_n']})"
    )
    digest = hashlib.sha256(
        f"{entry['label']}\0{entry['check_id']}\0<check>\0{state}"
        .encode("utf-8")
    ).hexdigest()
    return {
        "ruleId": entry["label"],
        "level": level,
        "message": {"text": message},
        "locations": [
            {"logicalLocations": [{"name": entry["label"]}]}
        ],
        "partialFingerprints": {IDENTITY_KEY: digest},
        "properties": {
            "ratch": {
                "label": entry["label"],
                "check_id": entry["check_id"],
                "kind": entry["kind"],
                "state": state,
                "synthetic": True,
            }
        },
    }


def results(report):
    out = []
    labels = {entry["label"] for entry in report["entries"]}
    for entry in report["entries"]:
        state = entry["state"]
        kind = entry["kind"]
        findings = entry["findings"]
        if state in ("PASS", "NOT_APPLICABLE"):
            continue
        if findings:
            for finding in findings:
                message = finding["message"] or (
                    f"{finding['rule_id']}: {finding['anchor']}"
                )
                out.append({
                    "ruleId": entry["label"],
                    "level": _entry_level(entry),
                    "message": {"text": message},
                    "locations": [
                        _finding_location(
                            finding["path"], finding["line"], labels,
                        )
                    ],
                    "partialFingerprints": {
                        IDENTITY_KEY: _fingerprint(
                            entry["label"], finding["rule_id"],
                            finding["path"], finding["anchor"],
                        )
                    },
                    "properties": {
                        "ratch": {
                            "label": entry["label"],
                            "check_id": entry["check_id"],
                            "kind": kind,
                            "state": state,
                            "rule_id": finding["rule_id"],
                            "path": finding["path"],
                            "anchor": finding["anchor"],
                            "line": finding["line"],
                            "count": finding["count"],
                            "synthetic": False,
                        }
                    },
                })
        else:
            out.append(_synthetic_result(entry))
    out.sort(key=lambda item: (
        item["ruleId"],
        item["locations"][0].get("physicalLocation", {}).get(
            "artifactLocation", {}
        ).get("uri", item["locations"][0].get("logicalLocations", [{}])[0].get("name", "")),
        item["locations"][0].get("physicalLocation", {}).get(
            "region", {}
        ).get("startLine", 0),
        item["properties"]["ratch"].get("anchor", ""),
        item["message"]["text"],
    ))
    return out


def to_sarif(report):
    validate_report(report)
    rules = []
    for entry in sorted(report["entries"], key=lambda item: item["label"]):
        default_level = "note" if entry["kind"] == "eye" else "error"
        rules.append({
            "id": entry["label"],
            "name": entry["label"],
            "shortDescription": {
                "text": f"ratch check {entry['check_id']} ({entry['kind']})"
            },
            "defaultConfiguration": {"level": default_level},
            "properties": {
                "check_id": entry["check_id"],
                "kind": entry["kind"],
            },
        })
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ratch",
                    "informationUri": "https://github.com/wan9yu/ratch",
                    "version": report["ratch_version"],
                    "rules": rules,
                }
            },
            "automationDetails": {"id": "ratch"},
            "invocations": [{
                "executionSuccessful": report["exit_code"] in (0, 1, 2),
                "exitCode": str(report["exit_code"]),
                "properties": {
                    "exit_code": report["exit_code"],
                    "view": report["view"],
                },
            }],
            "results": results(report),
        }],
    }
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _escape_data(text):
    return (
        str(text)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_prop(text):
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def to_github(report):
    validate_report(report)
    labels = {entry["label"] for entry in report["entries"]}
    lines = []
    for result in results(report):
        ratch = result["properties"]["ratch"]
        level = {"error": "error", "warning": "warning", "note": "notice"}[
            result["level"]
        ]
        props = []
        path = ratch.get("path")
        line = ratch.get("line")
        if path and not _is_pseudo(path, labels):
            props.append(f"file={_escape_prop(path)}")
            if line is not None:
                props.append(f"line={line}")
        title = f"{ratch['label']}: {ratch.get('rule_id', ratch['check_id'])}"
        props.append(f"title={_escape_prop(title)}")
        lines.append(
            f"::{level} {','.join(props)}::"
            f"{_escape_data(result['message']['text'])}"
        )
    return "\n".join(lines) + ("\n" if lines else "")
