import json

import pytest

from ratch_sarif.cli import main
from ratch_sarif.convert import (
    ReportError,
    load_report,
    to_github,
    to_sarif,
    validate_report,
)


def _finding(rule="rule", path="a.py", anchor="x", line=2, count=1,
             message="hit"):
    return {
        "rule_id": rule, "path": path, "anchor": anchor, "line": line,
        "count": count, "message": message,
    }


def _entry(label="gate", check_id=None, kind="gate", state="FAIL",
           findings=(), diagnostic="", measured=None):
    return {
        "check_id": check_id or label, "label": label, "kind": kind,
        "state": state, "examined_n": 1, "skipped_n": 0,
        "unparseable_n": 0, "findings": list(findings),
        "measured": measured, "diagnostic": diagnostic,
    }


def _report(entries, exit_code=1, view="worktree", ratch_version="0.2.10"):
    return {
        "schema_version": 1, "ratch_version": ratch_version, "view": view,
        "exit_code": exit_code, "entries": entries,
    }


def _sarif(report):
    return json.loads(to_sarif(report))


def sarif_should_emit_sorted_rules_and_findings_when_report_has_gate_results():
    report = _report([
        _entry("zeta", findings=[_finding("zeta", "z.py", "z", line=3)]),
        _entry("alpha", findings=[_finding("alpha", "a.py", "x", line=2)]),
    ])

    doc = _sarif(report)
    run = doc["runs"][0]

    assert doc["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "ratch"
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["alpha", "zeta"]
    assert [r["ruleId"] for r in run["results"]] == ["alpha", "zeta"]
    assert run["results"][0]["level"] == "error"
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "a.py"
    assert location["region"]["startLine"] == 2
    assert run["results"][0]["properties"]["ratch"]["count"] == 1
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["invocations"][0]["exitCode"] == "1"
    assert run["invocations"][0]["properties"]["exit_code"] == 1


def sarif_should_use_logical_locations_when_paths_are_pseudo_locators():
    report = _report([
        _entry("gate", findings=[
            _finding("gate", "<commit>", "deadbeef:Co-Authored-By:"),
            _finding("gate", "gate", "owner-locator"),
            _finding("gate", "Makefile", "real-root-file", line=1),
        ]),
    ])

    results = _sarif(report)["runs"][0]["results"]
    by_anchor = {
        r["properties"]["ratch"]["anchor"]: r["locations"][0]
        for r in results
    }

    assert "physicalLocation" not in by_anchor["deadbeef:Co-Authored-By:"]
    assert "logicalLocations" in by_anchor["deadbeef:Co-Authored-By:"]
    assert "physicalLocation" not in by_anchor["owner-locator"]
    assert by_anchor["real-root-file"]["physicalLocation"]["artifactLocation"]["uri"] == "Makefile"


def sarif_should_keep_identity_fingerprints_when_line_changes():
    old = _report([_entry("gate", findings=[_finding(line=2)])])
    new = _report([_entry("gate", findings=[_finding(line=9)])])

    old_fp = _sarif(old)["runs"][0]["results"][0]["partialFingerprints"]
    new_fp = _sarif(new)["runs"][0]["results"][0]["partialFingerprints"]

    assert old_fp == new_fp
    assert "ratchIdentity/v1" in old_fp
    assert len(old_fp["ratchIdentity/v1"]) == 64
    assert old_fp != _sarif(_report([
        _entry("gate", findings=[_finding(anchor="other")]),
    ]))["runs"][0]["results"][0]["partialFingerprints"]


def sarif_should_mark_eyes_notes_and_synthetic_states_when_present():
    report = _report([
        _entry("eye", kind="eye", state="FAIL", findings=[_finding("eye")]),
        _entry("vac", state="VACUOUS", diagnostic="examined 0 < 1"),
        _entry("err", state="ERROR", diagnostic="boom"),
        _entry("empty-fail", state="FAIL", diagnostic="failed silently"),
        _entry("pass", state="PASS"),
    ], exit_code=3)

    results = _sarif(report)["runs"][0]["results"]
    by_rule = {item["ruleId"]: item for item in results}

    assert by_rule["eye"]["level"] == "note"
    assert by_rule["vac"]["level"] == "warning"
    assert by_rule["vac"]["properties"]["ratch"]["synthetic"] is True
    assert "examined 0" in by_rule["vac"]["message"]["text"]
    assert by_rule["err"]["level"] == "error"
    assert by_rule["err"]["message"]["text"] == "boom"
    assert by_rule["empty-fail"]["level"] == "error"
    assert "pass" not in by_rule


def github_should_escape_annotations_when_messages_and_paths_have_special_chars():
    report = _report([
        _entry("gate", findings=[
            _finding(path="a,b.py", line=4, message="50% bad\nnext: line"),
        ]),
    ])

    rendered = to_github(report)

    assert rendered.startswith(
        "::error file=a%2Cb.py,line=4,title=gate%3A rule::"
    )
    assert "50%25 bad%0Anext: line" in rendered


def github_should_omit_file_properties_when_path_is_pseudo():
    report = _report([
        _entry("gate", findings=[_finding(path="<commit>", line=None)]),
    ])

    rendered = to_github(report)

    assert "file=" not in rendered
    assert "line=" not in rendered
    assert "title=gate%3A rule::" in rendered


def github_should_map_eye_and_vacuous_levels_when_present():
    report = _report([
        _entry("eye", kind="eye", state="FAIL", findings=[_finding("eye")]),
        _entry("vac", state="VACUOUS", diagnostic="vacuous"),
    ])

    rendered = to_github(report)

    assert "::notice " in rendered
    assert "::warning " in rendered
    assert rendered.endswith("\n")


def validate_should_reject_bad_reports_when_called():
    cases = [
        [],
        {"schema_version": 2, "ratch_version": "x", "view": "worktree",
         "exit_code": 0, "entries": []},
        {"schema_version": 1, "ratch_version": "x", "view": "worktree",
         "exit_code": 0, "entries": [],
         "error": "boom"},
        _report([_entry("g", state="WARN")]),
        _report([_entry("g", findings=[_finding(count=True)])]),
        _report([_entry("g"), _entry("g")]),
    ]
    errors = 0
    for data in cases:
        try:
            validate_report(data)
        except ReportError:
            errors += 1

    assert errors == len(cases)


def load_report_should_raise_when_json_is_invalid():
    with pytest.raises(ReportError) as raised:
        load_report("{not json")

    assert "invalid JSON" in str(raised.value)


def cli_should_write_sarif_to_file_when_input_is_a_file(tmp_path):
    input_path = tmp_path / "report.json"
    output_path = tmp_path / "out.sarif"
    input_path.write_text(json.dumps(_report([
        _entry("gate", findings=[_finding()]),
    ])), encoding="utf-8")

    code = main([str(input_path), "-o", str(output_path)])

    assert code == 0
    doc = json.loads(output_path.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"


def cli_should_read_stdin_and_emit_github_when_format_is_github(monkeypatch, capsys):
    import io

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps(_report([
            _entry("gate", findings=[_finding()]),
        ]))),
    )

    code = main(["--format", "github"])
    captured = capsys.readouterr()

    assert code == 0
    assert captured.out.startswith("::error ")


def cli_should_exit_two_when_input_is_invalid(tmp_path, capsys):
    input_path = tmp_path / "bad.json"
    input_path.write_text("{}", encoding="utf-8")

    code = main([str(input_path)])
    captured = capsys.readouterr()

    assert code == 2
    assert "ratch-sarif:" in captured.err


def sarif_should_handle_measured_additive_fields_and_meta_kind_when_present():
    report = _report([
        _entry("meta", kind="meta", state="PASS", measured={
            "value": 3, "state": "MEASURED", "source": "x",
            "measured_at": None, "threshold": 5,
        }),
    ])
    report["additive"] = {"ok": True}
    report["entries"][0]["additive_entry"] = 1

    doc = _sarif(report)

    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "meta"


def sarif_should_omit_region_when_line_is_null_and_quote_uri_when_path_has_space():
    report = _report([
        _entry("gate", kind="meta", findings=[
            _finding("gate", "docs/my file.md", "a", line=None),
        ]),
    ])

    location = _sarif(report)["runs"][0]["results"][0]["locations"][0]

    physical = location["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "docs/my%20file.md"
    assert "region" not in physical


def cli_should_exit_two_when_output_path_is_unwritable(tmp_path, capsys):
    input_path = tmp_path / "report.json"
    input_path.write_text(json.dumps(_report([
        _entry("gate", findings=[_finding()]),
    ])), encoding="utf-8")
    output_path = tmp_path / "missing-dir" / "out.sarif"

    code = main([str(input_path), "-o", str(output_path)])
    captured = capsys.readouterr()

    assert code == 2
    assert "ratch-sarif:" in captured.err


def cli_should_report_version_when_asked():
    try:
        main(["--version"])
    except SystemExit as exc:
        code = exc.code
    else:
        code = 0

    assert code == 0


def cli_should_exit_two_when_input_is_not_utf8(tmp_path, capsys):
    input_path = tmp_path / "bad.json"
    input_path.write_bytes(b"\xff\xfe\x00")

    code = main([str(input_path)])
    captured = capsys.readouterr()

    assert code == 2
    assert "ratch-sarif:" in captured.err
