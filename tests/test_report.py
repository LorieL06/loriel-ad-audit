import json

from ad_audit.checks import Context, run_checks
from ad_audit.loaders import load_paths
from ad_audit.report import AuditResult, render_json, render_markdown, render_table
from ad_audit.scoring import score
from ad_audit.severity import Severity
from ad_audit.uac import UAC

from helpers import AS_OF, SAMPLES, directory, findings_for, principal


def result_for(dir_):
    findings = run_checks(Context(dir_, AS_OF))
    return AuditResult("corp.example", "test", AS_OF, dir_.stats(), findings, score(findings), ["ADA-001"])


def test_score_empty_and_info_only():
    assert score([]).value == 0 and score([]).rating == "clean"
    assert score([]).counts == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def test_score_weights():
    one_high = findings_for("ADA-005", principal("a", uac=UAC.NORMAL_ACCOUNT | UAC.ENCRYPTED_TEXT_PWD_ALLOWED))
    assert score(one_high).value == 10 and score(one_high).rating == "low"
    many = findings_for(
        "ADA-004", *[principal(f"u{i}", uac=UAC.NORMAL_ACCOUNT | UAC.PASSWD_NOTREQD) for i in range(10)]
    )
    assert score(many).value == 15
    sample = run_checks(Context(load_paths([SAMPLES / "corp-example.ldif"]), AS_OF))
    assert score(sample).value == 100 and score(sample).rating == "critical"


def test_table_output():
    result = result_for(load_paths([SAMPLES / "corp-example.ldif"]))
    text = render_table(result, result.findings)
    lines = text.splitlines()
    assert lines[0].split() == ["SEVERITY", "CHECK", "ATT&CK", "OBJECT", "DETAIL"]
    assert "..." in text
    assert lines[-1].startswith("40 finding(s) [critical=2, high=12")
    assert "risk score 100/100 (critical)" in lines[-1]


def test_table_empty():
    clean = result_for(directory(principal("ok")))
    text = render_table(clean, [])
    assert text.startswith("No findings")
    assert "0 finding(s) [none]" in text


def test_json_output():
    result = result_for(load_paths([SAMPLES / "corp-example.ldif"]))
    data = json.loads(render_json(result, result.at_least(Severity.HIGH)))
    assert data["tool"] == "loriel-ad-audit"
    assert data["risk_score"] == 100
    assert len(data["findings"]) == 14
    assert {f["severity"] for f in data["findings"]} == {"critical", "high"}
    assert data["stats"]["computers"] == 10


def test_markdown_output():
    result = result_for(load_paths([SAMPLES / "corp-example.ldif"]))
    text = render_markdown(result, result.findings)
    assert text.startswith("# Active Directory audit: corp.example")
    assert "**Risk score: 100/100 (critical)**" in text
    assert "## ADA-011 Constrained delegation with protocol transition" in text
    assert "https://attack.mitre.org/techniques/T1558/003/" in text
    assert "| ADA-008 | Member of a privileged group | info | - | 8 |" in text
    empty = render_markdown(result, [])
    assert "No findings at the selected severity." in empty


def test_markdown_escapes_pipes():
    odd = principal("we|ird", uac=UAC.NORMAL_ACCOUNT | UAC.PASSWD_NOTREQD)
    result = result_for(directory(odd))
    assert "`we\\|ird`" in render_markdown(result, result.findings)
