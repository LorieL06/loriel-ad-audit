import json
import runpy
import sys

import pytest

from ad_audit import __version__
from ad_audit.cli import main

from helpers import SAMPLES

LDIF = str(SAMPLES / "corp-example.ldif")


def run(capsys, *args):
    code = main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_checks_command(capsys):
    code, out, _ = run(capsys, "checks")
    assert code == 0
    assert "ADA-001" in out and "T1558.003" in out and "ADA-015" in out


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_scan_table_fails_on_high(capsys):
    code, out, _ = run(capsys, "scan", "-i", LDIF, "--as-of", "2026-12-22")
    assert code == 1
    assert "risk score 100/100" in out


def test_fail_on_never_and_min_severity(capsys):
    code, out, _ = run(
        capsys, "scan", "-i", LDIF, "--as-of", "2026-12-22", "--fail-on", "never", "--min-severity", "critical"
    )
    assert code == 0
    body = [line for line in out.splitlines()[2:] if line and not line.startswith("40 finding")]
    assert len(body) == 2


def test_only_low_checks_pass_at_high(capsys):
    code, _, _ = run(capsys, "scan", "-i", LDIF, "--as-of", "2026-12-22", "--only", "ADA-006,ADA-013")
    assert code == 0


def test_skip_and_thresholds_json(capsys):
    code, out, _ = run(
        capsys,
        "scan",
        "-i",
        LDIF,
        "--as-of",
        "2026-12-22T09:00:00Z",
        "--format",
        "json",
        "--skip",
        "ADA-008",
        "--stale-days",
        "1000",
        "--fail-on",
        "never",
    )
    data = json.loads(out)
    assert code == 0
    assert "ADA-008" not in data["checks_run"]
    assert not [f for f in data["findings"] if f["check"] in {"ADA-006", "ADA-008"}]


def test_markdown_to_file(tmp_path, capsys):
    target = tmp_path / "report.md"
    code, out, err = run(capsys, "scan", "-i", LDIF, "--as-of", "2026-12-22", "-f", "md", "-o", str(target))
    assert code == 1
    assert out == ""
    assert "report written" in err
    assert target.read_text(encoding="utf-8").startswith("# Active Directory audit")


def test_domain_override(capsys):
    _, out, _ = run(capsys, "scan", "-i", LDIF, "--domain", "LAB.LOCAL", "--fail-on", "never", "-f", "json")
    assert json.loads(out)["domain"] == "lab.local"


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["scan"], "at least one --input"),
        (["scan", "-i", "nope.ldif"], "file not found"),
        (["scan", "-i", LDIF, "--only", "ADA-404"], "unknown check"),
        (["scan", "-i", LDIF, "--as-of", "soon"], "--as-of"),
        (["scan", "-i", LDIF, "--as-of", "000000000000"], "invalid date"),
        (["scan", "-i", LDIF, "--live"], "either --input or --live"),
        (["scan", "--live"], "--server and --base-dn"),
        (["scan", "--live", "--server", "dc", "--base-dn", "DC=a", "--tls", "none"], "--allow-plaintext"),
    ],
)
def test_errors_exit_2(capsys, args, message):
    code, _, err = run(capsys, *args)
    assert code == 2
    assert message in err


def test_bad_positive_number(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "-i", LDIF, "--stale-days", "0"])
    assert exc.value.code == 2


def test_malformed_input_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"users": [{"name": "no dn"}]}', encoding="utf-8")
    code, _, err = run(capsys, "scan", "-i", str(bad))
    assert code == 2
    assert "entry 1" in err


def test_keyboard_interrupt(monkeypatch, capsys):
    def boom(_args):
        raise KeyboardInterrupt

    monkeypatch.setattr("ad_audit.cli.scan", boom)
    code, _, err = run(capsys, "scan", "-i", LDIF)
    assert code == 130 and "interrupted" in err


def test_module_entry(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ad-audit", "checks"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("ad_audit", run_name="__main__")
    assert exc.value.code == 0
    assert "ADA-012" in capsys.readouterr().out
