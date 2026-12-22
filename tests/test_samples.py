import pytest

from ad_audit.checks import REGISTRY, Context, run_checks
from ad_audit.loaders import load_paths

from helpers import AS_OF, SAMPLES

SOURCES = [
    SAMPLES / "corp-example.ldif",
    SAMPLES / "corp-example.json",
    SAMPLES / "powershell",
]


def findings(path):
    return run_checks(Context(load_paths([path]), AS_OF))


def signature(items):
    return [(f.check_id, f.principal.label, f.severity, f.detail) for f in items]


@pytest.fixture(scope="module")
def ldif_findings():
    return findings(SOURCES[0])


def test_every_check_fires(ldif_findings):
    assert {f.check_id for f in ldif_findings} == set(REGISTRY)


@pytest.mark.parametrize("path", SOURCES[1:], ids=["native-json", "powershell"])
def test_formats_agree(path, ldif_findings):
    assert signature(findings(path)) == signature(ldif_findings)


def test_clean_accounts_stay_clean(ldif_findings):
    flagged = {f.principal.label for f in ldif_findings if f.check_id != "ADA-008"}
    for clean in ["ayse.yilmaz", "mehmet.demir", "elif.celik", "can.ozturk", "deniz.yurt", "adm.zkaya"]:
        assert clean not in flagged
    for computer in ["DC01$", "DC02$", "SQL01$", "WS-0142$"]:
        assert computer not in flagged


def test_sample_highlights(ldif_findings):
    by_key = {(f.check_id, f.principal.label): f for f in ldif_findings}
    assert by_key[("ADA-001", "svc.backup")].severity.name == "CRITICAL"
    assert by_key[("ADA-011", "svc.web")].severity.name == "CRITICAL"
    assert "Tier0-Ops > IT-Tier0" in by_key[("ADA-008", "ops.bsen")].detail
    assert ("ADA-015", "PRN-OLD$") not in by_key


def test_whole_folder_merges(ldif_findings):
    directory = load_paths([SAMPLES])
    assert directory.stats()["users"] == 23
    assert signature(run_checks(Context(directory, AS_OF))) == signature(ldif_findings)
