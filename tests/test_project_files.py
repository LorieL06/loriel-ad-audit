import pytest

from helpers import ROOT


def test_ci_workflow_parses():
    yaml = pytest.importorskip("yaml")
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["test"]
    assert job["strategy"]["matrix"]["python-version"] == ["3.11", "3.12", "3.13"]
    uses = [step.get("uses") for step in job["steps"] if "uses" in step]
    assert uses == ["actions/checkout@v5", "actions/setup-python@v6"]


def test_dockerfile_runs_as_non_root():
    lines = (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("FROM python:") and lines[0].endswith("-slim")
    assert "USER auditor" in lines
