from __future__ import annotations

import json
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_metadata_for_pypi():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["name"] == "orbit-security"
    assert project["version"] == "1.2.5"
    assert project["requires-python"] == ">=3.12"
    assert (ROOT / "LICENSE").is_file()
    assert (ROOT / "README.md").is_file()
    scripts = project["scripts"]
    assert scripts["orbit-security"] == "orbit_security.cli:main"
    assert scripts["orbit-recon"] == "orbit_security.cli:main_recon"
    assert scripts["agency-sentry"] == "orbit_security.cli:main"
    urls = project["urls"]
    for key in ("Homepage", "Documentation", "Repository", "Issues", "Changelog"):
        assert urls.get(key), f"Missing project URL: {key}"

    # Core CLI dependencies stay lean; desktop/media/AI packages live in optional extras.
    core_deps = " ".join(project.get("dependencies", [])).lower()
    for heavy in ("pywin32", "edge-tts", "pillow", "numpy", "pyperclip"):
        assert heavy not in core_deps, f"Heavy optional dependency leaked into core: {heavy}"

    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == project["version"]
    assert pkg["license"] == "MIT"


def test_publish_pypi_workflow_oidc_and_verification():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "publish-pypi.yml").read_text(encoding="utf-8"))
    jobs = wf["jobs"]
    build_steps = [s.get("name", "") for s in jobs["build"]["steps"]]
    assert any("uv build" in str(s.get("run", "")) for s in jobs["build"]["steps"])
    assert "Verify wheel & sdist" in build_steps

    for job_name in ("publish-testpypi", "publish-pypi"):
        job = jobs[job_name]
        assert job["permissions"]["id-token"] == "write"
        assert any(
            str(step.get("uses", "")).startswith("pypa/gh-action-pypi-publish@")
            for step in job["steps"]
        )


def test_action_yml_marketplace_constraints():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["name"]
    assert len(action["description"]) <= 125
    assert action["branding"]["icon"] == "shield"
    assert action["branding"]["color"] == "green"
    assert action["runs"]["using"] == "composite"
    assert (ROOT / "docs" / "RELEASE_DISTRIBUTION.md").is_file()
