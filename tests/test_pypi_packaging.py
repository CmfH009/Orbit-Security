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
    assert project["version"] == "1.3.1"
    assert project["requires-python"] == ">=3.12"
    assert (ROOT / "LICENSE").is_file()
    assert (ROOT / "LICENSE-COMMERCIAL.md").is_file()
    assert (ROOT / "NOTICE").is_file()
    assert (ROOT / "README.md").is_file()
    assert project["license"] == "AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial"
    assert {"LICENSE", "LICENSE-COMMERCIAL.md", "NOTICE"}.issubset(set(project.get("license-files", [])))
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
    assert pkg["license"] == "AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial"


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


def test_src_package_excludes_retired_ops_and_cli_commands():
    """Slice 3.1 invariant: PyPI package tree contains zero retired ops/social/briefing modules or CLI commands."""
    src_pkg = ROOT / "src" / "orbit_security"
    assert not (src_pkg / "briefing").exists(), "briefing/ must live in ops/, not src/orbit_security/"

    banned_modules = {
        "social_daemon.py",
        "social_swarm.py",
        "social_state.py",
        "social_lead_enricher.py",
        "desktop_x_bridge.py",
        "voice_model.py",
        "video_generator.py",
        "media_generator.py",
        "hypernote_briefing.py",
        "growth_swarm.py",
        "marketing_strategy.py",
        "content_queue.py",
        "creative_engine.py",
        "draft_manager.py",
        "flywheel_optimizer.py",
        "relevance_engine.py",
        "feed_harvester.py",
    }
    present = {p.name for p in src_pkg.glob("*.py")}
    leaked = sorted(present & banned_modules)
    assert not leaked, f"Retired modules leaked into src/orbit_security: {leaked}"

    cli_source = (src_pkg / "cli.py").read_text(encoding="utf-8")
    for retired_cmd in ('add_parser("social"', 'add_parser("drafts"', 'add_parser(\n        "disclose"'):
        assert retired_cmd not in cli_source, f"Retired CLI subcommand found in cli.py: {retired_cmd}"
    for active_cmd in ('add_parser("scan"', 'add_parser("remediate"', 'add_parser(\n        "pr-gate"'):
        assert active_cmd in cli_source, f"Core CLI subcommand missing from cli.py: {active_cmd}"
