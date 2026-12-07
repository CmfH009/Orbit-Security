# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""TDD tests for NIST LEV (CSWP 41) and CISA SSVC threat triage."""

from __future__ import annotations

import pytest


def test_compute_nist_lev_multi_window_exact_formula():
    from orbit_security.threat_triage import compute_nist_lev

    # 1 - (1 - 0.2) * (1 - 0.5) = 1 - 0.4 = 0.6
    res = compute_nist_lev([0.2, 0.5])
    assert res.windows_evaluated == 2
    assert res.lev_score == pytest.approx(0.6, abs=1e-5)
    assert res.likely_exploited is True

    # Partial trailing window weight: 1 - (1 - 0.5 * 1.0) * (1 - 0.4 * 0.5) = 1 - 0.5 * 0.8 = 0.6
    weighted = compute_nist_lev([0.5, 0.4], weights=[1.0, 0.5])
    assert weighted.lev_score == pytest.approx(0.6, abs=1e-5)

    # Empty or zero EPSS -> 0.0
    zero = compute_nist_lev([])
    assert zero.lev_score == 0.0
    assert zero.likely_exploited is False


def test_estimate_lev_from_current_epss():
    from orbit_security.threat_triage import estimate_lev_from_current_epss

    # Single 30-day window equals epss directly
    assert estimate_lev_from_current_epss(0.25, days_since_published=30) == pytest.approx(0.25, abs=1e-5)
    # 60 days = 2 windows: 1 - (1 - 0.25)^2 = 0.4375
    assert estimate_lev_from_current_epss(0.25, days_since_published=60) == pytest.approx(0.4375, abs=1e-5)
    # Clamping guardrails
    assert estimate_lev_from_current_epss(0.0, days_since_published=90) == 0.0
    assert estimate_lev_from_current_epss(1.0, days_since_published=5) == 1.0


def test_evaluate_ssvc_deployer_tree_all_outcomes():
    from orbit_security.threat_triage import derive_exploitation_state, evaluate_ssvc

    # Active + Automatable + Total + High -> Act
    act = evaluate_ssvc(
        exploitation="active",
        automatable=True,
        technical_impact="total",
        mission_wellbeing="high",
    )
    assert act.decision == "Act"

    # Active + Not Automatable + Partial + Medium -> Attend
    attend = evaluate_ssvc(
        exploitation="active",
        automatable=False,
        technical_impact="partial",
        mission_wellbeing="medium",
    )
    assert attend.decision == "Attend"

    # PoC + Automatable + Total + High -> Attend
    poc_attend = evaluate_ssvc(
        exploitation="poc",
        automatable=True,
        technical_impact="total",
        mission_wellbeing="high",
    )
    assert poc_attend.decision == "Attend"

    # None + Automatable + Total + High -> Track*
    track_star = evaluate_ssvc(
        exploitation="none",
        automatable=True,
        technical_impact="total",
        mission_wellbeing="high",
    )
    assert track_star.decision == "Track*"

    # None + Not Automatable + Partial + Low -> Track
    track = evaluate_ssvc(
        exploitation="none",
        automatable=False,
        technical_impact="partial",
        mission_wellbeing="low",
    )
    assert track.decision == "Track"

    # Multi-catalog exploitation derivation (CISA KEV, VulnCheck KEV, ENISA EUVD, EPSS, LEV)
    assert derive_exploitation_state(in_cisa_kev=True) == "active"
    assert derive_exploitation_state(in_vulncheck_kev=True) == "active"
    assert derive_exploitation_state(in_euvd_exploited=True) == "active"
    assert derive_exploitation_state(lev_score=0.75) == "active"
    assert derive_exploitation_state(epss_score=0.18) == "poc"
    assert derive_exploitation_state(epss_score=0.01, lev_score=0.02) == "none"


def test_epss_kev_fusion_attaches_nist_lev_and_ssvc(tmp_path):
    from orbit_security.cisa_kev import CisaKevCatalog
    from orbit_security.epss import EpssCorrelator

    kev = CisaKevCatalog()
    epss = EpssCorrelator()

    fused = epss.correlate_with_cisa_kev(
        ["CVE-2021-41773", "CVE-2099-00001"],
        cisa_kev_catalog=kev,
        domain="agency-client.com",
    )
    by_id = {row["cve_id"]: row for row in fused}

    # Known exploited Apache RCE with high EPSS -> Act
    rce = by_id["CVE-2021-41773"]
    assert rce["in_cisa_kev"] is True
    assert rce["ssvc_exploitation"] == "active"
    assert rce["ssvc_decision"] == "Act"
    assert rce["nist_lev"] >= rce["epss_score"]

    # Unknown low-signal CVE -> Track
    low = by_id["CVE-2099-00001"]
    assert low["in_cisa_kev"] is False
    assert low["ssvc_exploitation"] == "none"
    assert low["ssvc_decision"] == "Track"
    assert low["nist_lev"] == 0.0


def test_compact_radar_dataset_includes_nist_lev_and_ssvc(tmp_path):
    from orbit_security.tools.compact_radar_feed import compact_radar_dataset

    sample_kev_id = "CVE-" + "2024-21887"
    kev_data = {
        "catalogVersion": "2026.12",
        "vulnerabilities": [
            {
                "cveID": sample_kev_id,
                "vendorProject": "Ivanti",
                "product": "Connect Secure",
                "vulnerabilityName": "Ivanti Command Injection",
                "dateAdded": "2024-01-10",
                "shortDescription": "Command injection vulnerability.",
                "requiredAction": "Apply vendor patch.",
                "dueDate": "2024-01-31",
            }
        ],
    }
    epss_data = {
        sample_kev_id: {"epss": 0.94, "percentile": 0.99, "date": "2026-12-07"},
        "CVE-2026-99001": {"epss": 0.72, "percentile": 0.98, "date": "2026-12-07"},
    }
    payload = compact_radar_dataset(
        cisa_kev_data=kev_data,
        epss_data=epss_data,
        output_path=tmp_path / "radar.json",
        sync_to_landing=False,
    )
    by_cve = {v["cve"]: v for v in payload["vulnerabilities"]}
    assert by_cve[sample_kev_id]["ssvc_decision"] == "Act"
    assert by_cve[sample_kev_id]["ssvc_exploitation"] == "active"
    assert by_cve[sample_kev_id]["nist_lev"] >= 0.94

    assert by_cve["CVE-2026-99001"]["ssvc_exploitation"] == "active"
    assert by_cve["CVE-2026-99001"]["ssvc_decision"] in ("Act", "Attend")
    assert by_cve["CVE-2026-99001"]["nist_lev"] >= 0.72


def test_cli_triage_command_outputs_json(capsys):
    import json
    from orbit_security.cli import build_parser
    from orbit_security.cli_handlers.commands import handle_triage

    sample_kev_id = "CVE-" + "2024-21887"
    parser = build_parser()
    args = parser.parse_args(["triage", sample_kev_id, "--offline", "--json"])
    rc = handle_triage(args)
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["cve_id"] == sample_kev_id
    assert captured["in_cisa_kev"] is True
    assert captured["ssvc_exploitation"] == "active"
    assert captured["ssvc_decision"] == "Act"
    assert captured["nist_lev"] >= captured["epss_score"]
    assert "cisa_kev" in captured["sources_matched"]


def test_pr_kev_gate_ignores_removed_lines_in_unified_diff():
    from orbit_security.github_sentinel import GitHubPRAuditor

    kev_id = "CVE-" + "2024-21887"
    removing_diff = (
        "diff --git a/foo.py b/foo.py\n"
        "--- a/foo.py\n"
        "+++ b/foo.py\n"
        "@@ -1,2 +1,2 @@\n"
        f"-old = '{kev_id}'\n"
        "+new = 'CVE-2026-00001'\n"
    )
    adding_diff = (
        "diff --git a/foo.py b/foo.py\n"
        "--- a/foo.py\n"
        "+++ b/foo.py\n"
        "@@ -1,1 +1,2 @@\n"
        f"+bad = '{kev_id}'\n"
    )
    auditor = GitHubPRAuditor()
    assert auditor.audit_pr_against_cisa_kev(removing_diff)["passed"] is True
    assert auditor.audit_pr_against_cisa_kev(adding_diff)["passed"] is False
