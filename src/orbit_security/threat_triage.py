# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""NIST LEV (CSWP 41) & CISA SSVC threat triage engine.

Complements CISA KEV + FIRST EPSS with:
- NIST Likely Exploited Vulnerabilities (LEV): cumulative historical exploitation
  probability across 30-day EPSS windows.
- CISA Stakeholder-Specific Vulnerability Categorization (SSVC): deterministic
  deployer decision tree (Act, Attend, Track*, Track) supporting multi-catalog
  exploitation signals (CISA KEV, VulnCheck KEV, ENISA EUVD, EPSS, and LEV).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Literal, Optional, Sequence

ExploitationState = Literal["active", "poc", "none"]
TechnicalImpact = Literal["total", "partial"]
MissionWellbeing = Literal["high", "medium", "low"]
SsvcOutcome = Literal["Act", "Attend", "Track*", "Track"]


@dataclass(frozen=True)
class LevAssessment:
    """Result of a NIST CSWP 41 Likely Exploited Vulnerability calculation."""

    lev_score: float
    windows_evaluated: int
    likely_exploited: bool
    threshold: float = 0.50


@dataclass(frozen=True)
class SsvcDecision:
    """Result of a CISA SSVC deployer triage evaluation."""

    decision: SsvcOutcome
    exploitation: ExploitationState
    automatable: bool
    technical_impact: TechnicalImpact
    mission_wellbeing: MissionWellbeing
    rationale: str


def _clamp_prob(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def compute_nist_lev(
    epss_windows: Sequence[float],
    *,
    weights: Optional[Sequence[float]] = None,
    threshold: float = 0.50,
) -> LevAssessment:
    """Compute NIST CSWP 41 LEV = 1 - prod(1 - epss_i * weight_i)."""
    if not epss_windows:
        return LevAssessment(lev_score=0.0, windows_evaluated=0, likely_exploited=False, threshold=threshold)

    if weights is not None and len(weights) != len(epss_windows):
        raise ValueError("weights length must match epss_windows length")

    not_exploited_prob = 1.0
    for idx, raw_epss in enumerate(epss_windows):
        epss = _clamp_prob(raw_epss)
        weight = _clamp_prob(weights[idx]) if weights is not None else 1.0
        not_exploited_prob *= 1.0 - (epss * weight)

    lev = round(_clamp_prob(1.0 - not_exploited_prob), 6)
    return LevAssessment(
        lev_score=lev,
        windows_evaluated=len(epss_windows),
        likely_exploited=lev >= threshold,
        threshold=threshold,
    )


def estimate_lev_from_current_epss(
    epss_score: float,
    *,
    days_since_published: int = 30,
) -> float:
    """Estimate cumulative LEV when only a single current EPSS score is available."""
    epss = _clamp_prob(epss_score)
    if epss <= 0.0:
        return 0.0
    if epss >= 1.0:
        return 1.0
    windows = max(1.0 / 30.0, float(days_since_published) / 30.0)
    return round(_clamp_prob(1.0 - ((1.0 - epss) ** windows)), 6)


def derive_exploitation_state(
    *,
    in_cisa_kev: bool = False,
    in_vulncheck_kev: bool = False,
    in_euvd_exploited: bool = False,
    epss_score: float = 0.0,
    lev_score: float = 0.0,
    active_epss_threshold: float = 0.50,
    active_lev_threshold: float = 0.70,
    poc_epss_threshold: float = 0.10,
    poc_lev_threshold: float = 0.25,
) -> ExploitationState:
    """Derive CISA SSVC exploitation state from multi-catalog intelligence signals."""
    epss = _clamp_prob(epss_score)
    lev = _clamp_prob(lev_score)
    if (
        in_cisa_kev
        or in_vulncheck_kev
        or in_euvd_exploited
        or epss >= active_epss_threshold
        or lev >= active_lev_threshold
    ):
        return "active"
    if epss >= poc_epss_threshold or lev >= poc_lev_threshold:
        return "poc"
    return "none"


def evaluate_ssvc(
    *,
    exploitation: ExploitationState,
    automatable: bool,
    technical_impact: TechnicalImpact = "partial",
    mission_wellbeing: MissionWellbeing = "medium",
) -> SsvcDecision:
    """Evaluate the CISA SSVC deployer decision tree (Act / Attend / Track* / Track)."""
    if exploitation == "active":
        if automatable and technical_impact == "total":
            decision: SsvcOutcome = "Act"
        elif automatable and mission_wellbeing == "high":
            decision = "Act"
        elif technical_impact == "total" and mission_wellbeing == "high":
            decision = "Act"
        elif automatable or technical_impact == "total" or mission_wellbeing in ("high", "medium"):
            decision = "Attend"
        else:
            decision = "Track*"
    elif exploitation == "poc":
        if automatable and technical_impact == "total" and mission_wellbeing == "high":
            decision = "Attend"
        elif automatable and mission_wellbeing == "high":
            decision = "Attend"
        elif technical_impact == "total" and mission_wellbeing == "high":
            decision = "Track*"
        elif automatable and technical_impact == "total":
            decision = "Track*"
        else:
            decision = "Track"
    else:  # exploitation == "none"
        if automatable and technical_impact == "total" and mission_wellbeing == "high":
            decision = "Track*"
        else:
            decision = "Track"

    rationale = (
        f"SSVC={decision} (exploitation={exploitation}, automatable={'yes' if automatable else 'no'}, "
        f"impact={technical_impact}, mission={mission_wellbeing})"
    )
    return SsvcDecision(
        decision=decision,
        exploitation=exploitation,
        automatable=automatable,
        technical_impact=technical_impact,
        mission_wellbeing=mission_wellbeing,
        rationale=rationale,
    )


def triage_cve(
    *,
    in_cisa_kev: bool = False,
    in_vulncheck_kev: bool = False,
    in_euvd_exploited: bool = False,
    epss_score: float = 0.0,
    epss_history: Optional[Iterable[float]] = None,
    days_since_published: int = 30,
    automatable: bool = True,
    technical_impact: TechnicalImpact = "total",
    mission_wellbeing: MissionWellbeing = "high",
) -> tuple[LevAssessment, SsvcDecision]:
    """Compute both NIST LEV and CISA SSVC triage in one call."""
    if epss_history is not None:
        lev = compute_nist_lev(list(epss_history))
    else:
        est = estimate_lev_from_current_epss(epss_score, days_since_published=days_since_published)
        lev = LevAssessment(
            lev_score=est,
            windows_evaluated=1 if epss_score > 0.0 else 0,
            likely_exploited=est >= 0.50,
        )

    exploitation = derive_exploitation_state(
        in_cisa_kev=in_cisa_kev,
        in_vulncheck_kev=in_vulncheck_kev,
        in_euvd_exploited=in_euvd_exploited,
        epss_score=epss_score,
        lev_score=lev.lev_score,
    )
    ssvc = evaluate_ssvc(
        exploitation=exploitation,
        automatable=automatable,
        technical_impact=technical_impact,
        mission_wellbeing=mission_wellbeing,
    )
    return lev, ssvc
