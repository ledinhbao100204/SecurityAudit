"""Chấm điểm tuân thủ và rủi ro.

Rủi ro mỗi phát hiện = Khả năng xảy ra (L) × Mức ảnh hưởng (I), ma trận 5×5:

    L = likelihood_rule (1..3) + exposure_tài_sản (1..3) - 1                 -> 1..5
    I = 1 + floor((impact_rule (1..4) + criticality_tài_sản (1..4) - 2) × 2/3) -> 1..5
    Điểm = L × I (1..25)
    Mức:  critical ≥ 15 | high 10–14 | medium 5–9 | low 1–4

Như vậy cùng một lỗi cấu hình sẽ có mức rủi ro khác nhau tuỳ tài sản: lỗi trên máy
giả lập public tăng khả năng, lỗi trên máy chứa dữ liệu quan trọng tăng ảnh hưởng.

Điểm tuân thủ của host = tổng trọng số rule ĐẠT / tổng trọng số rule được đánh giá
(PASS + FAIL), trọng số theo severity: low 1, medium 2, high 4, critical 8.
Điểm CIS (Wazuh SCA) có thêm bản có trọng số theo cùng thang, mức độ lấy từ danh mục 703 luật
(wazuh.enrich_cis), để hai loại điểm nhất quán.
Rule ERROR không tính vào điểm mà làm giảm "độ phủ" (coverage) để không che giấu
việc thiếu dữ liệu.
"""
from __future__ import annotations

from collections import Counter
from typing import Optional

from .models import (GROUP_LABELS, SEVERITY_ORDER, Asset, CheckResult, FleetSummary, HostResult,
                     HostScore, Inventory, Risk, Rule)

SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 4, "critical": 8}
BANDS = ("critical", "high", "medium", "low")

SCORING_METHOD = {
    "risk": "L = likelihood + exposure - 1; I = 1 + floor((impact + criticality - 2) * 2/3); score = L*I",
    "bands": {"critical": ">=15", "high": "10-14", "medium": "5-9", "low": "1-4"},
    "compliance_weights": SEVERITY_WEIGHT,
}


def band_for(score: int) -> str:
    if score >= 15:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def compute_risk(rule: Rule, asset: Asset, inv: Inventory) -> Risk:
    exposure = inv.scales["exposure"].get(asset.exposure, 1)
    criticality = inv.scales["criticality"].get(asset.criticality, 2)
    L = max(1, min(5, rule.likelihood + exposure - 1))
    I = max(1, min(5, 1 + ((rule.impact_value + criticality - 2) * 2) // 3))
    score = L * I
    return Risk(likelihood=L, impact=I, score=score, band=band_for(score))


def host_score(results: list[CheckResult]) -> HostScore:
    status = Counter(r.status for r in results)
    evaluated = [r for r in results if r.status in ("PASS", "FAIL")]
    applicable = [r for r in results if r.status != "NOT_APPLICABLE"]
    total_w = sum(SEVERITY_WEIGHT[r.severity] for r in evaluated)
    pass_w = sum(SEVERITY_WEIGHT[r.severity] for r in evaluated if r.status == "PASS")
    bands = Counter(r.risk.band for r in results if r.status == "FAIL" and r.risk)
    max_risk = max((r.risk.score for r in results if r.status == "FAIL" and r.risk), default=None)
    return HostScore(
        compliance=round(100 * pass_w / total_w, 1) if total_w else None,
        pass_rate=round(100 * status["PASS"] / len(evaluated), 1) if evaluated else None,
        coverage=round(100 * len(evaluated) / len(applicable), 1) if applicable else 100.0,
        status_counts={s: status.get(s, 0) for s in ("PASS", "FAIL", "ERROR", "NOT_APPLICABLE")},
        band_counts={b: bands.get(b, 0) for b in BANDS},
        max_risk=max_risk,
    )


def sort_findings(findings: list[tuple[HostResult, CheckResult]]) -> list[tuple[HostResult, CheckResult]]:
    """Thứ tự ưu tiên: điểm rủi ro ↓, severity ↓, mức quan trọng tài sản ↓, mã rule."""
    return sorted(findings, key=lambda hr: (
        -(hr[1].risk.score if hr[1].risk else 0),
        -SEVERITY_ORDER[hr[1].severity],
        -SEVERITY_ORDER[hr[0].asset.criticality],
        hr[1].rule_id, hr[0].asset.id,
    ))


def fleet_summary(hosts: list[HostResult], inv: Inventory) -> FleetSummary:
    assessed = [h for h in hosts if h.score and h.score.compliance is not None]
    # Điểm toàn hệ thống: trung bình có trọng số theo mức quan trọng của tài sản
    w = {h.asset.id: SEVERITY_ORDER[h.asset.criticality] for h in assessed}
    total = sum(w.values())
    compliance: Optional[float] = (
        round(sum(h.score.compliance * w[h.asset.id] for h in assessed) / total, 1) if total else None
    )
    bands = Counter(r.risk.band for h in hosts for r in h.findings if r.risk)
    matrix: dict[str, dict[str, Optional[float]]] = {}
    for g in GROUP_LABELS:
        row: dict[str, Optional[float]] = {}
        for h in hosts:
            ev = [r for r in h.results if r.group == g and r.status in ("PASS", "FAIL")]
            row[h.asset.id] = round(100 * sum(r.status == "PASS" for r in ev) / len(ev)) if ev else None
        matrix[g] = row
    return FleetSummary(
        compliance=compliance,
        hosts_total=len(hosts),
        hosts_assessed=len(assessed),
        findings_total=sum(len(h.findings) for h in hosts),
        band_counts={b: bands.get(b, 0) for b in BANDS},
        group_matrix=matrix,
    )
