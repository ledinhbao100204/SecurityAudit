"""Sinh báo cáo từ RunResult: HTML (cho người đọc), CSV (cho Excel), JSON đã có sẵn."""
from __future__ import annotations

import csv
import io
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import CATEGORY_LABELS, GROUP_LABELS, CheckResult, HostResult, RunResult
from .scoring import BANDS, sort_findings

BAND_LABELS = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}
SEVERITY_LABELS = BAND_LABELS
STATUS_LABELS = {"PASS": "Đạt", "FAIL": "Không đạt", "ERROR": "Lỗi thu thập", "NOT_APPLICABLE": "Không áp dụng"}
EXPOSURE_LABELS = {"public": "Public (giả lập)", "internal": "Nội bộ", "mgmt": "Quản trị"}
PHASES = OrderedDict([
    ("critical", ("Giai đoạn 1 — Khẩn cấp", "Xử lý trong 24–72 giờ")),
    ("high", ("Giai đoạn 2 — Ưu tiên cao", "Xử lý trong 7 ngày")),
    ("medium", ("Giai đoạn 3 — Trung bình", "Xử lý trong 30 ngày")),
    ("low", ("Giai đoạn 4 — Thấp", "Đưa vào đợt bảo trì định kỳ (≤ 90 ngày)")),
])


# Báo cáo hiển thị giờ Việt Nam; dữ liệu gốc (results.json) vẫn lưu UTC.
_VN_TZ = timezone(timedelta(hours=7), "ICT")


def _fmt_time(iso: Optional[str]) -> str:
    if not iso:
        return "—"
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return dt.astimezone(_VN_TZ).strftime("%d/%m/%Y %H:%M (giờ VN)")
    except ValueError:
        return iso


def _value(v) -> str:
    if isinstance(v, bool):
        return "có" if v else "không"
    if isinstance(v, list):
        return "(trống)" if not v else "\n".join(map(str, v))
    if isinstance(v, dict):
        return "\n".join(f"{k}: {x}" for k, x in v.items()) or "(trống)"
    return "—" if v is None else str(v)


def _attack_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def roadmap(result: RunResult) -> dict[str, list[dict]]:
    """Gom phát hiện theo rule trong từng giai đoạn để một lần sửa áp cho nhiều máy."""
    phases: dict[str, list[dict]] = {b: [] for b in PHASES}
    items: dict[tuple[str, str], dict] = {}
    for host, r in sort_findings([(h, r) for h in result.hosts for r in h.findings]):
        band = r.risk.band if r.risk else "low"
        key = (band, r.rule_id)
        if key not in items:
            items[key] = {"rule_id": r.rule_id, "title": r.title, "summary": r.remediation.summary if r.remediation else "",
                          "hosts": [], "max_score": r.risk.score if r.risk else 0}
            phases[band].append(items[key])
        items[key]["hosts"].append(host.asset.id)
    for b in phases:
        phases[b].sort(key=lambda x: (-x["max_score"], x["rule_id"]))
    return phases


def render_html(result: RunResult) -> str:
    env = Environment(loader=PackageLoader("secaudit", "templates"), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(value=_value, attack_url=_attack_url, fmt_time=_fmt_time)
    ordered = sort_findings([(h, r) for h in result.hosts for r in h.findings])
    tpl = env.get_template("report.html.j2")
    return tpl.render(
        r=result, findings=ordered, top=ordered[:10], phases=roadmap(result), PHASES=PHASES, BANDS=BANDS,
        BAND_LABELS=BAND_LABELS, SEVERITY_LABELS=SEVERITY_LABELS, STATUS_LABELS=STATUS_LABELS,
        GROUP_LABELS=GROUP_LABELS, CATEGORY_LABELS=CATEGORY_LABELS, EXPOSURE_LABELS=EXPOSURE_LABELS,
        hosts_sorted=sorted(result.hosts, key=lambda h: (h.score.compliance if h.score and h.score.compliance is not None else 101)),
    )


def render_csv(result: RunResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["host", "role", "exposure", "criticality", "rule_id", "title", "category", "severity",
                "status", "risk_band", "risk_score", "likelihood", "impact", "message", "remediation", "attack", "cis"])
    for h in result.hosts:
        for r in h.results:
            w.writerow([h.asset.id, h.asset.role, h.asset.exposure, h.asset.criticality, r.rule_id, r.title,
                        r.category, r.severity, r.status,
                        r.risk.band if r.risk else "", r.risk.score if r.risk else "",
                        r.risk.likelihood if r.risk else "", r.risk.impact if r.risk else "",
                        r.message, r.remediation.summary if r.remediation else "",
                        ";".join(r.references.attack) if r.references else "",
                        r.references.cis if r.references and r.references.cis else ""])
    return buf.getvalue()


def write_reports(result: RunResult, run_dir: Path) -> dict[str, Path]:
    html = run_dir / "report.html"
    html.write_text(render_html(result), encoding="utf-8")
    csv_p = run_dir / "findings.csv"
    csv_p.write_text("﻿" + render_csv(result), encoding="utf-8")   # BOM để Excel đọc đúng tiếng Việt
    return {"html": html, "csv": csv_p, "json": run_dir / "results.json"}
