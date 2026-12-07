"""Báo cáo tổng hợp: một trang gộp kết quả tầng 1 (rule, điểm tuân thủ, bằng chứng, lệnh khắc phục)
với phân tích của AI agent (rủi ro theo ngữ cảnh, chuỗi tấn công, lộ trình, tuân thủ).

Sinh từ dữ liệu đã lưu (results.json + assessment.json + transcript.jsonl), nên có thể dựng lại bất kỳ lúc nào
mà không gọi lại LLM.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, PackageLoader, select_autoescape

from ..models import CATEGORY_LABELS, GROUP_LABELS, RunResult
from ..report import (BAND_LABELS, EXPOSURE_LABELS, SEVERITY_LABELS, STATUS_LABELS, _attack_url, _fmt_time,
                      _value)
from ..scoring import BANDS
from .report import _timeline
from .tools import PHASES, AgentContext
from .verifier import clean_text_fields

ADJ_LABELS = {"raise": "▲ nâng", "lower": "▼ hạ", "keep": "giữ"}
AGREE_LABELS = {"confirmed": "Nguồn độc lập xác nhận", "single_source": "Chỉ rule phát hiện",
                "conflict": "Mâu thuẫn giữa các nguồn"}
RELEVANCE_LABELS = {"high": "liên quan cao", "medium": "trung bình", "low": "thấp", "none": "không liên quan"}


def _band(score: int) -> str:
    return "critical" if score >= 15 else "high" if score >= 10 else "medium" if score >= 5 else "low"


def full_report_data(result: RunResult, assessment: dict[str, Any], ctx: AgentContext) -> dict[str, Any]:
    """Gom dữ liệu hai tầng theo từng phát hiện và từng máy (tách khỏi template để kiểm thử được)."""
    items = {it["finding_id"]: it for h in assessment.get("hosts", {}).values() for it in h.get("findings", [])}
    rank = {fid: i + 1 for i, fid in enumerate(assessment.get("top_priorities", []))}

    def agent_score(fid: str) -> Optional[int]:
        it = items.get(fid)
        return it["likelihood"] * it["impact"] if it else None

    hosts = []
    for h in result.hosts:
        rows = []
        for r in h.findings:
            fid = f"{h.asset.id}:{r.rule_id}"
            rows.append({"fid": fid, "r": r, "a": items.get(fid), "score": agent_score(fid), "rank": rank.get(fid)})
        rows.sort(key=lambda x: (-(x["score"] if x["score"] is not None else x["r"].risk.score if x["r"].risk else 0),
                                 x["rank"] or 999, x["r"].rule_id))
        ah = assessment.get("hosts", {}).get(h.asset.id, {})
        agent_max = max((x["score"] for x in rows if x["score"] is not None), default=None)
        hosts.append({"h": h, "rows": rows, "other": ah.get("other_source_issues") or [], "agent_max": agent_max,
                      "asset": ctx.assets.get(h.asset.id, {})})
    hosts.sort(key=lambda x: (-(x["agent_max"] or (x["h"].score.max_risk if x["h"].score else 0) or 0), x["h"].asset.id))

    t1_bands = Counter(r.risk.band for h in result.hosts for r in h.findings if r.risk)
    ag_bands = Counter(it["band"] for it in items.values())
    adjust = Counter(it.get("adjustment", "keep") for it in items.values())
    agree = Counter(it.get("source_agreement", "single_source") for it in items.values())
    n = max(1, sum(t1_bands.values()), sum(ag_bands.values()))
    compare = [{"label": "Tầng 1 (công thức cố định)", "counts": t1_bands},
               {"label": "AI agent (theo ngữ cảnh)", "counts": ag_bands}]
    for c in compare:
        c["parts"] = [{"band": b, "n": c["counts"].get(b, 0), "pct": 100 * c["counts"].get(b, 0) / n} for b in BANDS]
        c["total"] = sum(c["counts"].values())
    top_item = max(items.values(), key=lambda it: it["likelihood"] * it["impact"], default=None)
    tier1 = {f"{h.asset.id}:{r.rule_id}": r for h in result.hosts for r in h.findings}
    return {"agent_items": items, "rank": rank, "tier1": tier1, "hosts": hosts, "compare": compare, "adjust": adjust, "agree": agree,
            "top_item": top_item}


def render_full_html(result: RunResult, assessment: dict[str, Any], ctx: AgentContext, transcript: Path,
                     evaluation: Optional[dict[str, Any]] = None) -> str:
    env = Environment(loader=PackageLoader("secaudit", "templates"), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(attack_url=_attack_url, fmt_time=_fmt_time, value=_value)
    assessment = json.loads(json.dumps(assessment))
    clean_text_fields(assessment)
    d = full_report_data(result, assessment, ctx)
    return env.get_template("full.html.j2").render(
        r=result, a=assessment, d=d, ext={k: v["item"] for k, v in ctx.ext_findings.items()}, ev=evaluation,
        PHASES=PHASES, CONTROLS=ctx.compliance_controls, timeline=_timeline(transcript), BANDS=BANDS,
        BAND_LABELS=BAND_LABELS, SEVERITY_LABELS=SEVERITY_LABELS, STATUS_LABELS=STATUS_LABELS,
        EXPOSURE_LABELS=EXPOSURE_LABELS, GROUP_LABELS=GROUP_LABELS, CATEGORY_LABELS=CATEGORY_LABELS,
        ADJ_LABELS=ADJ_LABELS, AGREE_LABELS=AGREE_LABELS, RELEVANCE_LABELS=RELEVANCE_LABELS, band_of=_band)
