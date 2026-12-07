"""Sinh trang HTML trình bày kết quả agent (agent.html) từ assessment.json + transcript."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, PackageLoader, select_autoescape

from ..report import BAND_LABELS, _attack_url
from .tools import PHASES, AgentContext
from .verifier import clean_text_fields


def _timeline(transcript: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not transcript.exists():
        return out
    for line in transcript.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if e["kind"] == "assistant":
            calls = []
            for c in e.get("tool_calls", []):
                inp = c.get("input") or {}
                if c["name"].startswith("submit_"):
                    brief = f"host={inp.get('host')}, {len(inp.get('findings', []))} phát hiện" if "host" in inp \
                        else f"{len(inp.get('chains', []))} chuỗi, {len(inp.get('top_priorities', []))} mục ưu tiên"
                else:
                    brief = ", ".join(f"{k}={v}" for k, v in inp.items())
                calls.append(f"{c['name']}({brief})")
            out.append({"step": e["step"], "text": e.get("text", ""), "thinking": e.get("thinking", ""),
                        "calls": calls, "error": None})
        elif e["kind"] == "tool_result" and e.get("is_error") and out:
            errs = (e.get("output") or {}).get("errors") or [(e.get("output") or {}).get("error")]
            out[-1]["error"] = f"{len(errs)} lỗi, ví dụ: {errs[0]}"
    return out


def render_agent_html(assessment: dict[str, Any], ctx: AgentContext, transcript: Path,
                      evaluation: Optional[dict[str, Any]] = None) -> str:
    env = Environment(loader=PackageLoader("secaudit", "templates"), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(attack_url=_attack_url)
    assessment = json.loads(json.dumps(assessment))
    clean_text_fields(assessment)          # cả với kết quả cũ đã lưu trước khi có bước làm sạch
    items = {it["finding_id"]: it for h in assessment.get("hosts", {}).values() for it in h.get("findings", [])}
    tier1 = {fid: f["res"] for fid, f in ctx.findings.items()}
    return env.get_template("agent.html.j2").render(
        a=assessment, items=items, tier1=tier1, ext={k: v["item"] for k, v in ctx.ext_findings.items()},
        assets=ctx.assets, ev=evaluation, PHASES=PHASES, CONTROLS=ctx.compliance_controls,
        timeline=_timeline(transcript), BAND_LABELS=BAND_LABELS)
