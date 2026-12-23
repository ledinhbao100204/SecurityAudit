"""So sánh hai lần chạy agent trên cùng dữ liệu kỹ thuật nhưng khác ngữ cảnh (kịch bản A và B).

Câu hỏi cần trả lời: khi chỉ ngữ cảnh thay đổi (vai trò tài sản, luồng mạng), agent có đổi mức rủi ro
đúng hướng không, và có làm được điều mà tầng 1 (công thức cố định) không làm được không.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import yaml

from ..evaluate import _kendall_tau
from ..models import RunResult


def _load(agent_dir: Path) -> tuple[dict[str, Any], dict[str, int]]:
    a = json.loads((agent_dir / "assessment.json").read_text(encoding="utf-8"))
    run = RunResult.model_validate_json((agent_dir.parent.parent / "results.json").read_text(encoding="utf-8"))
    tier1 = {f"{h.asset.id}:{r.rule_id}": r.risk.score for h in run.hosts for r in h.findings if r.risk}
    return a, tier1


def _scores(a: dict[str, Any]) -> dict[str, int]:
    return {it["finding_id"]: it["likelihood"] * it["impact"]
            for h in a.get("hosts", {}).values() for it in h.get("findings", [])}


def _direction(before: Optional[int], after: Optional[int]) -> Optional[str]:
    if before is None or after is None:
        return None
    return "up" if after > before else "down" if after < before else "same"


def compare(dir_a: Path, dir_b: Path, expect_path: Optional[Path]) -> dict[str, Any]:
    a, t1a = _load(dir_a)
    b, t1b = _load(dir_b)
    sa, sb = _scores(a), _scores(b)
    expected = []
    if expect_path and expect_path.exists():
        expected = (yaml.safe_load(expect_path.read_text(encoding="utf-8")) or {}).get("shifts", [])
    rows = []
    for e in expected:
        fid = e["finding"]
        ad, td = _direction(sa.get(fid), sb.get(fid)), _direction(t1a.get(fid), t1b.get(fid))
        rows.append({"finding": fid, "expect": e["expect"], "why": e.get("why"),
                     "tier1_changes": e.get("tier1_changes"),
                     "tier1": [t1a.get(fid), t1b.get(fid)], "tier1_dir": td, "tier1_ok": td == e["expect"],
                     "agent": [sa.get(fid), sb.get(fid)], "agent_dir": ad, "agent_ok": ad == e["expect"]})
    pa, pb = a.get("top_priorities", []), b.get("top_priorities", [])
    common = [x for x in pa if x in set(pb)]
    rank_t1 = lambda t: sorted(t, key=lambda k: -t[k])                                    # noqa: E731
    t1_common = [x for x in rank_t1(t1a) if x in t1b]
    out = {
        "a": {"dir": str(dir_a), "model": a.get("model"), "chains": [c.get("name") for c in a.get("chains", [])]},
        "b": {"dir": str(dir_b), "model": b.get("model"), "chains": [c.get("name") for c in b.get("chains", [])]},
        "shifts": rows,
        "agent_shift_accuracy": round(sum(r["agent_ok"] for r in rows) / len(rows), 3) if rows else None,
        "tier1_shift_accuracy": round(sum(r["tier1_ok"] for r in rows) / len(rows), 3) if rows else None,
        "network_only": {   # các thay đổi chỉ nằm ở network_policy: tầng 1 không thể thấy
            "n": sum(1 for r in rows if r["tier1_changes"] is False),
            "agent_ok": sum(1 for r in rows if r["tier1_changes"] is False and r["agent_ok"]),
            "tier1_ok": sum(1 for r in rows if r["tier1_changes"] is False and r["tier1_ok"]),
        },
        # tau gần 1 = thứ tự gần như giữ nguyên giữa A và B; càng thấp = càng sắp xếp lại theo ngữ cảnh
        "agent_priority_tau_a_vs_b": _kendall_tau([x for x in pb if x in set(common)], common) if common else None,
        "tier1_priority_tau_a_vs_b": _kendall_tau([x for x in rank_t1(t1b) if x in set(t1_common)], t1_common)
        if t1_common else None,
        "top5": {"a": pa[:5], "b": pb[:5]},
    }
    return out


def to_markdown(c: dict[str, Any]) -> str:
    L = ["# So sánh kịch bản A và B (cùng dữ liệu, khác ngữ cảnh)", "",
         f"- A: `{c['a']['dir']}` ({c['a']['model']})", f"- B: `{c['b']['dir']}` ({c['b']['model']})", "",
         "| Phát hiện | Kỳ vọng | Tầng 1 A→B | Agent A→B | Agent đúng? | Lý do kỳ vọng |", "|---|---|---|---|---|---|"]
    arrow = {"up": "▲", "down": "▼", "same": "=", None: "?"}
    for r in c["shifts"]:
        L.append(f"| `{r['finding']}` | {arrow[r['expect']]} | {r['tier1'][0]}→{r['tier1'][1]} {arrow[r['tier1_dir']]} | "
                 f"{r['agent'][0]}→{r['agent'][1]} {arrow[r['agent_dir']]} | {'✓' if r['agent_ok'] else '✗'} | {r['why']} |")
    n = c["network_only"]
    L += ["", f"- Agent đổi đúng hướng: **{c['agent_shift_accuracy']:.0%}**; tầng 1: {c['tier1_shift_accuracy']:.0%}"
          if c["agent_shift_accuracy"] is not None else "",
          f"- Thay đổi chỉ nằm ở luồng mạng (tầng 1 không đọc network_policy): agent đúng {n['agent_ok']}/{n['n']}, "
          f"tầng 1 đúng {n['tier1_ok']}/{n['n']}",
          f"- Kendall tau thứ tự ưu tiên giữa A và B: agent {c['agent_priority_tau_a_vs_b']}, "
          f"tầng 1 {c['tier1_priority_tau_a_vs_b']} (càng thấp = càng sắp xếp lại theo ngữ cảnh)",
          f"- Top 5 ở A: {', '.join(c['top5']['a'])}", f"- Top 5 ở B: {', '.join(c['top5']['b'])}",
          f"- Chuỗi ở A: {'; '.join(c['a']['chains'])}", f"- Chuỗi ở B: {'; '.join(c['b']['chains'])}"]
    return "\n".join(L) + "\n"
