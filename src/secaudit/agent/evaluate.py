"""Đánh giá kết quả agent so với đáp án của lab (cùng bộ chỉ số với tầng 1 để so sánh).

  - ATT&CK: Jaccard giữa kỹ thuật agent gắn cho mỗi lỗi cài sẵn và kỹ thuật kỳ vọng.
  - Ưu tiên: Kendall tau giữa top_priorities của agent và expected_priority.
  - Chuỗi tấn công: mỗi chuỗi kỳ vọng được coi là tìm ra nếu một chuỗi của agent đi qua đúng
    máy đầu và máy cuối theo thứ tự, và chứa ≥ 50% số lỗi kỳ vọng của chuỗi đó.
"""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Optional

import yaml

from ..evaluate import _kendall_tau


def _gt_map(ground_truth: Path) -> dict[str, dict[str, Any]]:
    out = {}
    with ground_truth.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["expected_status"] == "FAIL":
                out[row["case_id"]] = {"fid": f"{row['host']}:{row['rule_id']}", "host": row["host"],
                                       "attack": [t for t in (row.get("attack_techniques") or "").split(";") if t]}
    return out


def evaluate_agent(assessment: dict[str, Any], ground_truth: Path, chains_path: Optional[Path]) -> dict[str, Any]:
    gt = _gt_map(ground_truth)
    by_fid = {it["finding_id"]: it for h in assessment.get("hosts", {}).values() for it in h.get("findings", [])}
    jacc, rows = [], []
    for cid, g in gt.items():
        it = by_fid.get(g["fid"])
        a = set(it.get("attack_techniques", [])) if it else set()
        e = set(g["attack"])
        j = len(a & e) / len(a | e) if (a | e) else None
        if j is not None and it:
            jacc.append(j)
        rows.append({"case": cid, "finding": g["fid"], "assessed": bool(it),
                     "agent_attack": sorted(a), "expected_attack": sorted(e),
                     "jaccard": round(j, 2) if j is not None else None,
                     "agent_band": it.get("band") if it else None, "adjustment": it.get("adjustment") if it else None})
    coverage = sum(r["assessed"] for r in rows) / len(rows) if rows else None

    out: dict[str, Any] = {
        "assessed_ground_truth": round(coverage, 3) if coverage is not None else None,
        "attack_mean_jaccard": round(sum(jacc) / len(jacc), 3) if jacc else None,
        "cases": rows,
        "adjustments": {k: sum(1 for x in by_fid.values() if x.get("adjustment") == k) for k in ("raise", "keep", "lower")},
    }
    if chains_path and chains_path.exists():
        data = yaml.safe_load(chains_path.read_text(encoding="utf-8")) or {}
        fid_of = {cid: g["fid"] for cid, g in gt.items()}
        expected_prio = [fid_of[c] for c in data.get("expected_priority", []) if c in fid_of]
        agent_prio = assessment.get("top_priorities", [])
        out["priority_kendall_tau"] = _kendall_tau(agent_prio, expected_prio)
        out["priority_top3_overlap"] = len(set(agent_prio[:3]) & set(expected_prio[:3]))
        found = []
        for ch in data.get("chains", []):
            exp_f = {fid_of[f] for st in ch["steps"] for f in st.get("findings", []) if f in fid_of}
            hosts = [st["host"].split("->")[0].strip() for st in ch["steps"]]
            first, last = hosts[0], hosts[-1]
            best = 0.0
            for ac in assessment.get("chains", []):
                # điểm vào cũng là một máy của chuỗi (vd ws-01 bị chiếm rồi đi qua F7), không chỉ các bước
                ah = [ac.get("entry_point")] + [s.get("host") for s in ac.get("steps", [])]
                af = {f for s in ac.get("steps", []) for f in s.get("finding_ids", [])}
                if first in ah and last in ah and ah.index(first) <= len(ah) - 1 - ah[::-1].index(last):
                    best = max(best, len(af & exp_f) / len(exp_f) if exp_f else 0.0)
            found.append({"id": ch["id"], "name": ch["name"], "match": round(best, 2), "found": best >= 0.5})
        out["chains"] = found
        out["chains_found"] = sum(c["found"] for c in found)
        out["chains_expected"] = len(found)
    return out
