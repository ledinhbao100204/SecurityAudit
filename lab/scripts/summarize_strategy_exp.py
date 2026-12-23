#!/usr/bin/env python3
"""Tổng hợp thí nghiệm cách suy luận (run_strategy_exp.sh): trung bình và độ lệch chuẩn theo chiến lược.
Chạy: python3 lab/scripts/summarize_strategy_exp.py runs/<id>   -> ghi runs/<id>/eval_strategy.md"""
from __future__ import annotations

import json
import re
import statistics as st
import sys
from pathlib import Path

run = Path(sys.argv[1])
rows: dict[str, list[dict]] = {}
for d in sorted((run / "agent").glob("*-exp-*-r*")):
    m = re.search(r"-exp-(react_verify|react_noverify|single_shot)-r(\d+)$", d.name)
    a, e = d / "assessment.json", d / "evaluation.json"
    if not m or not a.exists():
        continue
    A = json.loads(a.read_text(encoding="utf-8"))
    E = json.loads(e.read_text(encoding="utf-8")) if e.exists() else {}
    chains = E.get("chains") or []
    rows.setdefault(m.group(1), []).append({
        "ok": A.get("status") == "completed",
        "chains_found": sum(1 for c in chains if c.get("found")),
        "chains_total": len(chains),
        "tau": E.get("priority_kendall_tau"),
        "top3": E.get("priority_top3_overlap"),
        "jaccard": E.get("attack_mean_jaccard"),
        "ignored": (A.get("verifier_errors_ignored") or {}).get("count", 0),
        "repairs": A.get("repairs", 0),
        "steps": A.get("steps"),
        "cost": (A.get("usage") or {}).get("cost_usd"),
        "sec": A.get("duration_s"),
    })


def ms(vals, fmt="{:.2f}"):
    v = [x for x in vals if isinstance(x, (int, float))]
    if not v:
        return "–"
    return fmt.format(st.mean(v)) + (f" ± {fmt.format(st.pstdev(v))}" if len(v) > 1 else "")


L = [f"# Thí nghiệm cách suy luận — lần quét {run.name}", "",
     "Trung bình ± độ lệch chuẩn qua các lần lặp. Độ lệch chuẩn nhỏ = ổn định. "
     "'Lỗi verifier' = số lỗi verifier tìm thấy trong kết quả cuối (với react_verify là số lần bắt sửa).", "",
     "| Chiến lược | Số lần (hoàn tất) | Chuỗi đáp án tìm ra | Kendall τ | Top-3 trùng | ATT&CK Jaccard | Lỗi verifier | Số bước | Chi phí ước tính (USD) | Thời gian (s) |",
     "|---|---|---|---|---|---|---|---|---|---|"]
for k in ("react_verify", "react_noverify", "single_shot"):
    r = rows.get(k, [])
    if not r:
        continue
    err = [x["repairs"] if k == "react_verify" else x["ignored"] for x in r]
    L.append(f"| {k} | {len(r)} ({sum(x['ok'] for x in r)}) | "
             f"{ms([x['chains_found'] for x in r])} / {r[0]['chains_total']} | {ms([x['tau'] for x in r])} | "
             f"{ms([x['top3'] for x in r])} | {ms([x['jaccard'] for x in r])} | {ms(err, '{:.1f}')} | "
             f"{ms([x['steps'] for x in r], '{:.0f}')} | {ms([x['cost'] for x in r])} | {ms([x['sec'] for x in r], '{:.0f}')} |")
(run / "eval_strategy.md").write_text("\n".join(L) + "\n", encoding="utf-8")
print("\n".join(L))
