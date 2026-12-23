#!/usr/bin/env python3
"""Thí nghiệm ý 2 - độ ổn định suy luận của agent: chạy lặp trên CÙNG một đầu vào (một run) rồi đo mức nhất quán.

Không gọi API: chỉ đọc các assessment.json / evaluation.json đã có.
Chạy: python3 lab/scripts/eval_stability.py runs/<run> [nhóm=tiền_tố_thẻ ...]
  vd: python3 lab/scripts/eval_stability.py runs/20261125T101545Z-9bcd haiku=claude-haiku-5-5-h sonnet=claude-sonnet-5-5-s
Chỉ số (giữa mọi cặp lần chạy trong một nhóm):
  - band_agreement : tỉ lệ phát hiện (được mọi lần đánh giá) có CÙNG mức rủi ro ở mọi lần chạy
  - adjust_agreement: tỉ lệ có cùng hướng điều chỉnh (raise/keep/lower) ở mọi lần chạy
  - score_sd       : độ lệch chuẩn trung bình của điểm L×I mỗi phát hiện giữa các lần
  - top5/top10 jaccard: độ trùng tập ưu tiên hàng đầu giữa hai lần
  - tau_pair       : Kendall tau giữa thứ tự top_priorities của hai lần (trên các mục chung)
  - attack_jaccard, kendall_vs_expert, chains_found: so với đáp án (từ evaluation.json), trung bình ± độ lệch
"""
from __future__ import annotations

import itertools
import json
import statistics as st
import sys
from pathlib import Path


def kendall(a: list[str], b: list[str]) -> float | None:
    common = [x for x in a if x in b]
    if len(common) < 3:
        return None
    pb = {x: i for i, x in enumerate(b)}
    conc = disc = 0
    for x, y in itertools.combinations(common, 2):
        s = (pb[x] - pb[y]) * (common.index(x) - common.index(y))
        conc += s > 0
        disc += s < 0
    return (conc - disc) / (conc + disc) if conc + disc else None


def ms(v: list[float]) -> str:
    v = [x for x in v if x is not None]
    if not v:
        return "—"
    return f"{st.mean(v):.3f} ± {st.pstdev(v):.3f}" if len(v) > 1 else f"{v[0]:.3f}"


def load(d: Path) -> dict:
    a = json.loads((d / "assessment.json").read_text(encoding="utf-8"))
    e = json.loads((d / "evaluation.json").read_text(encoding="utf-8")) if (d / "evaluation.json").exists() else {}
    hosts = a["hosts"].values() if isinstance(a["hosts"], dict) else a["hosts"]
    f = {x["finding_id"]: x for h in hosts for x in h.get("findings", [])}
    return {"tag": d.name, "status": a.get("status"), "f": f, "top": a.get("top_priorities") or [],
            "chains": len(a.get("chains") or []), "cost": (a.get("usage") or {}).get("cost_usd"), "steps": a.get("steps"),
            "repairs": a.get("repairs"), "ev": e}


def group_stats(runs: list[dict]) -> dict:
    ok = [r for r in runs if r["status"] == "completed"]
    common = set.intersection(*(set(r["f"]) for r in ok)) if ok else set()
    same_band = sum(len({r["f"][k]["band"] for r in ok}) == 1 for k in common)
    same_adj = sum(len({r["f"][k].get("adjustment") for r in ok}) == 1 for k in common)
    sds = [st.pstdev([r["f"][k]["likelihood"] * r["f"][k]["impact"] for r in ok]) for k in common]
    pairs = list(itertools.combinations(ok, 2))
    jac = lambda a, b: len(set(a) & set(b)) / len(set(a) | set(b)) if set(a) | set(b) else 1.0
    return {
        "n": len(runs), "completed": len(ok), "findings_common": len(common),
        "band_agreement": same_band / len(common) if common else None,
        "adjust_agreement": same_adj / len(common) if common else None,
        "score_sd": st.mean(sds) if sds else None,
        "top5_jaccard": [jac(a["top"][:5], b["top"][:5]) for a, b in pairs],
        "top10_jaccard": [jac(a["top"][:10], b["top"][:10]) for a, b in pairs],
        "tau_pair": [kendall(a["top"], b["top"]) for a, b in pairs],
        "attack_jaccard": [r["ev"].get("attack_mean_jaccard") for r in ok],
        "tau_expert": [r["ev"].get("priority_kendall_tau") for r in ok],
        "chains_found": [r["ev"].get("chains_found") for r in ok],
        "chains_expected": next((r["ev"].get("chains_expected") for r in ok if r["ev"]), None),
        "cost": [r["cost"] for r in ok], "steps": [r["steps"] for r in ok], "repairs": [r["repairs"] for r in ok],
        "unstable": sorted(k for k in common if len({r["f"][k]["band"] for r in ok}) > 1),
    }


def main() -> None:
    run = Path(sys.argv[1])
    groups = dict(g.split("=", 1) for g in sys.argv[2:]) or {"all": ""}
    out = [f"# Độ ổn định suy luận của agent - {run.name}\n",
           "| Nhóm | Lần chạy (xong) | Mục chung | Cùng mức rủi ro | Cùng hướng điều chỉnh | SD điểm L×I | Top-5 Jaccard | "
           "Top-10 Jaccard | Kendall τ giữa các lần | ATT&CK Jaccard (đáp án) | Kendall τ (chuyên gia) | Chuỗi tìm ra | Chi phí USD | Số bước |",
           "|" + "---|" * 14]
    details = []
    for name, prefix in groups.items():
        runs = [load(d) for d in sorted((run / "agent").iterdir()) if d.name.startswith(prefix) and (d / "assessment.json").exists()]
        if not runs:
            continue
        s = group_stats(runs)
        pct = lambda x: f"{100 * x:.0f}%" if x is not None else "—"
        ce = s["chains_expected"]
        out.append(f"| {name} | {s['n']} ({s['completed']}) | {s['findings_common']} | {pct(s['band_agreement'])} | "
                   f"{pct(s['adjust_agreement'])} | {s['score_sd']:.2f} | {ms(s['top5_jaccard'])} | {ms(s['top10_jaccard'])} | "
                   f"{ms(s['tau_pair'])} | {ms(s['attack_jaccard'])} | {ms(s['tau_expert'])} | "
                   f"{ms(s['chains_found'])}{f' / {ce}' if ce else ''} | {ms(s['cost'])} | {ms(s['steps'])} |")
        details.append(f"- **{name}** ({', '.join(r['tag'] for r in runs)}): mục đổi mức giữa các lần: "
                       f"{', '.join(s['unstable']) or 'không có'}")
    text = "\n".join(out + ["", *details, ""])
    (run / "eval_stability.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
