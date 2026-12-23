#!/usr/bin/env python3
"""Chạy một loạt lần chạy agent (nhiều mô hình, chạy lặp, hai kịch bản) rồi tổng hợp kết quả.

Chạy trên auditor-01, trong ~/secaudit đã kích hoạt .venv:

    python tools/experiments.py runs/<RUN> --plan "A:sonnet:a2 A:haiku:an1 B:haiku:bn1" --dry-run
    python tools/experiments.py runs/<RUN> --plan "A:sonnet:a2 A:haiku:an1 B:haiku:bn1"
    python tools/experiments.py runs/<RUN> --summary-only

Mỗi mục của --plan có dạng KỊCH_BẢN:MÔ_HÌNH:TAG[:EFFORT[:THINKING[:BỎ_NGUỒN]]]
  KỊCH_BẢN  A (inventory/luồng mạng gốc) hoặc B (lab/scenarios/b, chạy trên thư mục <RUN>-B)
  MÔ_HÌNH   haiku | sonnet | opus (hoặc tên đầy đủ claude-...)
  TAG       hậu tố thư mục kết quả, vd a2, an1. Lần chạy đã hoàn tất với cùng tag thì được bỏ qua.
  BỎ_NGUỒN  ablation: các nguồn độc lập bỏ đi, nối bằng '+', vd wazuh hoặc lynis+openvas+wazuh
            (vd A:haiku:x-rule:::lynis+openvas+wazuh = agent chỉ thấy kết quả rule)

Kết quả tổng hợp ghi vào <RUN>/experiments.md và experiments.json: mỗi lần chạy một dòng (bước, số lần tự sửa,
chi phí, prompt lớn nhất, Jaccard, Kendall, chuỗi tìm ra) và độ lặp lại giữa các lần chạy cùng mô hình, cùng
kịch bản (% phát hiện giữ nguyên mức, % lệch không quá một mức).
"""
from __future__ import annotations

import argparse
import itertools
import json
import subprocess
import sys
from pathlib import Path

MODELS = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}
# Chi phí ước tính một lần chạy (USD), lấy từ các lần chạy thật ngày 20-21/11 trên 5 máy.
EST = {"claude-haiku-5-5": 0.15, "claude-sonnet-5-5": 1.00, "claude-opus-5-5": 2.00}
SCEN = {
    "A": {"suffix": "", "args": []},
    "B": {"suffix": "-B", "args": ["-i", "lab/scenarios/b/assets.yaml"],
          "agent_args": ["--policy", "lab/scenarios/b/network_policy.yaml",
                         "--chains", "lab/scenarios/b/expected_chains.yaml"]},
}
BANDS = ["low", "medium", "high", "critical"]


def parse_plan(plan: str) -> list[dict]:
    out = []
    for item in plan.split():
        parts = item.split(":")
        if len(parts) < 3 or parts[0] not in SCEN:
            sys.exit(f"Mục plan không hợp lệ: {item} (dạng A:sonnet:a2[:effort[:thinking]])")
        model = MODELS.get(parts[1], parts[1])
        out.append({"scen": parts[0], "model": model, "tag": parts[2],
                    "effort": parts[3] if len(parts) > 3 and parts[3] else None,
                    "thinking": parts[4] if len(parts) > 4 and parts[4] else None,
                    "exclude": parts[5].replace("+", ",") if len(parts) > 5 and parts[5] else None})
    return out


def agent_dir(run: Path, e: dict) -> Path:
    return Path(str(run) + SCEN[e["scen"]]["suffix"]) / "agent" / f"{e['model']}-{e['tag']}"


def done(d: Path) -> bool:
    p = d / "assessment.json"
    return p.exists() and json.loads(p.read_text(encoding="utf-8")).get("status") == "completed"


def run_one(run: Path, e: dict) -> int:
    rd = Path(str(run) + SCEN[e["scen"]]["suffix"])
    if not (rd / "results.json").exists():
        print(f"  BỎ QUA: chưa có {rd}/results.json (kịch bản B: cp -r {run} {rd} rồi assess với inventory B)")
        return 2
    cmd = ["secaudit", *SCEN[e["scen"]]["args"], "agent", str(rd), "--model", e["model"], "--tag", e["tag"],
           *SCEN[e["scen"]].get("agent_args", [])]
    if e["effort"]:
        cmd += ["--effort", e["effort"]]
    if e["thinking"]:
        cmd += ["--thinking", e["thinking"]]
    if e.get("exclude"):
        cmd += ["--exclude-sources", e["exclude"]]
    print("  $ " + " ".join(cmd), flush=True)
    return subprocess.call(cmd)


def load(d: Path) -> dict | None:
    if not (d / "assessment.json").exists():
        return None
    a = json.loads((d / "assessment.json").read_text(encoding="utf-8"))
    ev = json.loads((d / "evaluation.json").read_text(encoding="utf-8")) if (d / "evaluation.json").exists() else {}
    u = a.get("usage") or {}
    bands = {it["finding_id"]: it["band"] for h in a.get("hosts", {}).values() for it in h.get("findings", [])}
    return {"dir": str(d), "model": a.get("model"), "status": a.get("status"), "steps": a.get("steps"),
            "repairs": a.get("repairs"), "cost": u.get("cost_usd"), "max_prompt": u.get("max_prompt_tokens"),
            "duration_s": a.get("duration_s"), "chains": len(a.get("chains", [])),
            "jaccard": ev.get("attack_mean_jaccard"), "kendall": ev.get("priority_kendall_tau"),
            "chains_found": ev.get("chains_found"), "chains_expected": ev.get("chains_expected"), "bands": bands}


def repeatability(runs: list[dict]) -> dict | None:
    """Độ ổn định mức rủi ro giữa các lần chạy lặp: so từng cặp lần chạy trên các phát hiện chung."""
    if len(runs) < 2:
        return None
    same = near = total = 0
    for x, y in itertools.combinations(runs, 2):
        for fid in set(x["bands"]) & set(y["bands"]):
            dlt = abs(BANDS.index(x["bands"][fid]) - BANDS.index(y["bands"][fid]))
            total += 1
            same += dlt == 0
            near += dlt <= 1
    return {"runs": len(runs), "pairs_findings": total,
            "same_band": round(same / total, 3) if total else None,
            "within_one": round(near / total, 3) if total else None}


def summarize(run: Path) -> str:
    rows = []
    for scen, s in SCEN.items():
        base = Path(str(run) + s["suffix"]) / "agent"
        if not base.exists():
            continue
        for d in sorted(base.iterdir()):
            r = load(d)
            if r:
                r["scen"] = scen
                r["name"] = d.name
                rows.append(r)
    groups: dict[tuple, list] = {}
    for r in rows:
        if r["status"] == "completed":
            groups.setdefault((r["scen"], r["model"]), []).append(r)
    rep = {f"{k[0]}:{k[1]}": repeatability(v) for k, v in groups.items()}
    (run / "experiments.json").write_text(json.dumps({"runs": [{k: v for k, v in r.items() if k != "bands"} for r in rows],
                                                      "repeatability": rep}, ensure_ascii=False, indent=2),
                                          encoding="utf-8")
    f = lambda v, p="": "—" if v is None else (f"{v:{p}}" if p else str(v))   # noqa: E731
    L = ["# Tổng hợp thực nghiệm agent", "", f"Lần thu thập: `{run.name}`", "",
         "| Kịch bản | Lần chạy | Trạng thái | Bước | Tự sửa | Chi phí (USD) | Prompt lớn nhất | Jaccard | Kendall | Chuỗi |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        ch = f"{r['chains_found']}/{r['chains_expected']}" if r["chains_expected"] else f"{r['chains']} (không có đáp án)"
        L.append(f"| {r['scen']} | `{r['name']}` | {r['status']} | {f(r['steps'])} | {f(r['repairs'])} | "
                 f"{f(r['cost'], '.3f')} | {f(r['max_prompt'])} | {f(r['jaccard'])} | {f(r['kendall'])} | {ch} |")
    total = sum(r["cost"] or 0 for r in rows)
    L += ["", f"Tổng chi phí các lần chạy trong thư mục này: **{total:.2f} USD**", "", "## Độ lặp lại (cùng mô hình, cùng kịch bản)", "",
          "| Nhóm | Số lần chạy | Cặp phát hiện so sánh | Giữ nguyên mức | Lệch ≤ 1 mức |", "|---|---|---|---|---|"]
    for k, v in rep.items():
        if v:
            L.append(f"| {k} | {v['runs']} | {v['pairs_findings']} | {v['same_band']:.0%} | {v['within_one']:.0%} |")
        else:
            L.append(f"| {k} | 1 | — | cần ≥ 2 lần chạy | — |")
    md = "\n".join(L) + "\n"
    (run / "experiments.md").write_text(md, encoding="utf-8")
    return md


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="thư mục lần thu thập của kịch bản A, vd runs/20261120T...")
    ap.add_argument("--plan", default="", help="danh sách lần chạy, vd \"A:sonnet:a2 A:haiku:an1 B:haiku:bn1\"")
    ap.add_argument("--dry-run", action="store_true", help="chỉ in kế hoạch và chi phí ước tính")
    ap.add_argument("--summary-only", action="store_true", help="chỉ tổng hợp kết quả đã có")
    ap.add_argument("--yes", action="store_true", help="không hỏi xác nhận trước khi chạy")
    a = ap.parse_args()
    run = Path(a.run.rstrip("/"))
    if not (run / "results.json").exists():
        sys.exit(f"Không thấy {run}/results.json")
    if not a.summary_only:
        plan = parse_plan(a.plan)
        todo = [e for e in plan if not done(agent_dir(run, e))]
        cost = sum(EST.get(e["model"], 1.0) for e in todo)
        print(f"Kế hoạch: {len(plan)} lần chạy, {len(plan) - len(todo)} đã có, cần chạy {len(todo)}; "
              f"chi phí ước tính ~{cost:.2f} USD")
        for e in plan:
            print(f"  {'đã có  ' if e not in todo else 'sẽ chạy'}  {e['scen']}  {e['model']}-{e['tag']}"
                  f"{'  effort=' + e['effort'] if e['effort'] else ''}{'  thinking=' + e['thinking'] if e['thinking'] else ''}"
                  f"{'  bỏ nguồn=' + e['exclude'] if e.get('exclude') else ''}")
        if a.dry_run or not todo:
            pass
        else:
            if not a.yes and input(f"Chạy {len(todo)} lần, khoảng {cost:.2f} USD? [y/N] ").strip().lower() != "y":
                print("Đã huỷ.")
                return 1
            for i, e in enumerate(todo, 1):
                print(f"\n=== [{i}/{len(todo)}] {e['scen']} {e['model']}-{e['tag']} ===", flush=True)
                rc = run_one(run, e)
                if rc not in (0, 1):
                    print(f"  lỗi (mã {rc}), chuyển sang lần tiếp theo")
    print()
    print(summarize(run))
    print(f"  md    {run / 'experiments.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
