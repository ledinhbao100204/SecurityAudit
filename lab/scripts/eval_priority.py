#!/usr/bin/env python3
"""Thí nghiệm "ưu tiên khắc phục" (04/12/2026): làm theo danh sách việc của mỗi cách, sửa k mục đầu tiên thì
cắt được bao nhiêu chuỗi tấn công (lab/priority_chains.yaml)?

Mỗi cách cho ra một danh sách các mục cần sửa theo thứ tự mà người quản trị sẽ làm:
  - Wazuh SCA      : các check CIS báo lỗi. SCA không có mức nghiêm trọng -> thứ tự ngẫu nhiên (lấy trung bình).
  - Lynis          : cảnh báo trước, gợi ý sau; trong mỗi nhóm ngẫu nhiên.
  - OpenVAS        : theo điểm CVSS giảm dần (thứ tự công cụ tự cung cấp); bằng điểm thì ngẫu nhiên.
  - Chỉ công cụ    : gộp ba công cụ, theo quy tắc thường dùng: OpenVAS CVSS >= 7, rồi cảnh báo Lynis, rồi phần còn
                     lại ngẫu nhiên.
  - Tầng 1         : phát hiện của bộ luật theo điểm rủi ro L×I giảm dần (có bối cảnh tài sản).
  - Agent (từng lần chạy): danh sách top_priorities của agent.
  - Chuyên gia     : expected_priority trong lab/expected_chains.yaml (mốc tham chiếu).
Mục nào ứng với trường hợp đáp án (GT) thì sửa mục đó coi như sửa trường hợp đó (ánh xạ trong lab/gt_tool_map.yaml).
Mục không ứng với GT vẫn tính là một lượt sửa (công sức bỏ ra).

Chạy: python3 lab/scripts/eval_priority.py runs/<lần quét có SCA/OpenVAS> <assessment.json> [<assessment.json>...]
Ghi:  runs/<lần quét>/eval_priority.md
"""
from __future__ import annotations

import csv
import json
import random
import re
import sys
from pathlib import Path

import yaml

KS = [3, 5, 10, 20, 50]
N_SIM = 2000


def load_common(run: Path, root: Path):
    res = json.loads((run / "results.json").read_text(encoding="utf-8"))
    gt = list(csv.DictReader(open(root / "lab" / "ground_truth.csv", encoding="utf-8")))
    fail_gt = {(g["host"], g["rule_id"]): g["case_id"] for g in gt if g["expected_status"] == "FAIL"}
    tmap = yaml.safe_load(open(root / "lab" / "gt_tool_map.yaml", encoding="utf-8"))["rules"]
    chains = yaml.safe_load(open(root / "lab" / "priority_chains.yaml", encoding="utf-8"))["chains"]
    expert = yaml.safe_load(open(root / "lab" / "expected_chains.yaml", encoding="utf-8"))["expected_priority"]
    return res, gt, fail_gt, tmap, chains, expert


def chains_cut(fixed: set[str], chains) -> int:
    return sum(1 for c in chains if any(any(g in fixed for g in step) for step in c["steps"]))


def walk(items: list[str | None], chains) -> tuple[dict[int, int], int | None]:
    """items: danh sách theo thứ tự sửa, mỗi phần tử là mã GT hoặc None (mục không thuộc đáp án)."""
    fixed, at_k, k_all = set(), {}, None
    for i, g in enumerate(items, 1):
        if g:
            fixed.add(g)
        if i in KS:
            at_k[i] = chains_cut(fixed, chains)
        if k_all is None and chains_cut(fixed, chains) == len(chains):
            k_all = i
    for k in KS:
        at_k.setdefault(k, chains_cut(fixed, chains))
    return at_k, k_all


def tool_items(run: Path, res, gt, tmap):
    """Trả về các mục báo lỗi của từng công cụ, mỗi mục kèm mã GT (nếu ứng với đáp án) và điểm nghiêm trọng."""
    gt_fail = [g for g in gt if g["expected_status"] == "FAIL"]
    sca, lyn, ov = [], [], []
    raw = json.loads((run / "sources" / "wazuh_raw.json").read_text(encoding="utf-8"))
    name = {a["id"]: a.get("name") for a in raw.get("agents", [])}
    for aid, s in raw.get("sca", {}).items():
        host = name.get(aid)
        for checks in s.get("checks", {}).values():
            for c in checks:
                if c.get("result") == "failed":
                    g = next((x["case_id"] for x in gt_fail if x["host"] == host
                              and str(tmap.get(x["rule_id"], {}).get("sca_check") or "") == str(c["id"])), None)
                    sca.append({"gt": g})
    for h in res["hosts"]:
        host = h["asset"]["id"]
        l = (h.get("sources") or {}).get("lynis") or {}
        for kind in ("warnings", "suggestions"):
            for it in l.get(kind) or []:
                g = None
                for x in gt_fail:
                    if x["host"] != host:
                        continue
                    for c in tmap.get(x["rule_id"], {}).get("lynis") or []:
                        if it["test_id"] == c["test"] and c.get("detail", "") in it.get("details", "") \
                                and c.get("message", "").lower() in it.get("message", "").lower():
                            g = x["case_id"]
                lyn.append({"gt": g, "warn": kind == "warnings"})
    p = run / "sources" / "openvas.json"
    if p.exists():
        o = json.loads(p.read_text(encoding="utf-8"))
        ip2id = {h["asset"].get("address"): h["asset"]["id"] for h in res["hosts"]}
        for ip, hh in (o.get("hosts") or {}).items():
            host = ip2id.get(ip, ip)
            for r in hh.get("results", []):
                g = None
                for x in gt_fail:
                    if x["host"] != host:
                        continue
                    for c in tmap.get(x["rule_id"], {}).get("openvas") or []:
                        if all(re.search(c[k], str(r.get(k, ""))) for k in ("name", "family", "port") if k in c):
                            g = x["case_id"]
                ov.append({"gt": g, "sev": float(r.get("severity") or 0)})
    return sca, lyn, ov


def simulate(build, chains, rng):
    tot = {k: 0.0 for k in KS}
    kall, never = [], 0
    for _ in range(N_SIM):
        at_k, k_all = walk(build(rng), chains)
        for k in KS:
            tot[k] += at_k[k]
        if k_all is None:
            never += 1
        else:
            kall.append(k_all)
    return ({k: tot[k] / N_SIM for k in KS},
            (sum(kall) / len(kall) if kall else None), never / N_SIM)


def main():
    run = Path(sys.argv[1]).resolve()
    agents = [Path(a).resolve() for a in sys.argv[2:]]
    root = Path(__file__).resolve().parents[2]
    res, gt, fail_gt, tmap, chains, expert = load_common(run, root)
    sca, lyn, ov = tool_items(run, res, gt, tmap)
    rng = random.Random(20261204)
    rows = []

    def add(label, at_k, k_all, never=0.0, n_items=None, note=""):
        rows.append({"label": label, "at_k": at_k, "k_all": k_all, "never": never, "n": n_items, "note": note})

    def shuffled(lst, r):
        lst = list(lst); r.shuffle(lst); return lst

    a, k, nv = simulate(lambda r: [x["gt"] for x in shuffled(sca, r)], chains, rng)
    add("Chỉ Wazuh SCA", a, k, nv, len(sca), "không có mức nghiêm trọng: thứ tự ngẫu nhiên, trung bình 2000 lần")
    a, k, nv = simulate(lambda r: [x["gt"] for x in shuffled([y for y in lyn if y["warn"]], r)
                                   + shuffled([y for y in lyn if not y["warn"]], r)], chains, rng)
    add("Chỉ Lynis", a, k, nv, len(lyn), "cảnh báo trước, gợi ý sau")
    a, k, nv = simulate(lambda r: [x["gt"] for x in sorted(shuffled(ov, r), key=lambda y: -y["sev"])], chains, rng)
    add("Chỉ OpenVAS", a, k, nv, len(ov), "theo CVSS giảm dần")

    def combo(r):
        hi = sorted(shuffled([x for x in ov if x["sev"] >= 7], r), key=lambda y: -y["sev"])
        warn = shuffled([x for x in lyn if x["warn"]], r)
        rest = shuffled(sca + [x for x in lyn if not x["warn"]] + [x for x in ov if x["sev"] < 7], r)
        return [x["gt"] for x in hi + warn + rest]
    a, k, nv = simulate(combo, chains, rng)
    add("Chỉ công cụ (gộp 3 công cụ)", a, k, nv, len(sca) + len(lyn) + len(ov),
        "OpenVAS CVSS ≥ 7 → cảnh báo Lynis → phần còn lại ngẫu nhiên")

    t1 = []
    for h in res["hosts"]:
        for f in h.get("findings") or []:
            if f.get("status", "FAIL") == "FAIL":
                rs = (f.get("risk") or {}).get("score") or f.get("risk_score") or 0
                t1.append((rs, f.get("rule_id"), h["asset"]["id"]))
    if not t1:   # dạng dự phòng: lấy từ results[]
        for h in res["hosts"]:
            for r in h["results"]:
                if r["status"] == "FAIL":
                    rs = (r.get("risk") or {}).get("score") or 0
                    t1.append((rs, r["rule_id"], h["asset"]["id"]))
    t1.sort(key=lambda x: -x[0])
    at_k, k_all = walk([fail_gt.get((hh, rr)) for _, rr, hh in t1], chains)
    add("Tầng 1 (L×I theo tài sản)", at_k, k_all, 0.0, len(t1), "xếp theo điểm rủi ro")

    for ap in agents:
        asm = json.loads(ap.read_text(encoding="utf-8"))
        items = [fail_gt.get(tuple(fid.split(":", 1))) for fid in asm.get("top_priorities") or []]
        at_k, k_all = walk(items, chains)
        add(f"Auditor + agent ({ap.parent.name if ap.name == 'assessment.json' else ap.stem})", at_k, k_all, 0.0, len(items), "danh sách ưu tiên của agent")

    at_k, k_all = walk(list(expert), chains)
    add("Chuyên gia (đáp án)", at_k, k_all, 0.0, len(expert), "mốc tham chiếu")

    n = len(chains)
    L = [f"# Thí nghiệm ưu tiên khắc phục — lần quét {run.name}", "",
         f"{n} chuỗi tấn công (lab/priority_chains.yaml). Ô = số chuỗi bị cắt sau khi sửa k mục đầu danh sách.", "",
         "| Cách | Số mục trong danh sách | " + " | ".join(f"k={k}" for k in KS) + " | Số mục phải sửa để cắt hết chuỗi | Ghi chú |",
         "|---|---|" + "---|" * len(KS) + "---|---|"]
    for r in rows:
        cells = " | ".join(f"{r['at_k'][k]:.1f}/{n}" if isinstance(r["at_k"][k], float) and r["note"].startswith(("không", "cảnh", "theo CVSS", "OpenVAS"))
                           else f"{r['at_k'][k]:.0f}/{n}" for k in KS)
        if r["k_all"] is None:
            ka = "không cắt hết"
        else:
            ka = f"{r['k_all']:.0f}" + (f" (trung bình; {r['never']:.0%} lần không cắt hết)" if r["never"] else "")
        L.append(f"| {r['label']} | {r['n']} | {cells} | {ka} | {r['note']} |")
    (run / "eval_priority.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
