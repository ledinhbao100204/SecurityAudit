"""Đánh giá thực nghiệm: đối chiếu kết quả một lần chạy với đáp án của lab.

Đo ba khía cạnh (cũng là bộ chỉ số để so sánh tầng 1 với AI agent sau này):
  1. Phát hiện   : TP/FP/FN/TN trên ground_truth.csv, precision, recall; mọi FAIL trên
                   máy đối chứng đã hardening được tính là cảnh báo sai.
  2. Ánh xạ ATT&CK: độ trùng (Jaccard) giữa technique của rule và technique kỳ vọng.
  3. Ưu tiên     : tương quan thứ hạng Kendall tau giữa thứ tự rủi ro của hệ thống
                   và thứ tự chuyên gia kỳ vọng (expected_chains.yaml), cùng độ trùng top-3.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from .models import RunResult
from .scoring import sort_findings


@dataclass
class CaseOutcome:
    case_id: str
    host: str
    rule_id: str
    expected: str
    actual: str
    outcome: str            # TP / FN / TN / FP / MISS
    attack_expected: list[str] = field(default_factory=list)
    attack_rule: list[str] = field(default_factory=list)
    severity_expected: str = ""
    severity_rule: str = ""
    risk_band: str = ""


def _kendall_tau(a: list[str], b: list[str]) -> Optional[float]:
    """Tương quan thứ hạng giữa hai thứ tự trên tập phần tử chung."""
    common = [x for x in a if x in b]
    n = len(common)
    if n < 2:
        return None
    ra = {x: i for i, x in enumerate(a)}
    rb = {x: i for i, x in enumerate(b)}
    conc = disc = 0
    for i in range(n):
        for j in range(i + 1, n):
            x, y = common[i], common[j]
            s = (ra[x] - ra[y]) * (rb[x] - rb[y])
            if s > 0:
                conc += 1
            elif s < 0:
                disc += 1
    total = n * (n - 1) / 2
    return round((conc - disc) / total, 3)


def evaluate(result: RunResult, ground_truth: Path, chains: Optional[Path] = None,
             golden_hosts: tuple[str, ...] = ("golden-01",)) -> dict:
    hosts = {h.asset.id: h for h in result.hosts}
    outcomes: list[CaseOutcome] = []
    with ground_truth.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            h = hosts.get(row["host"])
            res = next((r for r in h.results if r.rule_id == row["rule_id"]), None) if h else None
            actual = res.status if res else "MISSING"
            exp = row["expected_status"].strip().upper()
            if actual not in ("PASS", "FAIL"):
                outcome = "MISS"
            elif exp == "FAIL":
                outcome = "TP" if actual == "FAIL" else "FN"
            else:
                outcome = "TN" if actual == "PASS" else "FP"
            outcomes.append(CaseOutcome(
                case_id=row["case_id"], host=row["host"], rule_id=row["rule_id"], expected=exp, actual=actual,
                outcome=outcome,
                attack_expected=[t for t in (row.get("attack_techniques") or "").split(";") if t],
                attack_rule=list(res.references.attack) if res and res.references else [],
                severity_expected=(row.get("expected_severity") or "").strip(),
                severity_rule=res.severity if res else "",
                risk_band=res.risk.band if res and res.risk else "",
            ))
    c = {k: sum(o.outcome == k for o in outcomes) for k in ("TP", "FP", "FN", "TN", "MISS")}
    exp_fail = sum(o.expected == "FAIL" for o in outcomes)
    precision = c["TP"] / (c["TP"] + c["FP"]) if (c["TP"] + c["FP"]) else None
    recall = c["TP"] / exp_fail if exp_fail else None
    accuracy = (c["TP"] + c["TN"]) / len(outcomes) if outcomes else None

    golden_fp = [f"{h}: {r.rule_id} {r.title}" for h in golden_hosts if h in hosts for r in hosts[h].findings]

    tps = [o for o in outcomes if o.outcome == "TP"]
    jacc = []
    for o in tps:
        a, b = set(o.attack_rule), set(o.attack_expected)
        if a or b:
            jacc.append(len(a & b) / len(a | b))
    sev_agree = [o for o in tps if o.severity_expected]
    sev_match = sum(o.severity_expected == o.severity_rule for o in sev_agree)

    priority: dict = {}
    chain_info: dict = {}
    if chains and chains.exists():
        data = yaml.safe_load(chains.read_text(encoding="utf-8")) or {}
        expected_order = data.get("expected_priority", [])
        by_key = {(o.host, o.rule_id): o.case_id for o in outcomes}
        ordered = sort_findings([(h, r) for h in result.hosts for r in h.findings])
        system_order = [by_key[(h.asset.id, r.rule_id)] for h, r in ordered if (h.asset.id, r.rule_id) in by_key]
        tau = _kendall_tau(system_order, expected_order)
        top3 = len(set(system_order[:3]) & set(expected_order[:3]))
        priority = {"expected_order": expected_order, "system_order": system_order,
                    "kendall_tau": tau, "top3_overlap": f"{top3}/3"}
        chain_info = {
            "expected_chains": [{"id": ch["id"], "name": ch["name"], "severity": ch.get("combined_severity")}
                                for ch in data.get("chains", [])],
            "detected_by_tier1": 0,
            "note": "Tầng 1 đánh giá từng rule trên từng máy độc lập, không suy luận chuỗi tấn công xuyên máy.",
        }

    return {
        "run_id": result.run_id,
        "ruleset": result.ruleset,
        "detection": {
            "cases": len(outcomes), **c,
            "precision": None if precision is None else round(precision, 3),
            "recall": None if recall is None else round(recall, 3),
            "accuracy": None if accuracy is None else round(accuracy, 3),
            "golden_false_positives": golden_fp,
        },
        "attack_mapping": {
            "mean_jaccard": round(sum(jacc) / len(jacc), 3) if jacc else None,
            "cases_compared": len(jacc),
        },
        "severity_agreement": f"{sev_match}/{len(sev_agree)}" if sev_agree else None,
        "priority": priority,
        "chains": chain_info,
        "cases": [o.__dict__ for o in outcomes],
    }


def to_markdown(ev: dict) -> str:
    d = ev["detection"]
    pct = lambda x: "—" if x is None else f"{x * 100:.1f}%"
    lines = [
        f"# Đánh giá thực nghiệm — run `{ev['run_id']}`",
        "",
        f"Bộ rule: {ev['ruleset']['name']} v{ev['ruleset']['version']} ({ev['ruleset']['rule_count']} rule)",
        "",
        "## 1. Khả năng phát hiện (so với ground_truth.csv)",
        "",
        "| Chỉ số | Giá trị |", "|---|---|",
        f"| Số ca kiểm thử | {d['cases']} |",
        f"| TP / FN (lỗi cài sẵn: bắt được / bỏ sót) | {d['TP']} / {d['FN']} |",
        f"| TN / FP (máy đã hardening: đạt đúng / báo sai) | {d['TN']} / {d['FP']} |",
        f"| Không đánh giá được (ERROR/thiếu) | {d['MISS']} |",
        f"| Precision | {pct(d['precision'])} |",
        f"| Recall | {pct(d['recall'])} |",
        f"| Accuracy | {pct(d['accuracy'])} |",
        f"| Cảnh báo sai trên máy đối chứng (toàn bộ rule) | {len(d['golden_false_positives'])} |",
        "",
    ]
    if d["golden_false_positives"]:
        lines += ["Chi tiết cảnh báo sai trên máy đối chứng:", ""] + [f"- {x}" for x in d["golden_false_positives"]] + [""]
    lines += ["| Ca | Máy | Rule | Kỳ vọng | Thực tế | Kết quả | Mức rủi ro |", "|---|---|---|---|---|---|---|"]
    for o in ev["cases"]:
        lines.append(f"| {o['case_id']} | {o['host']} | {o['rule_id']} | {o['expected']} | {o['actual']} | "
                     f"**{o['outcome']}** | {o['risk_band'] or '—'} |")
    am = ev["attack_mapping"]
    lines += ["", "## 2. Ánh xạ MITRE ATT&CK (ánh xạ tĩnh theo rule)", "",
              f"Độ trùng Jaccard trung bình giữa technique của rule và technique kỳ vọng: "
              f"**{am['mean_jaccard'] if am['mean_jaccard'] is not None else '—'}** trên {am['cases_compared']} ca phát hiện đúng.",
              "", f"Đồng thuận mức nghiêm trọng (rule so với kỳ vọng): **{ev['severity_agreement'] or '—'}**", ""]
    p = ev.get("priority") or {}
    if p:
        lines += ["## 3. Thứ tự ưu tiên xử lý", "",
                  f"- Kendall tau giữa thứ tự hệ thống và thứ tự chuyên gia: **{p['kendall_tau']}** "
                  "(1 = trùng hoàn toàn, 0 = không tương quan, −1 = ngược hoàn toàn)",
                  f"- Trùng trong top-3: **{p['top3_overlap']}**",
                  f"- Thứ tự chuyên gia: {', '.join(p['expected_order'])}",
                  f"- Thứ tự hệ thống:  {', '.join(p['system_order'])}", ""]
    ch = ev.get("chains") or {}
    if ch:
        lines += ["## 4. Chuỗi tấn công xuyên máy", "",
                  f"Tầng 1 phát hiện **{ch['detected_by_tier1']}/{len(ch['expected_chains'])}** chuỗi kỳ vọng. {ch['note']}",
                  ""] + [f"- {c['id']}: {c['name']} ({c['severity']})" for c in ch["expected_chains"]] + [
                  "", "Đây là khoảng trống mà tầng AI agent được thiết kế để lấp: liên kết phát hiện giữa các máy "
                  "dựa trên inventory và ACL, rồi điều chỉnh thứ tự ưu tiên theo chuỗi tấn công.", ""]
    return "\n".join(lines)


def write_evaluation(ev: dict, run_dir: Path) -> tuple[Path, Path]:
    j = run_dir / "evaluation.json"
    m = run_dir / "evaluation.md"
    j.write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
    m.write_text(to_markdown(ev), encoding="utf-8")
    return j, m
