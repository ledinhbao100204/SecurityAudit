#!/usr/bin/env python3
"""So sánh khả năng phát hiện của từng nguồn, riêng lẻ và kết hợp, trên đáp án lab (04/12/2026).

Nguồn: script nhóm (42 luật) · Wazuh SCA (CIS) · Lynis · OpenVAS. Mỗi trường hợp đáp án (ground_truth.csv) được
quy về một luật; lab/gt_tool_map.yaml cho biết luật đó tương ứng check nào của từng công cụ (theo mã CIS hoặc theo
nội dung). Với mỗi nguồn, kết quả là:
    flag      công cụ báo lỗi
    ok        công cụ có kiểm tra tương ứng và báo đạt
    no_check  công cụ không có kiểm tra tương ứng
    no_data   công cụ có kiểm tra nhưng không có dữ liệu cho máy này (không chạy, không áp dụng...)
So với đáp án: FAIL + flag = TP, FAIL + khác = FN, PASS + flag = FP, PASS + khác = TN.
Tổ hợp = hợp (OR) các nguồn: một trường hợp được coi là phát hiện nếu ít nhất một nguồn trong tổ hợp báo lỗi.

Chạy:  python3 lab/scripts/eval_tools.py runs/<lần quét>   (cần đã chạy import-wazuh và import-openvas cho lần quét)
Ghi:   runs/<lần quét>/eval_tools.md, eval_tools.csv
"""
from __future__ import annotations

import csv
import json
import re
import sys
from itertools import combinations
from pathlib import Path

import yaml

SOURCES = ["script", "sca", "lynis", "openvas"]
LABEL = {"script": "Script nhóm (42 luật)", "sca": "Wazuh SCA (CIS)", "lynis": "Lynis", "openvas": "OpenVAS"}
# Trường hợp đáp án đã biết là lỗi thời: kỳ vọng không còn đúng với hiện trạng lab, không do công cụ nào sai.
STALE = {"GT-18": "Ubuntu phát hành 18 bản vá bảo mật sau khi viết đáp án (03/12/2026): golden-01 thực sự còn bản vá chưa cài"}


def load(run: Path, root: Path):
    res = json.loads((run / "results.json").read_text(encoding="utf-8"))
    rule_status, lynis, os_family = {}, {}, {}
    for h in res["hosts"]:
        hid = h["asset"]["id"]
        os_family[hid] = h["asset"].get("os_family") or ("windows" if hid.startswith("ws") else "linux")
        rule_status[hid] = {r["rule_id"]: r["status"] for r in h["results"]}
        lynis[hid] = (h.get("sources") or {}).get("lynis")
    sca, sca_meta = {}, {}
    p = run / "sources" / "wazuh_raw.json"
    if p.exists():
        raw = json.loads(p.read_text(encoding="utf-8"))
        name = {a["id"]: a.get("name") for a in raw.get("agents", [])}
        for aid, s in raw.get("sca", {}).items():
            for _pol, checks in s.get("checks", {}).items():
                for c in checks:
                    sca.setdefault(name.get(aid), {})[str(c["id"])] = c.get("result") or ""
                    cis = [x["value"] for x in (c.get("compliance") or []) if x.get("key") == "cis"]
                    sca_meta[str(c["id"])] = {"policy": _pol, "section": (cis[0] if cis else "?")}
    ov, ov_meta = {}, {}
    p = run / "sources" / "openvas.json"
    if p.exists():
        o = json.loads(p.read_text(encoding="utf-8"))
        ov_meta = {"scan_start": o.get("scan_start"), "scan_end": o.get("scan_end")}
        ip2id = {h["asset"].get("address"): h["asset"]["id"] for h in res["hosts"] if h["asset"].get("address")}
        for ip, h in (o.get("hosts") or {}).items():
            ov[ip2id.get(ip, ip)] = h.get("results", [])
    gt = list(csv.DictReader(open(root / "lab" / "ground_truth.csv", encoding="utf-8")))
    tmap = yaml.safe_load(open(root / "lab" / "gt_tool_map.yaml", encoding="utf-8"))["rules"]
    return rule_status, sca, sca_meta, lynis, ov, ov_meta, os_family, gt, tmap


def lynis_items(l):
    return [*(l.get("warnings") or []), *(l.get("suggestions") or [])] if l else []


def judge(src, host, rid, m, rule_status, sca, lynis, ov, os_family):
    if src == "script":
        st = rule_status.get(host, {}).get(rid)
        return {"FAIL": "flag", "PASS": "ok"}.get(st, "no_data")
    if src == "sca":
        cid = str(m.get("sca_check") or "")
        if not cid:
            return "no_check"
        r = sca.get(host, {}).get(cid)
        return {"failed": "flag", "passed": "ok"}.get(r, "no_data")
    if src == "lynis":
        if not m.get("lynis"):
            return "no_check"
        l = lynis.get(host)
        if os_family.get(host) == "windows" or not l or not l.get("version"):
            return "no_data"
        for it in lynis_items(l):
            for c in m["lynis"]:
                if it["test_id"] == c["test"] and c.get("detail", "") in it.get("details", "") \
                        and c.get("message", "").lower() in it.get("message", "").lower():
                    return "flag"
        return "ok"
    if src == "openvas":
        if not m.get("openvas"):
            return "no_check"
        if host not in ov:
            return "no_data"
        for x in ov[host]:
            for c in m["openvas"]:
                if all(re.search(c[k], str(x.get(k, ""))) for k in ("name", "family", "port") if k in c):
                    return "flag"
        return "ok"
    raise ValueError(src)


def outcome(expected, flagged):
    if expected == "FAIL":
        return "TP" if flagged else "FN"
    return "FP" if flagged else "TN"


def main():
    run = Path(sys.argv[1]).resolve()
    root = Path(__file__).resolve().parents[2]
    rule_status, sca, sca_meta, lynis, ov, ov_meta, os_family, gt, tmap = load(run, root)
    rows = []
    for g in gt:
        m = tmap.get(g["rule_id"], {})
        v = {s: judge(s, g["host"], g["rule_id"], m, rule_status, sca, lynis, ov, os_family) for s in SOURCES}
        rows.append({"case": g["case_id"], "host": g["host"], "rule": g["rule_id"], "desc": g["description"],
                     "expected": g["expected_status"], "cis": f'{m.get("cis_benchmark", "")} {m.get("cis_section", "")}'.strip(),
                     **v, "stale": STALE.get(g["case_id"], "")})

    combos = [(s,) for s in SOURCES] + [("sca", "lynis", "openvas"), ("script", "sca"), tuple(SOURCES)]
    names = {("sca", "lynis", "openvas"): "Chỉ công cụ (SCA + Lynis + OpenVAS)", ("script", "sca"): "Script + SCA",
             tuple(SOURCES): "Kết hợp tất cả (script + 3 công cụ)"}
    summary = []
    for cb in combos:
        tp = fn = fp = tn = cov = 0
        for r in rows:
            if r["stale"]:
                continue
            flagged = any(r[s] == "flag" for s in cb)
            covered = any(r[s] in ("flag", "ok") for s in cb)
            cov += covered
            o = outcome(r["expected"], flagged)
            tp += o == "TP"; fn += o == "FN"; fp += o == "FP"; tn += o == "TN"
        n_fail = tp + fn
        summary.append({"to_hop": names.get(cb, LABEL[cb[0]]), "TP": tp, "FN": fn, "FP": fp, "TN": tn,
                        "ty_le_phat_hien": round(tp / n_fail, 3) if n_fail else None,
                        "do_phu_kiem_tra": f"{cov}/{len(rows) - len(STALE)}"})

    # Khối lượng phải đọc: số mục mỗi nguồn báo lỗi trên mỗi máy
    hosts = sorted(rule_status)
    noise = []
    for h in hosts:
        noise.append({"host": h,
                      "script": sum(1 for s in rule_status[h].values() if s == "FAIL"),
                      "sca": sum(1 for r in sca.get(h, {}).values() if r == "failed"),
                      "lynis": len(lynis_items(lynis.get(h))),
                      "openvas": len(ov.get(h, []))})

    # Chiều ngược lại: script nhóm phủ được bao nhiêu phần bộ CIS mà Wazuh SCA kiểm
    covered = {str(v["sca_check"]) for v in tmap.values() if v.get("sca_check")}
    cover = []
    for h in hosts:
        checks = sca.get(h, {})
        if not checks:
            continue
        fails = [cid for cid, r in checks.items() if r == "failed"]
        cover.append({"host": h, "policy": sca_meta.get(next(iter(checks)), {}).get("policy", ""), "total": len(checks),
                      "rule_checks": sum(1 for cid in checks if cid in covered), "fails": len(fails),
                      "fails_covered": sum(1 for cid in fails if cid in covered)})

    with open(run / "eval_tools.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    sym = {"flag": "✓ báo lỗi", "ok": "– đạt", "no_check": "· không có kiểm tra", "no_data": "? không có dữ liệu"}
    L = [f"# So sánh phát hiện: riêng lẻ và kết hợp — lần quét {run.name}", "",
         f"OpenVAS: {ov_meta.get('scan_start') or 'không có'} → {ov_meta.get('scan_end') or ''}", "",
         "## Tổng hợp (bỏ các trường hợp đáp án lỗi thời)", "",
         "| Tổ hợp | TP | FN | FP | TN | Tỷ lệ phát hiện | Độ phủ kiểm tra |", "|---|---|---|---|---|---|---|"]
    for s in summary:
        L.append(f'| {s["to_hop"]} | {s["TP"]} | {s["FN"]} | {s["FP"]} | {s["TN"]} | '
                 f'{"" if s["ty_le_phat_hien"] is None else f"{s["ty_le_phat_hien"]:.0%}"} | {s["do_phu_kiem_tra"]} |')
    L += ["", "## Số mục mỗi nguồn báo lỗi (khối lượng người quản trị phải đọc)", "",
          "| Máy | Script | Wazuh SCA | Lynis (cảnh báo + gợi ý) | OpenVAS |", "|---|---|---|---|---|"]
    for n in noise:
        L.append(f'| {n["host"]} | {n["script"]} | {n["sca"]} | {n["lynis"]} | {n["openvas"]} |')
    L += ["", "## Độ phủ CIS của script nhóm (chiều ngược lại)", "",
          "| Máy | Policy CIS (Wazuh) | Số check CIS | Script nhóm có luật tương ứng | SCA báo lỗi | Trong đó script nhóm cũng kiểm |",
          "|---|---|---|---|---|---|"]
    for c in cover:
        L.append(f'| {c["host"]} | {c["policy"]} | {c["total"]} | {c["rule_checks"]} ({c["rule_checks"] / c["total"]:.0%}) | '
                 f'{c["fails"]} | {c["fails_covered"]} ({c["fails_covered"] / max(1, c["fails"]):.0%}) |')
    L += ["", "## Từng trường hợp", "", "| Case | Máy | Luật | CIS | Đáp án | Script | SCA | Lynis | OpenVAS |",
          "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        mark = " (lỗi thời)" if r["stale"] else ""
        L.append(f'| {r["case"]}{mark} | {r["host"]} | {r["rule"]} | {r["cis"]} | {r["expected"]} | '
                 + " | ".join(sym[r[s]] for s in SOURCES) + " |")
    if STALE:
        L += ["", "Đáp án lỗi thời: " + "; ".join(f"{k}: {v}" for k, v in STALE.items())]
    (run / "eval_tools.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L[:12 + len(summary) + 4 + len(noise)]))
    print(f"\n-> {run / 'eval_tools.md'}\n-> {run / 'eval_tools.csv'}")


if __name__ == "__main__":
    main()
