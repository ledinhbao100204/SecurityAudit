# Chấm lại agent trên hệ thống hiện tại: chấp nhận cả mã luật cũ lẫn mã mục CIS (WZ-<sca_check>)
# cho cùng một trường hợp đáp án. Chỉ đọc dữ liệu đã lưu, không gọi API.
import csv, json, sys, random, statistics
from pathlib import Path
import yaml
sys.path.insert(0, "src")
from secaudit.evaluate import _kendall_tau

gt = list(csv.DictReader(open("lab/ground_truth.csv", encoding="utf-8")))
tmap = yaml.safe_load(open("lab/gt_tool_map.yaml", encoding="utf-8"))["rules"]
exp = yaml.safe_load(open("lab/expected_chains.yaml", encoding="utf-8"))
pchains = yaml.safe_load(open("lab/priority_chains.yaml", encoding="utf-8"))["chains"]
FAIL = {g["case_id"]: g for g in gt if g["expected_status"] == "FAIL"}
OLD = {f"{g['host']}:{g['rule_id']}": cid for cid, g in FAIL.items()}
alias, alias_of = {}, {}
for cid, g in FAIL.items():
    fids = {f"{g['host']}:{g['rule_id']}"}
    sc = str((tmap.get(g["rule_id"]) or {}).get("sca_check") or "")
    if sc:
        fids.add(f"{g['host']}:WZ-{sc}")
    alias_of[cid] = fids
    for f in fids:
        alias[f] = cid


def walk(items, chains):
    fixed, k_all, at, cut = set(), None, {}, 0
    for i, c in enumerate(items, 1):
        if c:
            fixed.add(c)
        cut = sum(1 for ch in chains if any(any(x in fixed for x in st) for st in ch["steps"]))
        if i in (3, 5, 10):
            at[i] = cut
        if k_all is None and cut == len(chains):
            k_all = i
    for k in (3, 5, 10):
        at.setdefault(k, cut)
    return at, k_all


def chains_found(asm, mapping):
    res = []
    for ch in exp["chains"]:
        exp_c = {f for st in ch["steps"] for f in st.get("findings", []) if f in FAIL}
        hosts = [st["host"].split("->")[0].strip() for st in ch["steps"]]
        first, last = hosts[0], hosts[-1]
        best = 0.0
        for ac in asm.get("chains", []):
            ah = [ac.get("entry_point")] + [s.get("host") for s in ac.get("steps", [])]
            got = {mapping.get(f) for s in ac.get("steps", []) for f in s.get("finding_ids", [])} - {None}
            if first in ah and last in ah and ah.index(first) <= len(ah) - 1 - ah[::-1].index(last):
                best = max(best, len(got & exp_c) / len(exp_c))
        res.append((ch["id"], round(best, 2)))
    return res


def score_agent(p):
    a = json.loads(p.read_text(encoding="utf-8"))
    if a.get("status") != "completed":
        return {"status": a.get("status")}
    tp = a.get("top_priorities") or []
    prio = [alias.get(f) for f in tp]
    old = [OLD.get(f) for f in tp]
    at, k = walk(prio, pchains)
    _, k_old = walk(old, pchains)
    cf, cf_old = chains_found(a, alias), chains_found(a, OLD)
    by = {it["finding_id"]: it for h in a.get("hosts", {}).values() for it in h.get("findings", [])}
    J = []
    for cid, g in FAIL.items():
        it = next((by[f] for f in alias_of[cid] if f in by), None)
        e = {t for t in g["attack_techniques"].split(";") if t}
        if it:
            s = set(it.get("attack_techniques", []))
            if s | e:
                J.append(len(s & e) / len(s | e))
    cov = sum(1 for cid in FAIL if any(f in by for f in alias_of[cid]))
    return {"status": "completed", "steps": a.get("steps"), "repairs": a.get("repairs"),
            "k_all": k, "k_all_old": k_old,
            "tau": _kendall_tau([c for c in prio if c], exp["expected_priority"]),
            "tau_old": _kendall_tau([c for c in old if c], exp["expected_priority"]),
            "chains": sum(1 for _, m in cf if m >= 0.5), "chains_old": sum(1 for _, m in cf_old if m >= 0.5),
            "chain_match": cf, "jacc": round(sum(J) / len(J), 3) if J else None,
            "gt_assessed": f"{cov}/{len(FAIL)}", "at": at, "prio_gt": [c for c in prio if c][:12],
            "n_prio": len(tp)}


def tier1(run):
    res = json.loads((run / "results.json").read_text(encoding="utf-8"))
    items = []
    for h in res["hosts"]:
        hid = h["asset"]["id"]
        for r in h["results"]:
            if r["status"] == "FAIL" and r.get("risk"):
                items.append((r["risk"]["score"], f"{hid}:{r['rule_id']}"))
        w = (h.get("sources") or {}).get("wazuh") or {}
        for c in w.get("failed") or []:
            if c.get("risk") and c.get("level1") is not False:
                items.append((c["risk"]["score"], f"{hid}:{c['id']}"))
    return items


run = Path(sys.argv[1])
out = {"run": run.name}
it = tier1(run)
rng = random.Random(20261209)
ks = []
for _ in range(2000):
    lst = sorted(it, key=lambda x: (-x[0], rng.random()))
    _, k = walk([alias.get(f) for _, f in lst], pchains)
    ks.append(k if k else 10 ** 6)
out["tier1"] = {"n": len(it), "k_mean": round(statistics.mean(ks), 1), "k_min": min(ks), "k_max": max(ks),
                "gt_in_list": sorted({alias.get(f) for _, f in it} - {None})}
for d in sorted((run / "agent").glob("*")):
    if (d / "assessment.json").exists():
        out[d.name] = score_agent(d / "assessment.json")
print(json.dumps(out, ensure_ascii=False, indent=1))
