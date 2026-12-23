"""Đọc dữ liệu các lần kiểm toán cho giao diện web (chỉ đọc file trong runs/, không gọi API)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import yaml

BANDS = ("critical", "high", "medium", "low")
BAND_VI = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}
ZONE_ORDER = ["internet", "dmz", "office", "management", "internal", "data"]
ZONE_VI = {"internet": "Internet", "dmz": "DMZ", "office": "Văn phòng", "management": "Quản trị",
           "internal": "Nội bộ (dữ liệu)", "data": "Dữ liệu"}


def _json(p: Path) -> Optional[dict]:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


@lru_cache(maxsize=256)
def _results_cached(path: str, mtime: float) -> Optional[dict]:
    return _json(Path(path))


def results(run: Path) -> Optional[dict]:
    p = run / "results.json"
    return _results_cached(str(p), p.stat().st_mtime) if p.exists() else None


def run_label(name: str) -> str:
    """20261125T041427Z-97f4 -> 25/11 11:14 (giờ VN)."""
    from datetime import datetime, timedelta, timezone
    try:
        t = datetime.strptime(name[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc) + timedelta(hours=7)
        return t.strftime("%d/%m %H:%M") + (f" ({name[22:]})" if len(name) > 21 else "")
    except ValueError:
        return name


def list_runs(runs_dir: Path) -> list[Path]:
    if not runs_dir.exists():
        return []
    return sorted((p for p in runs_dir.glob("2*") if (p / "results.json").exists()), key=lambda p: p.name, reverse=True)


def agent_runs(run: Path) -> list[dict[str, Any]]:
    out = []
    for d in sorted((run / "agent").glob("*")) if (run / "agent").exists() else []:
        a = _json(d / "assessment.json")
        if not a:
            continue
        ev = _json(d / "evaluation.json") or {}
        out.append({
            "dir": d.name, "model": a.get("model"), "status": a.get("status"), "steps": a.get("steps"),
            "repairs": a.get("repairs"), "duration_s": a.get("duration_s"),
            "cost": (a.get("usage") or {}).get("cost_usd"), "created": a.get("created_at"),
            "chains": len(a.get("chains") or []), "event": a.get("event"),
            "has_report": (d / "bao_cao.html").exists(), "has_log": (d / "agent.html").exists(),
            "jaccard": ev.get("attack_mean_jaccard"), "kendall": ev.get("priority_kendall_tau"),
            "chains_found": ev.get("chains_found"), "chains_expected": ev.get("chains_expected"),
            "top3": ev.get("priority_top3_overlap"), "adjustments": ev.get("adjustments"),
        })
    return out


def latest_agent(run: Path) -> Optional[tuple[Path, dict]]:
    ds = [d for d in (run / "agent").glob("*") if (d / "assessment.json").exists()] if (run / "agent").exists() else []
    ds = [d for d in ds if (_json(d / "assessment.json") or {}).get("status") == "completed"]
    if not ds:
        return None
    d = max(ds, key=lambda x: (x / "assessment.json").stat().st_mtime)
    return d, _json(d / "assessment.json") or {}


def sources_of(run: Path) -> list[str]:
    s = ["Tầng 1"]
    r = results(run) or {}
    if any(((h.get("sources") or {}).get("lynis")) for h in r.get("hosts", [])):
        s.append("Lynis")
    if (run / "sources" / "openvas.json").exists():
        s.append("OpenVAS")
    if (run / "sources" / "wazuh.json").exists():
        s.append("Wazuh SCA")
    return s


_CAT: list = []


def _cat():
    """Danh mục 703 mục (nạp một lần) để chấm điểm tuân thủ gộp."""
    if not _CAT:
        from ..baocao import Catalog
        _CAT.append(Catalog())
    return _CAT[0]


def _comp(h: dict) -> dict[str, Any]:
    from ..baocao import host_compliance
    return host_compliance(h, _cat())


def _cis_of(h: dict) -> Optional[dict[str, Any]]:
    """Điểm CIS của một máy từ results.json (Wazuh SCA đã hiệu chỉnh + gắn nhãn danh mục)."""
    wz = (h.get("sources") or {}).get("wazuh")
    c = wz.get("cis") if isinstance(wz, dict) else None
    if not c:
        return None
    w = c.get("weighted") or {}
    adj = c.get("adjustments")
    return {"raw": c.get("raw"), "adjusted": c.get("adjusted"), "n_adj": len(adj) if isinstance(adj, list) else 0,
            "weighted": w.get("score"), "l1": (c.get("level1") or {}).get("score"), "l1w": w.get("level1"),
            "scan_age": wz.get("scan_age_hours"), "scan_end": wz.get("scan_end")}


def _base_of(h: dict) -> Optional[dict[str, Any]]:
    b = (h.get("sources") or {}).get("baseline")
    if not isinstance(b, dict) or b.get("score") is None:
        return None
    return {k: b.get(k) for k in ("reference", "score", "cis_score", "rules_score", "gap_count")}


def _mean(xs: list) -> Optional[float]:
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 1) if xs else None


def run_summary(run: Path) -> dict[str, Any]:
    r = results(run) or {}
    sm = r.get("summary") or {}
    ev = _json(run / "evaluation.json") or {}
    det = ev.get("detection") or {}
    return {
        "name": run.name, "label": run_label(run.name), "compliance": sm.get("compliance"),
        "findings": sm.get("findings_total"), "bands": sm.get("band_counts") or {},
        "hosts": len(r.get("hosts") or []), "sources": sources_of(run), "agents": agent_runs(run),
        "precision": det.get("precision"), "recall": det.get("recall"),
        "scenario": "B" if run.name.endswith("-B") else "A",
        **_fleet_cis(r.get("hosts") or []),
    }


def _fleet_cis(hosts: list[dict]) -> dict[str, Any]:
    cis = [(((h.get("asset") or {}).get("id")), _cis_of(h)) for h in hosts]
    cis = [(i, c) for i, c in cis if c and c.get("l1") is not None]
    base = [(((h.get("asset") or {}).get("id")), _base_of(h)) for h in hosts]
    ref = next((b["reference"] for _, b in base if b), None)
    tgt = [(i, b["score"]) for i, b in base if b and i != b.get("reference")]
    from ..baocao import fleet_compliance
    fl = fleet_compliance(hosts, {((h.get("asset") or {}).get("id")): _comp(h) for h in hosts}) if hosts else {}
    return {"score": fl.get("score"), "all_bands": fl.get("bands"), "all_failed": fl.get("failed"),
            "high_plus": fl.get("high_plus"), "level2_failed": fl.get("level2_failed"),
            "host_ids": sorted(((h.get("asset") or {}).get("id")) for h in hosts),
            "cis_l1": _mean([c["l1"] for _, c in cis]), "cis_l1w": _mean([c["l1w"] for _, c in cis]),
            "cis_raw": _mean([c["raw"] for _, c in cis]), "cis_n": len(cis), "cis_adj": sum(c["n_adj"] for _, c in cis),
            "base_ref": ref, "base_avg": _mean([v for _, v in tgt]), "base_min": min(tgt, key=lambda x: x[1]) if tgt else None,
            "stale": [i for i, c in cis if (c.get("scan_age") or 0) > 12]}


def host_rows(run: Path) -> list[dict[str, Any]]:
    """Mỗi máy: điểm, số phát hiện theo mức (tầng 1) và theo agent (nếu có), nguồn ngoài."""
    r = results(run) or {}
    la = latest_agent(run)
    a = la[1] if la else {}
    wz = _json(run / "sources" / "wazuh.json") or {}
    wz_by = {}
    for ag in (wz.get("agents") or {}).values():
        pol = (ag.get("policies") or [{}])[0]
        wz_by[ag.get("name")] = {"score": pol.get("score"), "fail": pol.get("fail"), "pass": pol.get("pass")}
    ov = _json(run / "sources" / "openvas.json") or {}
    ov_by = {}
    for ip, h in (ov.get("hosts") or {}).items():
        ov_by[ip] = sum(1 for x in h.get("results") or [] if x.get("threat") in ("Critical", "High"))
    rows = []
    for h in r.get("hosts") or []:
        asset = h.get("asset") or {}
        hid = asset.get("id")
        t1 = {b: 0 for b in BANDS}
        fails = [f for f in h.get("results") or [] if f.get("status") == "FAIL"]
        for f in fails:
            b = (f.get("risk") or {}).get("band")
            if b in t1:
                t1[b] += 1
        ag = {b: 0 for b in BANDS}
        for it in ((a.get("hosts") or {}).get(hid) or {}).get("findings") or []:
            if it.get("band") in ag:
                ag[it["band"]] += 1
        worst_t1 = next((b for b in BANDS if t1[b]), None)
        worst_ag = next((b for b in BANDS if ag[b]), None) if any(ag.values()) else None
        rows.append({
            "id": hid, "address": asset.get("address"), "zone": asset.get("zone"), "role": asset.get("role"),
            "os": asset.get("os"), "criticality": asset.get("criticality"), "exposure": asset.get("exposure"),
            "status": (h.get("collection") or {}).get("status"),
            "compliance": (h.get("score") or {}).get("compliance"), "findings": len(fails),
            "t1": t1, "agent": ag if worst_ag else None, "worst": worst_ag or worst_t1,
            "wazuh": wz_by.get(hid), "openvas": ov_by.get(asset.get("address")),
            "cis": _cis_of(h), "base": _base_of(h), "comp": _comp(h),
        })
    return rows


def network_map(root: Path, policy_file: Path, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Toạ độ để vẽ sơ đồ mạng SVG: cột theo vùng, máy tô màu theo mức rủi ro cao nhất, mũi tên theo luồng cho phép."""
    pol = yaml.safe_load(policy_file.read_text(encoding="utf-8")) if policy_file.exists() else {}
    by_id = {r["id"]: r for r in rows}
    zones = [z for z in ZONE_ORDER if z == "internet" or any(r["zone"] == z for r in rows)]
    zones += sorted({r["zone"] for r in rows if r["zone"] and r["zone"] not in zones})
    W, colw, top, boxh, gap = 900, 0, 46, 52, 16
    colw = W // len(zones)
    nodes: dict[str, dict] = {}
    zone_boxes = []
    for zi, z in enumerate(zones):
        x = zi * colw + 10
        members = [r for r in rows if r["zone"] == z] if z != "internet" else [{"id": "internet", "worst": None}]
        zone_boxes.append({"x": x, "w": colw - 20, "name": ZONE_VI.get(z, z), "h": top + len(members) * (boxh + gap) + 6})
        for mi, m in enumerate(members):
            nodes[m["id"]] = {"x": x + 14, "y": top + mi * (boxh + gap), "w": colw - 48, "h": boxh,
                              "id": m["id"], "band": m.get("worst"),
                              "sub": (by_id.get(m["id"]) or {}).get("address") or ("" if m["id"] != "internet" else "bên ngoài")}
    height = max((zb["h"] for zb in zone_boxes), default=200) + 20

    def ends(v: Any) -> list[str]:
        vs = v if isinstance(v, list) else [v]
        out = []
        for x in vs:
            if x in nodes:
                out.append(x)
            else:                                  # tên vùng
                out += [r["id"] for r in rows if r["zone"] == x and r["id"] in nodes]
        return out

    edges = []
    for f in (pol or {}).get("flows") or []:
        for s in ends(f.get("from")):
            for t in ends(f.get("to")):
                if s == t:
                    continue
                a, b = nodes[s], nodes[t]
                x1 = a["x"] + a["w"] if b["x"] > a["x"] else a["x"]
                x2 = b["x"] if b["x"] > a["x"] else b["x"] + b["w"]
                if b["x"] == a["x"]:
                    x1 = x2 = a["x"] + a["w"]
                edges.append({"id": f.get("id"), "x1": x1, "y1": a["y"] + a["h"] / 2, "x2": x2, "y2": b["y"] + b["h"] / 2,
                              "ports": ",".join(str(p) for p in f.get("ports") or []), "purpose": f.get("purpose", "")})
    return {"w": W, "h": height, "zones": zone_boxes, "nodes": list(nodes.values()), "edges": edges}


def chains(run: Path) -> list[dict[str, Any]]:
    la = latest_agent(run)
    if not la:
        return []
    return [{"id": c.get("id"), "name": c.get("name"), "band": c.get("band"), "entry": c.get("entry_point"),
             "target": c.get("target"), "path": _dedupe([c.get("entry_point")] + [s.get("host") for s in c.get("steps") or []]),
             "break_points": c.get("break_points") or []} for c in la[1].get("chains") or []]


def _dedupe(xs: list) -> list:
    out = []
    for x in xs:
        if not out or out[-1] != x:
            out.append(x)
    return out


def alerts(state_dir: Path, limit: int = 300) -> list[dict[str, Any]]:
    p = state_dir / "alerts.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out[::-1]


def job_event_results(history: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """id việc -> kết quả event_assessment (để trang cảnh báo hiện kết luận của agent)."""
    return {j["id"]: ((j.get("result") or {}).get("agent") or {}) for j in history if j.get("kind") == "alert"}


def all_experiments(runs_dir: Path) -> list[dict[str, Any]]:
    rows = []
    for run in list_runs(runs_dir):
        for a in agent_runs(run):
            if a["jaccard"] is None and a["kendall"] is None:
                continue
            rows.append({**a, "run": run.name, "run_label": run_label(run.name),
                         "scenario": "B" if run.name.endswith("-B") else "A", "trigger": "cảnh báo" if a["event"] else ""})
    return rows


def ab_compares(runs_dir: Path) -> list[dict[str, Any]]:
    """Kết quả `secaudit agent-compare` (compare.json trong thư mục agent của kịch bản B), mới nhất trước."""
    out = []
    for p in sorted(runs_dir.glob("2*/agent/*/compare.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        c = _json(p)
        if not c:
            continue
        c["run"], c["dir"] = p.parent.parent.parent.name, p.parent.name
        c["a_name"] = Path(c["a"]["dir"]).name
        c["model"] = c.get("b", {}).get("model") or ""
        out.append(c)
    return out


def ab_summary(compares: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Trung bình theo mô hình trên mọi cặp A/B của lần quét mới nhất có so sánh (tránh lấy một cặp ngẫu nhiên)."""
    if not compares:
        return []
    run = compares[0]["run"]
    groups: dict[str, list[dict[str, Any]]] = {}
    for c in compares:
        if c["run"] == run and c.get("agent_shift_accuracy") is not None:
            groups.setdefault(c["model"], []).append(c)
    out = []
    for model, cs in sorted(groups.items()):
        acc = [c["agent_shift_accuracy"] for c in cs]
        net = [c["network_only"] for c in cs]
        out.append({"model": model, "n": len(cs), "mean": sum(acc) / len(acc), "min": min(acc), "max": max(acc),
                    "tier1": cs[0]["tier1_shift_accuracy"],
                    "net_ok": sum(x["agent_ok"] for x in net), "net_n": sum(x["n"] for x in net),
                    "tau": sum(c["agent_priority_tau_a_vs_b"] or 0 for c in cs) / len(cs)})
    return out


def rule_hosts(run: Optional[Path], rule_id: str) -> list[dict[str, Any]]:
    """Trạng thái của một quy tắc trên từng máy ở một lần quét (PASS/FAIL, thông điệp, mức rủi ro, bằng chứng)."""
    r = results(run) if run else None
    out = []
    for h in (r or {}).get("hosts") or []:
        for x in h.get("results") or []:
            if x.get("rule_id") == rule_id:
                out.append({"host": (h.get("asset") or {}).get("id"), "status": x.get("status"),
                            "message": x.get("message"), "band": (x.get("risk") or {}).get("band"),
                            "score": (x.get("risk") or {}).get("score"), "evidence": x.get("evidence") or {}})
    return out


def agent_item(run: Optional[Path], finding_id: str) -> Optional[dict[str, Any]]:
    la = latest_agent(run) if run else None
    if not la:
        return None
    host = finding_id.split(":")[0]
    for it in ((la[1].get("hosts") or {}).get(host) or {}).get("findings") or []:
        if it.get("finding_id") == finding_id:
            return {**it, "agent_dir": la[0].name}
    return None


def expected_shift(root: Path, finding_id: str) -> Optional[dict[str, Any]]:
    p = root / "lab" / "scenarios" / "b" / "expected_shift.yaml"
    if not p.exists():
        return None
    for e in (yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("shifts") or []:
        if e.get("finding") == finding_id:
            return e
    return None


def host_detail(run: Path, host: str, policy_file: Path) -> Optional[dict[str, Any]]:
    """Mọi thứ về một máy trong một lần quét: tài sản, lỗi (tầng 1 + agent), nguồn ngoài, luồng mạng, chuỗi đi qua."""
    r = results(run) or {}
    h = next((x for x in r.get("hosts") or [] if (x.get("asset") or {}).get("id") == host), None)
    if not h:
        return None
    la = latest_agent(run)
    ag = {it["finding_id"]: it for it in (((la[1].get("hosts") or {}).get(host) or {}).get("findings") or [])} if la else {}
    rows, counts = [], {"PASS": 0, "FAIL": 0, "ERROR": 0, "NOT_APPLICABLE": 0}
    for x in h.get("results") or []:
        counts[x.get("status")] = counts.get(x.get("status"), 0) + 1
        if x.get("status") != "FAIL":
            continue
        fid = f"{host}:{x['rule_id']}"
        a = ag.get(fid)
        risk = x.get("risk") or {}
        rows.append({"fid": fid, "rule": x["rule_id"], "title": x.get("title"), "message": x.get("message"),
                     "t1_band": risk.get("band"), "t1_score": risk.get("score"),
                     "ag_band": a.get("band") if a else None,
                     "ag_score": a["likelihood"] * a["impact"] if a else None,
                     "adjust": a.get("adjustment") if a else None, "agree": a.get("source_agreement") if a else None,
                     "why": a.get("explanation") if a else None})
    oth = {o.get("test_id"): o for o in ((((la[1].get("hosts") or {}).get(host) or {}).get("other_source_issues")) or [])} if la else {}
    cat = _cat()
    wzs = (h.get("sources") or {}).get("wazuh") or {}
    pols = {p.get("policy_id") for p in wzs.get("policies", [])}
    for c in wzs.get("failed", []):
        risk = c.get("risk") or {}
        if c.get("level1") is False or risk.get("band") not in ("critical", "high"):
            continue
        e = cat.get(pols, c["id"])
        o = oth.get(c["id"]) or {}
        rows.append({"fid": f"{host}:{c['id']}", "rule": c["id"], "cis": c.get("cis"), "kind": "cis",
                     "title": e.get("title_vi") or c.get("title"),
                     "message": c.get("evidence") if c.get("adjusted_by") else "Wazuh SCA: không đạt",
                     "adjusted": c.get("adjusted_by"), "t1_band": risk.get("band"), "t1_score": risk.get("score"),
                     "ag_band": o.get("band"), "ag_score": None, "adjust": None, "agree": None, "why": o.get("assessment")})
    rows.sort(key=lambda z: -((z["ag_score"] if z["ag_score"] is not None else z["t1_score"]) or 0))
    pol = yaml.safe_load(policy_file.read_text(encoding="utf-8")) if policy_file.exists() else {}
    zone = (h.get("asset") or {}).get("zone")

    def hit(v: Any) -> bool:
        vs = v if isinstance(v, list) else [v]
        return host in vs or zone in vs

    mon = {"auditor-01", "tools-01"}           # luồng của chính hệ thống giám sát: không phải bề mặt tấn công nghiệp vụ
    is_mon = lambda v: set(v if isinstance(v, list) else [v]) <= mon   # noqa: E731
    flows_in = [f for f in (pol or {}).get("flows") or [] if hit(f.get("to")) and not is_mon(f.get("from"))]
    flows_out = [f for f in (pol or {}).get("flows") or [] if hit(f.get("from")) and not is_mon(f.get("to"))]
    src = h.get("sources") or {}
    wz = src.get("wazuh") or {}
    ov = src.get("openvas") or {}
    return {
        "cis": _cis_of(h), "base": _base_of(h), "comp": _comp(h), "asset": h.get("asset") or {}, "collection": h.get("collection") or {}, "score": h.get("score") or {},
        "rows": rows, "counts": counts, "flows_in": flows_in, "flows_out": flows_out,
        "chains": [c for c in chains(run) if host in c["path"]],
        "wazuh": {"policies": wz.get("policies") or [], "counts": wz.get("counts") or {},
                  "failed": len(wz.get("failed") or []), "firewall": wz.get("firewall_choice"),
                  "scan_end": wz.get("scan_end")} if wz.get("present") else None,
        "openvas": {"counts": ov.get("counts") or {}, "max": ov.get("max_severity"),
                    "auth": ov.get("auth"), "top": (ov.get("results") or [])[:8]} if ov.get("present") else None,
        "agent_dir": la[0].name if la else None,
    }
