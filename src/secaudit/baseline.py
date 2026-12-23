"""Chuẩn so sánh nội bộ: máy đã hardening (golden-01) được coi là 100 điểm.

Từ 06/12/2026, golden-01 được gia cố theo CIS Ubuntu 24.04 L1 (Wazuh SCA: L1 96,8%) và đạt toàn bộ luật bổ sung.
`secaudit baseline <run>` chụp lại các mục golden-01 ĐẠT trong lần chạy đó (check CIS của Wazuh + luật của Auditor)
vào lab/baseline_golden.json. Mỗi máy khác được chấm:

    điểm so với chuẩn = tổng trọng số các mục chuẩn mà máy cũng đạt / tổng trọng số các mục chuẩn được đánh giá trên máy

trọng số theo mức độ (thấp 1, trung bình 2, cao 4, nghiêm trọng 8; mức độ check CIS lấy từ danh mục 703 luật).
Mục golden-01 cũng không đạt (L2 chưa áp dụng, check mâu thuẫn của policy) không được tính, nên golden-01 = 100.
Danh sách "lệch chuẩn" = các mục golden-01 đạt mà máy này không đạt, xếp theo trọng số rồi rủi ro.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .scoring import SEVERITY_WEIGHT

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "lab" / "baseline_golden.json"


def _host(result: Any, host: str) -> Any:
    for h in result.hosts:
        if h.asset.id == host:
            return h
    raise KeyError(f"Lần chạy không có máy {host}")


def build(result: Any, host: str = "golden-01") -> dict[str, Any]:
    h = _host(result, host)
    wz = h.sources.get("wazuh") or {}
    pols = [p.get("policy_id") for p in wz.get("policies", [])]
    return {
        "host": host, "run_id": result.run_id, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rules_passed": sorted(r.rule_id for r in h.results if r.status == "PASS"),
        "cis_policy": pols[0] if pols else None,
        "cis_passed": sorted(str(x["id"]) for x in wz.get("passed", [])),
        "cis_summary": (wz.get("cis") or {}).get("level1"),
        "note": "Máy chuẩn đã hardening theo CIS L1; các mục máy chuẩn không đạt không được tính điểm.",
    }


def save(base: dict[str, Any], path: Path = DEFAULT_PATH) -> Path:
    path.write_text(json.dumps(base, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def load(path: Path = DEFAULT_PATH) -> Optional[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _cis_severity(policy: str, cid: str, cat: dict[str, Any]) -> str:
    e = (cat.get(policy) or {}).get(cid.replace("WZ-", ""))
    return (e or {}).get("severity") or "medium"


def compute(h: Any, base: dict[str, Any], cat: dict[str, Any]) -> Optional[dict[str, Any]]:
    if h.asset.os_family != "linux":          # chuẩn là máy Ubuntu: không so máy Windows
        return None
    rset = set(base.get("rules_passed") or [])
    items: list[tuple[str, bool, str, dict[str, Any]]] = []   # (nhóm, đạt?, mức độ, mô tả)
    for r in h.results:
        if r.rule_id in rset and r.status in ("PASS", "FAIL"):
            items.append(("rule", r.status == "PASS", r.severity,
                          {"id": r.rule_id, "title": r.title, "severity": r.severity,
                           "risk": r.risk.model_dump() if r.risk else None}))
    wz = h.sources.get("wazuh") or {}
    pols = [p.get("policy_id") for p in wz.get("policies", [])]
    cis_ok = bool(wz) and base.get("cis_policy") in pols
    if cis_ok:
        cset, pol = set(base.get("cis_passed") or []), base["cis_policy"]
        for kind in ("passed", "failed"):
            for x in wz.get(kind, []):
                if str(x["id"]) in cset:
                    sev = x.get("severity") or _cis_severity(pol, str(x["id"]), cat)
                    items.append(("cis", kind == "passed", sev,
                                  {"id": str(x["id"]), "cis": x.get("cis"), "title": x.get("title"), "severity": sev,
                                   "risk": x.get("risk")}))

    def score(group: Optional[str]) -> Optional[float]:
        sel = [i for i in items if group is None or i[0] == group]
        tot = sum(SEVERITY_WEIGHT.get(s, 2) for _, _, s, _ in sel)
        ok = sum(SEVERITY_WEIGHT.get(s, 2) for _, p, s, _ in sel if p)
        return round(100 * ok / tot, 1) if tot else None

    gaps = [dict(d, source=g) for g, p, s, d in items if not p]
    gaps.sort(key=lambda d: (-SEVERITY_WEIGHT.get(d.get("severity") or "medium", 2),
                             -((d.get("risk") or {}).get("score") or 0), str(d["id"])))
    return {"reference": base.get("host"), "reference_run": base.get("run_id"),
            "score": score(None), "cis_score": score("cis") if cis_ok else None, "rules_score": score("rule"),
            "evaluated": len(items), "gap_count": len(gaps), "gaps": gaps[:40],
            "note": None if cis_ok else "chưa có kết quả Wazuh SCA cùng policy: điểm chỉ gồm luật bổ sung"}


def attach(result: Any, path: Path = DEFAULT_PATH) -> int:
    base = load(path)
    if not base:
        return 0
    from .wazuh import load_catalog
    cat = load_catalog() or {}
    n = 0
    for h in result.hosts:
        b = compute(h, base, cat)
        if b is not None:
            h.sources["baseline"] = b
            n += 1
    return n
