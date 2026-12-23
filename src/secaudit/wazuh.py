"""Nhập kết quả Wazuh SCA (Security Configuration Assessment) làm nguồn đánh giá cấu hình độc lập.

Chỉ dùng phần SCA của Wazuh (chính sách CIS chạy bằng agent trên từng máy), không dùng cảnh báo/SIEM.
Dữ liệu lấy qua Wazuh server API (cổng 55000), chỉ gọi GET sau bước xác thực:
  POST /security/user/authenticate      -> JWT
  GET  /agents                          -> danh sách agent (id, tên, IP, hệ điều hành)
  GET  /sca/{agent_id}                  -> các policy đã quét (điểm, số pass/fail)
  GET  /sca/{agent_id}/checks/{policy}  -> từng check (kết quả, mã CIS, rationale, remediation)

Bản xuất gốc được lưu nguyên vào runs/<id>/sources/wazuh_raw.json để dựng lại mà không cần API; bản đã chuẩn hoá
ở sources/wazuh.json; bản gọn gắn vào HostResult.sources['wazuh'] cho agent và báo cáo.
"""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .models import Inventory, RunResult

RAW_FILE = Path("sources") / "wazuh_raw.json"
SOURCE_FILE = Path("sources") / "wazuh.json"
RESULTS = {"passed": "passed", "pass": "passed", "failed": "failed", "fail": "failed",
           "not applicable": "not_applicable", "not_applicable": "not_applicable", "invalid": "not_applicable"}


class WazuhError(ValueError):
    pass


def wz_id(check_id: Any) -> str:
    return f"WZ-{check_id}"


def _clip(s: Any, n: int) -> str:
    t = " ".join(str(s or "").split())
    return t if len(t) <= n else t[: n - 1] + "…"


# -----------------------------------------------------------------------------
# Lấy dữ liệu qua API
# -----------------------------------------------------------------------------
class WazuhAPI:
    def __init__(self, url: str, user: str, password: str, verify_tls: bool = False, timeout: int = 30):
        self.url = url.rstrip("/")
        self.ctx = ssl.create_default_context()
        if not verify_tls:                      # lab: manager dùng chứng chỉ tự ký
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.timeout = timeout
        self.token = self._auth(user, password)

    def _open(self, req: urllib.request.Request) -> bytes:
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            raise WazuhError(f"Wazuh API {req.full_url} trả lỗi {e.code}: {e.read()[:300]!r}") from e
        except (urllib.error.URLError, OSError) as e:
            raise WazuhError(f"Không kết nối được Wazuh API {self.url}: {e}") from e

    def _auth(self, user: str, password: str) -> str:
        req = urllib.request.Request(self.url + "/security/user/authenticate?raw=true", method="POST")
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
        tok = self._open(req).decode().strip()
        if not tok or tok.startswith("{"):
            raise WazuhError(f"Xác thực Wazuh API thất bại: {tok[:200]}")
        return tok

    def get(self, path: str, **params: Any) -> dict[str, Any]:
        q = ("?" + urllib.parse.urlencode(params)) if params else ""
        req = urllib.request.Request(self.url + path + q)
        req.add_header("Authorization", "Bearer " + self.token)
        body = json.loads(self._open(req))
        if body.get("error") not in (0, None):
            raise WazuhError(f"Wazuh API {path}: {body.get('message')}")
        return body.get("data") or {}

    def items(self, path: str, page: int = 500, **params: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        while True:
            d = self.get(path, limit=page, offset=len(out), **params)
            got = d.get("affected_items") or []
            out += got
            if not got or len(out) >= int(d.get("total_affected_items") or 0):
                return out


def fetch(api: WazuhAPI, log=lambda m: None) -> dict[str, Any]:
    """Lấy toàn bộ dữ liệu SCA của mọi agent (bỏ agent 000 là chính manager)."""
    agents = list(api.items("/agents"))   # gồm cả manager 000 (tools-01, thí nghiệm ý 4)
    sca: dict[str, Any] = {}
    for a in agents:
        aid = str(a["id"])
        pols = api.items(f"/sca/{aid}")
        checks = {p["policy_id"]: api.items(f"/sca/{aid}/checks/{p['policy_id']}") for p in pols}
        log(f"  agent {aid} {a.get('name')}: {len(pols)} policy, {sum(len(v) for v in checks.values())} check")
        sca[aid] = {"policies": pols, "checks": checks}
    return {"fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "api": api.url,
            "agents": agents, "sca": sca}


# -----------------------------------------------------------------------------
# Chuẩn hoá
# -----------------------------------------------------------------------------
def _compliance(c: Any) -> dict[str, list[str]]:
    """API trả compliance dạng [{key, value}] (value có thể nhiều mã cách nhau dấu phẩy) hoặc dict."""
    out: dict[str, list[str]] = {}
    pairs = c.items() if isinstance(c, dict) else ((x.get("key"), x.get("value")) for x in (c or []) if isinstance(x, dict))
    for k, v in pairs:
        if not k:
            continue
        vals = v if isinstance(v, list) else str(v or "").split(",")
        out.setdefault(str(k), []).extend(s.strip() for s in vals if str(s).strip())
    return out


def _ip(a: dict[str, Any]) -> str:
    ip = a.get("ip") or a.get("registerIP") or ""
    return "" if ip in ("any", "127.0.0.1") else ip


def parse_raw(raw: dict[str, Any]) -> dict[str, Any]:
    if "agents" not in raw or "sca" not in raw:
        raise WazuhError("File không phải bản xuất Wazuh của secaudit (thiếu 'agents' / 'sca')")
    agents = {}
    for a in raw["agents"]:
        aid = str(a.get("id"))
        if False and aid == "000":  # thí nghiệm ý 4: không bỏ manager                      # chính manager, không phải máy đích
            continue
        s = raw["sca"].get(aid) or {}
        pols = []
        for p in s.get("policies", []):
            pid = p.get("policy_id")
            checks = []
            for c in (s.get("checks") or {}).get(pid, []):
                res = RESULTS.get(str(c.get("result", c.get("status", ""))).lower(), "not_applicable")
                comp = _compliance(c.get("compliance"))
                checks.append({"id": wz_id(c.get("id")), "check_id": c.get("id"), "policy_id": pid,
                               "title": c.get("title", ""), "result": res, "cis": (comp.get("cis") or [None])[0],
                               "compliance": comp, "description": _clip(c.get("description"), 600),
                               "rationale": _clip(c.get("rationale"), 600), "remediation": _clip(c.get("remediation"), 600),
                               "reason": _clip(c.get("reason"), 300), "command": _clip(c.get("command"), 300)})
            pols.append({"policy_id": pid, "name": p.get("name"), "score": p.get("score"),
                         "pass": sum(1 for c in checks if c["result"] == "passed"),
                         "fail": sum(1 for c in checks if c["result"] == "failed"),
                         "not_applicable": sum(1 for c in checks if c["result"] == "not_applicable"),
                         "end_scan": p.get("end_scan"), "checks": checks})
        os_ = a.get("os") or {}
        agents[aid] = {"agent_id": aid, "name": a.get("name"), "ip": _ip(a), "status": a.get("status"),
                       "os": " ".join(x for x in (os_.get("name"), os_.get("version")) if x) or None,
                       "version": a.get("version"), "policies": pols}
    return {"source": "wazuh", "fetched_at": raw.get("fetched_at"), "api": raw.get("api"), "agents": agents}


def map_hosts(data: dict[str, Any], inv: Inventory) -> tuple[dict[str, str], list[str]]:
    """agent_id -> id tài sản, khớp theo IP rồi theo tên. Trả về (ánh xạ, các agent không khớp)."""
    by_addr = {a.address: a.id for a in inv.assets if a.address}
    ids = {a.id for a in inv.assets}
    mapping, unmatched = {}, []
    for aid, a in data["agents"].items():
        hid = by_addr.get(a.get("ip") or "") or ((a.get("name") or "").split(".")[0] if (a.get("name") or "").split(".")[0] in ids else None)
        if hid:
            mapping[aid] = hid
        else:
            unmatched.append(f"{aid}:{a.get('name')}")
    return mapping, unmatched


def host_summary(a: dict[str, Any]) -> dict[str, Any]:
    """Bản gọn gắn vào HostResult.sources['wazuh'] (agent và báo cáo đọc bản này)."""
    pols = [{k: p[k] for k in ("policy_id", "name", "score", "pass", "fail", "not_applicable", "end_scan")}
            for p in a["policies"]]
    checks = [c for p in a["policies"] for c in p["checks"]]
    brief = lambda c: {"id": c["id"], "title": _clip(c["title"], 140), "cis": c["cis"], "policy_id": c["policy_id"]}  # noqa: E731
    return {"present": True, "agent_id": a["agent_id"], "agent_name": a["name"], "agent_status": a["status"],
            "os": a["os"], "policies": pols,
            "counts": {"passed": sum(p["pass"] for p in pols), "failed": sum(p["fail"] for p in pols),
                       "not_applicable": sum(p["not_applicable"] for p in pols)},
            "failed": [brief(c) for c in checks if c["result"] == "failed"],
            "passed": [brief(c) for c in checks if c["result"] == "passed"]}


CIS_MAP_PATH = Path(__file__).resolve().parents[2] / "rules" / "cis_wazuh_map.yaml"


def load_cis_map(path: Optional[Path] = None) -> dict[str, str]:
    p = path or CIS_MAP_PATH
    if not p.exists():
        return {}
    import yaml
    d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in (d.get("map") or {}).items()}


def cis_score(summary: dict[str, Any], host: Any, cmap: dict[str, str]) -> dict[str, Any]:
    """Điểm tuân thủ CIS chính thức = Wazuh SCA (đạt / (đạt + lỗi)).
    Bản hiệu chỉnh: với các check mà một luật kiểm chứng của Auditor kiểm tra cùng yêu cầu CIS và có kết quả
    ngược với Wazuh (đọc cấu hình đang hiệu lực: drop-in, registry...), lấy kết quả của Auditor, kèm bằng chứng."""
    c = summary.get("counts") or {}
    p, f = int(c.get("passed") or 0), int(c.get("failed") or 0)
    raw = round(100 * p / (p + f), 1) if p + f else None
    passed = {x["id"] for x in summary.get("passed", [])}
    failed = {x["id"]: x for x in summary.get("failed", [])}
    titles = {x["id"]: x.get("title") for x in summary.get("passed", []) + summary.get("failed", [])}
    adj = []
    items = [(r.rule_id, str(getattr(r.status, "value", r.status)), r.message) for r in getattr(host, "results", []) or []]
    seen = {i[0] for i in items}
    ver = ((getattr(host, "sources", None) or {}).get("verification") or {}).get("results") or []
    items += [(v["rule_id"], v["status"], v.get("message")) for v in ver if v["rule_id"] not in seen]   # luật kiểm chứng ngầm
    for rid, st, msg in items:
        sid = cmap.get(rid)
        if not sid:
            continue
        wid = wz_id(sid)
        if st == "PASS" and wid in failed:
            adj.append({"check": wid, "cis_title": titles.get(wid), "rule": rid,
                        "wazuh": "failed", "auditor": "passed", "evidence": _clip(msg, 300)})
        elif st == "FAIL" and wid in passed:
            adj.append({"check": wid, "cis_title": titles.get(wid), "rule": rid,
                        "wazuh": "passed", "auditor": "failed", "evidence": _clip(msg, 300)})
    up = sum(1 for a in adj if a["auditor"] == "passed")
    down = len(adj) - up
    pa, fa = p + up - down, f - up + down
    return {"benchmark": "; ".join(str(x.get("name") or x.get("policy_id")) for x in summary.get("policies", [])),
            "raw": raw, "passed": p, "failed": f,
            "adjusted": round(100 * pa / (pa + fa), 1) if pa + fa else None,
            "adjusted_passed": pa, "adjusted_failed": fa, "adjustments": adj}


def apply_adjustments(s: dict[str, Any]) -> None:
    """Chuyển các check được hiệu chỉnh sang đúng danh sách (đạt/lỗi) để mức độ, điểm có trọng số, Level 1,
    máy chuẩn và agent đều dùng kết quả đã hiệu chỉnh. Giữ dấu vết: adjusted_by, wazuh_result, evidence."""
    adj = {a["check"]: a for a in ((s.get("cis") or {}).get("adjustments") or [])}
    if not adj:
        return
    newp, newf = [], []
    for x in s.get("passed", []):
        a = adj.get(x["id"])
        (newf if a and a["auditor"] == "failed" else newp).append(
            dict(x, adjusted_by=a["rule"], wazuh_result="passed", evidence=a["evidence"]) if a and a["auditor"] == "failed" else x)
    for x in s.get("failed", []):
        a = adj.get(x["id"])
        (newp if a and a["auditor"] == "passed" else newf).append(
            dict(x, adjusted_by=a["rule"], wazuh_result="failed", evidence=a["evidence"]) if a and a["auditor"] == "passed" else x)
    s["passed"], s["failed"] = newp, newf


FW_SECTIONS = {"ufw": "4.2.", "nftables": "4.3.", "iptables": "4.4."}
FW_INSTALLED = {"ufw": "4.2.1", "nftables": "4.3.1", "iptables": "4.4.1.1"}


def apply_firewall_choice(s: dict[str, Any]) -> None:
    """CIS Ubuntu mô tả ba cách cấu hình firewall (ufw 4.2, nftables 4.3, iptables 4.4) và yêu cầu dùng MỘT cách,
    nhưng Wazuh chấm cả ba. Xác định công cụ máy đang dùng (ưu tiên ufw, rồi nftables, rồi iptables; không có thì
    theo ufw là mặc định của Ubuntu) và chuyển các check của hai cách còn lại sang "không áp dụng"."""
    if not any(str(p.get("policy_id", "")).startswith("cis_ubuntu") for p in s.get("policies", [])):
        return
    st = {str(x.get("cis")): k for k in ("passed", "failed") for x in s.get(k, [])}
    chosen = next((t for t in ("ufw", "nftables", "iptables") if st.get(FW_INSTALLED[t]) == "passed"), "ufw")
    drop = tuple(v for k, v in FW_SECTIONS.items() if k != chosen)
    moved = []
    for k in ("passed", "failed"):
        keep = []
        for x in s.get(k, []):
            (moved if str(x.get("cis") or "").startswith(drop) else keep).append(x)
        s[k] = keep
    c = s.setdefault("counts", {})
    c["passed"], c["failed"] = len(s.get("passed", [])), len(s.get("failed", []))
    c["not_applicable"] = int(c.get("not_applicable") or 0) + len(moved)
    s["firewall_choice"] = {"utility": chosen, "not_applicable": len(moved),
                            "note": f"máy dùng {chosen}: {len(moved)} check của các cách cấu hình firewall khác được coi là không áp dụng"}
    cs = s.get("cis")
    if isinstance(cs, dict):
        pa, fa = c["passed"], c["failed"]
        cs.update(adjusted=round(100 * pa / (pa + fa), 1) if pa + fa else None, adjusted_passed=pa, adjusted_failed=fa)


def scan_age(s: dict[str, Any], started_at: Any) -> None:
    """Kết quả SCA do Wazuh quét theo chu kỳ riêng: ghi thời điểm quét gần nhất và độ cũ so với lần thu thập."""
    from datetime import datetime
    ends = [str(p.get("end_scan")) for p in s.get("policies", []) if p.get("end_scan")]
    if not ends:
        return
    s["scan_end"] = max(ends)
    try:
        a = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
        b = datetime.fromisoformat(s["scan_end"].replace("Z", "+00:00"))
        s["scan_age_hours"] = round(max(0.0, (a - b).total_seconds() / 3600), 1)
    except ValueError:
        s["scan_age_hours"] = None


CATALOG_PATH = Path(__file__).resolve().parents[2] / "rules" / "cis_catalog.yaml"
SEV_LI = {"low": (1, 2), "medium": (2, 3), "high": (2, 4), "critical": (3, 4)}   # (likelihood, impact) gốc theo mức độ: giá trị phổ biến nhất của các luật cùng mức độ trong bộ luật v1 của nhóm
_CAT: Optional[dict[str, Any]] = None


def load_catalog(path: Optional[Path] = None) -> dict[str, Any]:
    global _CAT
    if _CAT is None or path:
        p = path or CATALOG_PATH
        import yaml
        _CAT = (yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("policies", {}) if p.exists() else {}
    return _CAT


def cis_risk(sev: str, asset: Any, inv: Any) -> dict[str, Any]:
    """Cùng công thức L×I của tầng 1 (scoring.py), mức độ CIS thay cho likelihood/impact của luật."""
    from .scoring import band_for
    lk, im = SEV_LI.get(sev, (2, 2))
    exposure = inv.scales["exposure"].get(asset.exposure, 1) if inv is not None else 1
    crit = inv.scales["criticality"].get(asset.criticality, 2) if inv is not None else 2
    L = max(1, min(5, lk + exposure - 1))
    I = max(1, min(5, 1 + ((im + crit - 2) * 2) // 3))
    return {"likelihood": L, "impact": I, "score": L * I, "band": band_for(L * I)}


def enrich_cis(summary: dict[str, Any], host: Any, inv: Any) -> None:
    """Gắn mức độ/ATT&CK/rủi ro cho từng check CIS lỗi; tính điểm CIS Level 1 và thống kê theo mức rủi ro."""
    cat = load_catalog()
    pols = {p["policy_id"] for p in summary.get("policies", [])}
    pass_l1 = fail_l1 = 0
    # điểm có trọng số theo mức độ (cùng thang với luật của Auditor: thấp 1, TB 2, cao 4, nghiêm trọng 8)
    from .scoring import SEVERITY_WEIGHT
    wp = wf = wp1 = wf1 = 0
    for kind in ("failed", "passed"):
        for c in summary.get(kind, []):
            e = next((cat[pid].get(str(c["id"]).replace("WZ-", "")) for pid in pols if pid in cat
                      and str(c["id"]).replace("WZ-", "") in cat[pid]), None)
            if not e:
                continue
            c["rule"], c["level1"] = e.get("rule"), bool(e.get("level1"))
            w = SEVERITY_WEIGHT.get(e.get("severity") or "medium", 2)
            if kind == "failed":
                wf += w; wf1 += w if c["level1"] else 0
            else:
                wp += w; wp1 += w if c["level1"] else 0
            if kind == "failed":
                c["severity"], c["attack"], c["severity_source"] = e.get("severity"), e.get("attack") or [], e.get("severity_source")
                c["risk"] = cis_risk(c["severity"], host.asset, inv)
                fail_l1 += c["level1"]
            else:
                pass_l1 += c["level1"]
    summary["failed"].sort(key=lambda c: -(c.get("risk") or {}).get("score", 0))
    bands = {b: 0 for b in ("critical", "high", "medium", "low")}
    l2 = 0
    for c in summary.get("failed", []):
        if c.get("level1") is False:          # Level 2 là tuỳ chọn: tính điểm nhưng không đếm vào lỗi theo mức rủi ro
            l2 += 1
        elif c.get("risk"):
            bands[c["risk"]["band"]] += 1
    cs = summary.setdefault("cis", {})
    cs["failed_by_band"] = bands
    cs["level2_failed"] = l2
    cs["level1"] = {"passed": pass_l1, "failed": fail_l1,
                    "score": round(100 * pass_l1 / (pass_l1 + fail_l1), 1) if pass_l1 + fail_l1 else None}
    cs["weighted"] = {"score": round(100 * wp / (wp + wf), 1) if wp + wf else None,
                      "level1": round(100 * wp1 / (wp1 + wf1), 1) if wp1 + wf1 else None,
                      "weights": dict(SEVERITY_WEIGHT),
                      "note": "trọng số theo mức độ trong danh mục 703 luật, cùng thang với luật bổ sung của Auditor"}


def attach(result: RunResult, data: dict[str, Any], inv: Inventory) -> dict[str, Any]:
    mapping, unmatched = map_hosts(data, inv)
    run_hosts = {h.asset.id: h for h in result.hosts}
    attached, not_in_run = [], []
    cmap = load_cis_map()
    for aid, hid in mapping.items():
        if hid in run_hosts:
            s = host_summary(data["agents"][aid])
            s["cis"] = cis_score(s, run_hosts[hid], cmap)
            apply_adjustments(s)
            apply_firewall_choice(s)
            scan_age(s, getattr(result, "started_at", None))
            enrich_cis(s, run_hosts[hid], inv)
            run_hosts[hid].sources["wazuh"] = s
            attached.append(hid)
        else:
            not_in_run.append(hid)
    from . import policy                       # mức lộ theo chính sách mạng cho check CIS gắn với dịch vụ mạng
    policy.annotate(result)
    return {"attached": sorted(attached), "not_in_run": sorted(not_in_run), "unmatched": unmatched}


def save(raw: dict[str, Any], data: dict[str, Any], run_dir: Path) -> Path:
    (run_dir / RAW_FILE).parent.mkdir(parents=True, exist_ok=True)
    (run_dir / RAW_FILE).write_text(json.dumps(raw, ensure_ascii=False, indent=1), encoding="utf-8")
    (run_dir / SOURCE_FILE).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return run_dir / SOURCE_FILE


def load_saved(run_dir: Path) -> Optional[dict[str, Any]]:
    p = run_dir / SOURCE_FILE
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def full_check(run_dir: Path, agent_id: str, item_id: str) -> Optional[dict[str, Any]]:
    data = load_saved(run_dir)
    a = (data or {}).get("agents", {}).get(agent_id)
    if not a:
        return None
    return next((c for p in a["policies"] for c in p["checks"] if c["id"] == item_id), None)
