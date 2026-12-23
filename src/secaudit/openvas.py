"""Nhập báo cáo OpenVAS / Greenbone (XML của GMP) làm nguồn kiểm tra độc lập thứ hai.

Tầng 1 không chấm điểm bằng OpenVAS; dữ liệu chỉ được gắn vào HostResult.sources["openvas"]
để báo cáo trình bày nguyên trạng và để AI agent đối chiếu, tương quan với phát hiện của rule.

Luồng: OpenVAS quét -> xuất báo cáo dạng "XML" (KHÔNG dùng "Anonymous XML" vì mất IP và tham
chiếu) -> `secaudit import-openvas report.xml [runs/<id>]` -> ghi runs/<id>/sources/openvas.json
và gắn vào results.json. Lệnh `secaudit assess` chạy lại sẽ tự gắn lại từ file này.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

from .models import Inventory, RunResult

GREENBONE_OID = "1.3.6.1.4.1.25623."
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
THREATS = ("Critical", "High", "Medium", "Low")
SOURCE_FILE = Path("sources") / "openvas.json"


class OpenVASError(ValueError):
    pass


def ov_id(oid: str) -> str:
    """Mã ngắn ổn định cho một NVT: OV-<phần sau tiền tố OID của Greenbone>."""
    return "OV-" + (oid[len(GREENBONE_OID):] if oid.startswith(GREENBONE_OID) else oid)


def _text(el: Optional[ET.Element], path: str, default: str = "") -> str:
    if el is None:
        return default
    v = el.findtext(path)
    return v.strip() if v else default


def _clip(s: str, n: int) -> str:
    s = re.sub(r"[ \t]+", " ", (s or "").strip())
    s = re.sub(r"\n\s*\n+", "\n", s)
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _tags(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw or "").split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _find_report(root: ET.Element) -> ET.Element:
    """Báo cáo tải từ giao diện web có gốc <report>; qua GMP thì lồng trong get_reports_response."""
    for el in root.iter("report"):
        if el.find("results") is not None:
            return el
    raise OpenVASError("Không thấy phần <results>: file không phải báo cáo XML của OpenVAS/Greenbone")


# Kết quả mức Log vẫn giữ lại vì là bằng chứng cấu hình (OpenVAS xếp SMBv1 vào Log, severity 0, dù đây là lỗi
# cấu hình nghiêm trọng): giúp agent đối chiếu với check CIS SMBv1 của Wazuh (hiệu chỉnh bằng luật kiểm chứng WIN-001).
LOG_KEEP = ("SMBv1 Enabled",)


def parse_report(path: Path, min_qod: int = 70, include_log: bool = False) -> dict[str, Any]:
    """Đọc báo cáo XML -> dict chuẩn hoá theo IP. Không phụ thuộc inventory."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        raise OpenVASError(f"File XML hỏng: {e}") from e
    rep = _find_report(root)

    hosts: dict[str, dict[str, Any]] = {}
    for h in rep.findall("host"):
        ip = _text(h, "ip")
        if not ip:
            continue
        det = {_text(d, "name"): _text(d, "value") for d in h.findall("detail")}
        auth = {}
        for k in det:
            m = re.match(r"Auth-(\w+)-(Success|Failure)$", k)
            if m:
                proto = m.group(1).lower()
                if auth.get(proto) != "success":          # một lần thành công là đủ
                    auth[proto] = m.group(2).lower()
        hosts[ip] = {"ip": ip, "hostname": det.get("hostname") or None,
                     "os": det.get("best_os_txt") or None, "os_cpe": det.get("best_os_cpe") or None,
                     "auth": auth, "start": _text(h, "start") or None, "end": _text(h, "end") or None,
                     "results": []}

    anonymized = bool(hosts) and all(ip.startswith("127.") for ip in hosts)
    if anonymized:
        raise OpenVASError("Đây là báo cáo 'Anonymous XML' (IP bị thay bằng 127.0.0.x). "
                           "Xuất lại với Report Format = XML.")

    skipped = {"low_qod": 0, "log": 0}
    seen: set[tuple[str, str, str]] = set()
    for r in rep.findall("results/result"):
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else ""
        if not ip:
            continue
        nvt = r.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        threat = _text(r, "threat") or "Log"
        try:
            severity = float(_text(r, "severity") or 0)
        except ValueError:
            severity = 0.0
        try:
            qod = int(float(_text(r, "qod/value") or 0))
        except ValueError:
            qod = 0
        if threat not in THREATS:
            name = _text(r, "name")
            if not include_log and not any(k in name for k in LOG_KEEP):
                skipped["log"] += 1
                continue
        if qod < min_qod:
            skipped["low_qod"] += 1
            continue
        port = _text(r, "port")
        key = (ip, oid, port)
        if key in seen:
            continue
        seen.add(key)
        tags = _tags(_text(nvt, "tags"))
        desc = _text(r, "description")
        cves = {ref.get("id") for ref in (nvt.findall("refs/ref") if nvt is not None else [])
                if (ref.get("type") or "").lower() == "cve" and ref.get("id")}
        cves |= set(CVE_RE.findall(" ".join([tags.get("insight", ""), tags.get("summary", ""), desc])))
        vector = _text(nvt, "severities/severity/value") or tags.get("cvss_base_vector", "")
        hn = _text(host_el, "hostname") if host_el is not None else ""
        entry = hosts.setdefault(ip, {"ip": ip, "hostname": hn or None, "os": None, "os_cpe": None,
                                      "auth": {}, "start": None, "end": None, "results": []})
        if hn and not entry.get("hostname"):
            entry["hostname"] = hn
        entry["results"].append({
            "oid": oid, "name": _text(nvt, "name") or _text(r, "name"), "family": _text(nvt, "family"),
            "port": port, "severity": severity, "threat": threat, "qod": qod, "cvss_vector": vector or None,
            "cves": sorted(cves), "summary": _clip(tags.get("summary", ""), 600),
            "insight": _clip(tags.get("insight", ""), 1500), "impact": _clip(tags.get("impact", ""), 600),
            "affected": _clip(tags.get("affected", ""), 300), "detection": _clip(tags.get("vuldetect", ""), 300),
            "solution": _clip(_text(nvt, "solution") or tags.get("solution", ""), 600),
            "solution_type": (nvt.find("solution").get("type") if nvt is not None and nvt.find("solution") is not None
                              else tags.get("solution_type")) or None,
            "result_detail": _clip(desc, 1500),
        })

    for h in hosts.values():
        h["results"].sort(key=lambda x: (-x["severity"], x["name"]))
        ids: dict[str, int] = {}
        for x in h["results"]:            # cùng NVT trên nhiều cổng -> thêm @cổng để mã không trùng
            base = ov_id(x["oid"])
            ids[base] = ids.get(base, 0) + 1
        for x in h["results"]:
            base = ov_id(x["oid"])
            x["id"] = base if ids[base] == 1 else f"{base}@{x['port']}"

    return {
        "source": "openvas", "report_id": rep.get("id") or root.get("id"),
        "gmp_version": _text(rep, "gmp/version") or None,
        "scan_start": _text(rep, "scan_start") or None, "scan_end": _text(rep, "scan_end") or None,
        "export_filter": _text(rep, "filters/term") or None,
        "import_filter": {"min_qod": min_qod, "include_log": include_log}, "skipped": skipped,
        "errors": [{"host": _text(e, "host"), "port": _text(e, "port"), "nvt": _text(e, "nvt/name"),
                    "description": _clip(_text(e, "description"), 300)} for e in rep.findall("errors/error")],
        "hosts": hosts,
    }


def map_hosts(data: dict[str, Any], inv: Inventory) -> tuple[dict[str, str], list[str]]:
    """IP/tên máy của OpenVAS -> id tài sản. Trả về (ánh xạ, các IP không khớp)."""
    by_addr = {a.address: a.id for a in inv.assets if a.address}
    by_id = {a.id: a.id for a in inv.assets}
    mapping, unmatched = {}, []
    for ip, h in data["hosts"].items():
        aid = by_addr.get(ip) or by_id.get((h.get("hostname") or "").split(".")[0])
        if aid:
            mapping[ip] = aid
        else:
            unmatched.append(ip)
    return mapping, unmatched


def host_summary(data: dict[str, Any], h: dict[str, Any]) -> dict[str, Any]:
    """Bản gọn gắn vào HostResult.sources['openvas'] (agent và báo cáo đọc bản này)."""
    counts = {t.lower(): sum(1 for x in h["results"] if x["threat"] == t) for t in THREATS}
    return {
        "present": True, "report_id": data.get("report_id"), "scan_end": data.get("scan_end"),
        "ip": h["ip"], "os": h.get("os"), "auth": h.get("auth", {}),
        "authenticated": any(v == "success" for v in h.get("auth", {}).values()),
        "min_qod": data["import_filter"]["min_qod"], "counts": counts,
        "max_severity": max((x["severity"] for x in h["results"]), default=0.0),
        "results": [{"id": x["id"], "name": x["name"], "port": x["port"], "severity": x["severity"],
                     "threat": x["threat"], "qod": x["qod"], "family": x["family"],
                     "cves": x["cves"][:8], "cve_count": len(x["cves"]),
                     "summary": _clip(x["summary"], 300), "detail": _clip(x["result_detail"], 400),
                     "solution_type": x["solution_type"], "solution": _clip(x["solution"], 250)}
                    for x in h["results"]],
        "errors": [e for e in data.get("errors", []) if e["host"] == h["ip"]],
    }


def attach(result: RunResult, data: dict[str, Any], inv: Inventory) -> dict[str, Any]:
    """Gắn dữ liệu OpenVAS vào các máy của lần audit. Trả về thống kê để in ra."""
    mapping, unmatched = map_hosts(data, inv)
    run_hosts = {h.asset.id: h for h in result.hosts}
    attached, not_in_run = [], []
    for ip, aid in mapping.items():
        if aid in run_hosts:
            run_hosts[aid].sources["openvas"] = host_summary(data, data["hosts"][ip])
            attached.append(aid)
        else:
            not_in_run.append(aid)
    from . import policy
    policy.annotate(result)
    return {"attached": sorted(attached), "not_in_run": sorted(not_in_run), "unmatched": unmatched}


def save(data: dict[str, Any], run_dir: Path) -> Path:
    p = run_dir / SOURCE_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def load_saved(run_dir: Path) -> Optional[dict[str, Any]]:
    p = run_dir / SOURCE_FILE
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def full_result(run_dir: Path, host_ip: str, item_id: str) -> Optional[dict[str, Any]]:
    data = load_saved(run_dir)
    if not data or host_ip not in data["hosts"]:
        return None
    return next((x for x in data["hosts"][host_ip]["results"] if x["id"] == item_id), None)
