"""Chính sách luồng mạng giả lập (lab/network_policy.yaml) áp lên kết quả của mọi nguồn.

Lab là mạng phẳng: máy quét (OpenVAS trên tools-01) thấy mọi cổng đang mở. Module này trả lời câu hỏi
"theo chính sách, AI được phép kết nối tới dịch vụ này": internet > internal (máy nghiệp vụ) >
management (chỉ máy quét/kiểm toán: auditor-01, tools-01) > none (đang mở nhưng không luồng nào cho phép).
"""
from __future__ import annotations
import re
from pathlib import Path
from typing import Any, Optional

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "lab" / "network_policy.yaml"
MGMT = {"auditor-01", "tools-01"}
ORDER = ["internet", "internal", "management", "none"]
LABEL = {"internet": "lộ ra Internet", "internal": "chỉ máy nội bộ tới được", "management": "chỉ máy quét/kiểm toán tới được",
         "none": "đang mở nhưng chính sách không cho ai kết nối (lệch chính sách)", "host": "cục bộ trên máy"}
# luật (bổ sung và kiểm chứng ngầm) gắn với dịch vụ mạng nào
RULE_PORTS = {"SSH-001": [22], "SSH-002": [22], "SSH-003": [22], "SSH-004": [22], "SSH-005": [22], "SSH-006": [22], "SSH-007": [22],
              "DB-001": [5432], "DB-002": [5432], "DB-003": [5432], "NET-001": [5432], "WEB-001": [80, 443], "WEB-002": [80, 443],
              "SVC-001": [23], "WIN-001": [445], "WIN-002": [445], "WIN-003": [3389]}
# Check CIS của Wazuh SCA (chuẩn chính từ v2) gắn với dịch vụ mạng nào: Ubuntu theo mục CIS (5.1 = sshd),
# Windows theo nội dung check. Check ứng với một luật kiểm chứng ngầm thì dùng cổng của luật đó.
CIS_PORT_SECTIONS = (("5.1.", [22]),)
CIS_PORT_WORDS = ((("smb", "microsoft network server", "lanmanserver"), [445]),
                  (("remote desktop", "remote connections", "terminal services", "termservice"), [3389]),
                  (("winrm", "windows remote management", "remote shell"), [5985, 5986]))
# Nhóm luật (tiền tố mã) -> các mục CIS Ubuntu 24.04 cùng chủ đề: để check CIS được xét như luật cùng nhóm khi đối
# chiếu sự kiện (cổng bị tấn công, tệp cấu hình bị đổi).
CIS_SECTIONS = {"SSH": ("5.1.",), "PRIV": ("5.2.",), "PWD": ("5.3.", "5.4.1."), "ACC": ("5.4.", "7.2."),
                "FW": ("4.",), "NET": ("3.", "4."), "LOG": ("6.",), "FS": ("7.1.",), "OS": ("1.5.", "3.3."),
                "SVC": ("2.",), "PKG": ("1.2.",)}
VERIFY_DIR = Path(__file__).resolve().parents[2] / "rules" / "_retired"
_VER: dict[str, Any] = {}


def _title_key(s: Any) -> str:
    """Tiêu đề CIS để so khớp: Wazuh thêm dấu chấm cuối câu, luật thì không."""
    return " ".join(str(s or "").split()).rstrip(".").strip().lower()


def _verification_index() -> tuple[dict[str, str], dict[str, str]]:
    """(mã check Wazuh -> luật kiểm chứng ngầm, tiêu đề CIS -> luật), từ cis_wazuh_map.yaml và rules/_retired."""
    if "idx" not in _VER:
        by_id: dict[str, str] = {}
        by_title: dict[str, str] = {}
        try:
            from .wazuh import load_cis_map, wz_id
            by_id = {wz_id(v): k for k, v in load_cis_map().items()}
        except Exception:  # noqa: BLE001 - thiếu bảng ánh xạ thì vẫn dò theo tiêu đề
            pass
        import yaml
        for f in (sorted(VERIFY_DIR.glob("*.yaml")) if VERIFY_DIR.exists() else []):
            try:
                d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001
                continue
            for r in d.get("rules") or []:
                for t in str(((r or {}).get("references") or {}).get("cis") or "").split(" / "):
                    if t.strip() and r.get("id"):
                        by_title[_title_key(t)] = str(r["id"])
        _VER["idx"] = (by_id, by_title)
    return _VER["idx"]


def cis_rule_of(check: Optional[dict[str, Any]]) -> Optional[str]:
    """Luật kiểm chứng ngầm ứng với một check CIS (luật đã hiệu chỉnh nó, rồi theo mã check, rồi theo tiêu đề CIS)."""
    if not check:
        return None
    if check.get("adjusted_by"):
        return str(check["adjusted_by"])
    by_id, by_title = _verification_index()
    return by_id.get(str(check.get("id"))) or by_title.get(_title_key(check.get("title")))


def _is_linux_cis(check: dict[str, Any]) -> bool:
    return "win" not in str(check.get("policy_id") or "").lower()


def cis_ports(check: Optional[dict[str, Any]]) -> list[int]:
    """Cổng dịch vụ mạng mà một check CIS nói tới; rỗng nếu check không gắn với dịch vụ mạng."""
    if not check:
        return []
    rule = cis_rule_of(check)
    if rule in RULE_PORTS:
        return list(RULE_PORTS[rule])
    if _is_linux_cis(check):
        cis = str(check.get("cis") or "")
        return next((list(p) for pre, p in CIS_PORT_SECTIONS if cis.startswith(pre)), [])
    title = str(check.get("title") or "").lower()
    return next((list(p) for words, p in CIS_PORT_WORDS if any(w in title for w in words)), [])


def cis_in_groups(check: Optional[dict[str, Any]], prefixes: Any) -> bool:
    """Check CIS có cùng chủ đề với các nhóm luật `prefixes` (vd ('SSH',)) không."""
    if not check or not prefixes:
        return False
    rule = cis_rule_of(check)
    if rule and rule.split("-")[0] in prefixes:
        return True
    if not _is_linux_cis(check):
        return False
    secs = tuple(s for p in prefixes for s in CIS_SECTIONS.get(p, ()))
    return bool(secs) and str(check.get("cis") or "").startswith(secs)


def _as_list(x: Any) -> list[str]:
    return [str(i) for i in (x if isinstance(x, list) else [x])] if x is not None else []


class Policy:
    def __init__(self, d: dict[str, Any]):
        self.zones = {k: _as_list((v or {}).get("hosts")) for k, v in (d.get("zones") or {}).items()}
        self.flows = []
        for f in d.get("flows") or []:
            ports = _as_list(f.get("ports"))
            self.flows.append({"id": f.get("id"), "from": self._expand(f.get("from")), "to": self._expand(f.get("to")),
                               "all": "all" in ports, "ports": {int(p) for p in ports if str(p).isdigit()}})

    def _expand(self, x: Any) -> set[str]:
        out: set[str] = set()
        for i in _as_list(x):
            if i == "internet":
                out.add("internet")
            elif i in self.zones and i != "internet":
                out |= set(self.zones[i])
            else:
                out.add(i)
        return out

    def reach(self, host: str, port: Optional[int]) -> dict[str, Any]:
        """port=None: mức lộ của cả máy (qua bất kỳ cổng nào)."""
        src, flows = set(), []
        for f in self.flows:
            if host in f["to"] and (port is None or f["all"] or port in f["ports"]):
                if f["all"] and f["from"] <= MGMT:
                    pass
                src |= f["from"] - {host}; flows.append(f["id"])
        level = ("internet" if "internet" in src else "internal" if src - MGMT - {"internet"} else
                 "management" if src else "none")
        return {"reach": level, "label": LABEL[level], "from": sorted(src), "flows": sorted(set(flows))}


def load(path: Optional[Path] = None) -> Optional[Policy]:
    p = Path(path) if path else DEFAULT_PATH
    if not p.exists():
        return None
    import yaml
    return Policy(yaml.safe_load(p.read_text(encoding="utf-8")) or {})


def port_of(s: Any) -> Optional[int]:
    m = re.match(r"^(\d+)/", str(s or ""))
    return int(m.group(1)) if m else None


def annotate(result: Any, pol: Optional[Policy] = None) -> dict[str, int]:
    """Gắn nhãn chính sách cho kết quả OpenVAS, các luật và check CIS gắn với dịch vụ mạng; trả thống kê theo mức lộ."""
    pol = pol or load()
    stats: dict[str, int] = {}
    if not pol:
        return stats
    for h in result.hosts:
        hid = h.asset.id
        ov = h.sources.get("openvas") if isinstance(h.sources, dict) else None
        if isinstance(ov, dict):
            by = {k: 0 for k in ORDER}
            for x in ov.get("results", []):
                p = port_of(x.get("port"))
                if p is None:   # gói phần mềm / general: khai thác qua dịch vụ đang mở của máy
                    r = pol.reach(hid, None); r = {**r, "scope": "host", "label": "cục bộ trên máy; máy " + r["label"]}
                else:
                    r = {**pol.reach(hid, p), "scope": "port"}
                x["policy"] = r
                by[r["reach"]] += 1
            ov["by_policy_reach"] = by
            stats[hid] = sum(by.values())
        for r in h.results or []:
            ports = RULE_PORTS.get(r.rule_id)
            if ports:
                rs = [pol.reach(hid, p) for p in ports]
                best = min(rs, key=lambda z: ORDER.index(z["reach"]))
                r.evidence["policy_reach"] = {**best, "ports": ports}
        wz = h.sources.get("wazuh") if isinstance(h.sources, dict) else None
        for x in (wz.get("failed") or []) if isinstance(wz, dict) else []:
            ports = cis_ports(x)
            if ports:
                rs = [pol.reach(hid, p) for p in ports]
                best = min(rs, key=lambda z: ORDER.index(z["reach"]))
                x["policy_reach"] = {**best, "ports": ports}
    return stats
