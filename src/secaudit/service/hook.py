"""Điểm nhận cảnh báo từ Wazuh manager (integration custom-secaudit gửi POST /wazuh).

Bảo vệ: chỉ nhận từ địa chỉ trong bot.hook_allow_from, phải có header X-Secaudit-Token đúng khoá bí mật, thân tối đa
256 KB. Nội dung cảnh báo do máy đích sinh ra (log), nên chỉ được dùng như DỮ LIỆU: trích vài trường, cắt ngắn.
"""
from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

from ..agent import injection

MAX_BODY = 256 * 1024


def _clip(s: Any, n: int) -> str:
    t = " ".join(str(s or "").split())
    return t if len(t) <= n else t[: n - 1] + "…"


def _clip_lines(s: Any, max_lines: int = 14, width: int = 160) -> str:
    """Cắt một đoạn diff nhưng giữ xuống dòng (để người và agent đọc được dòng nào bị thêm/bớt)."""
    lines = [ln[: width - 1] + "…" if len(ln) > width else ln for ln in str(s or "").splitlines() if ln.strip()]
    return "\n".join(lines[:max_lines] + (["…"] if len(lines) > max_lines else []))


def _change(alert: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Cảnh báo FIM (syscheck) của Wazuh: file nào, thêm/sửa/xoá, thuộc tính nào đổi, đoạn diff (nếu agent bật
    report_changes). Nội dung diff lấy từ máy đích: chỉ là dữ liệu."""
    sc = alert.get("syscheck")
    if not isinstance(sc, dict) or not sc.get("path"):
        return None
    return {"path": _clip(sc.get("path"), 200), "event": _clip(sc.get("event"), 20) or None,
            "changed_attributes": [str(x)[:30] for x in (sc.get("changed_attributes") or [])][:10],
            "diff": _clip_lines(sc.get("diff")) or None}


def normalize_alert(alert: dict[str, Any], addr_to_host: dict[str, str], host_ids: set[str]) -> dict[str, Any]:
    """Cảnh báo Wazuh (định dạng JSON của alerts.json) -> sự kiện gọn đưa cho agent."""
    rule, agent, data = alert.get("rule") or {}, alert.get("agent") or {}, alert.get("data") or {}
    ip, name = agent.get("ip") or "", (agent.get("name") or "").split(".")[0]
    host = addr_to_host.get(ip) or (name if name in host_ids else None)
    mitre = (rule.get("mitre") or {}).get("id") or []
    ev = {"source": "wazuh", "host": host, "agent_name": name, "agent_ip": ip,
          "level": int(rule.get("level") or 0), "rule_id": str(rule.get("id") or ""),
          "description": _clip(rule.get("description"), 200), "groups": list(rule.get("groups") or [])[:8],
          "mitre": [m for m in mitre if isinstance(m, str)][:5], "time": alert.get("timestamp"),
          "srcip": _clip(data.get("srcip"), 64) or None, "srcuser": _clip(data.get("srcuser") or data.get("dstuser"), 64) or None,
          "log_excerpt": _clip(alert.get("full_log"), 300)}
    ch = _change(alert)
    if ch:
        ev["change"] = ch
    hits = injection.scan_event(ev)             # dữ liệu "nói chuyện với AI": dấu hiệu thao túng, gắn cờ trước khi gọi LLM
    if hits:
        ev["injection_suspected"] = hits[:5]
    return ev


def make_server(bind: str, secret: str, allow_from: list[str], on_alert: Callable[[dict[str, Any]], tuple[bool, str]],
                addr_to_host: dict[str, str], host_ids: set[str], log: Callable[[str], None] = print) -> ThreadingHTTPServer:
    host, _, port = bind.rpartition(":")

    class H(BaseHTTPRequestHandler):
        def _reply(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args: Any) -> None:      # gom log về một chỗ
            log(f"[hook] {self.client_address[0]} " + fmt % args)

        def do_GET(self) -> None:
            self._reply(404, {"error": "not found"})

        def do_POST(self) -> None:
            if allow_from and self.client_address[0] not in allow_from:
                return self._reply(403, {"error": "source not allowed"})
            if self.path.rstrip("/") != "/wazuh":
                return self._reply(404, {"error": "not found"})
            if not hmac.compare_digest(self.headers.get("X-Secaudit-Token", ""), secret):
                return self._reply(401, {"error": "bad token"})
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return self._reply(413, {"error": "body size"})
            try:
                alert = json.loads(self.rfile.read(n))
            except json.JSONDecodeError:
                return self._reply(400, {"error": "bad json"})
            ev = normalize_alert(alert, addr_to_host, host_ids)
            ok, why = on_alert(ev)
            log(f"[hook] cảnh báo {ev['rule_id']} mức {ev['level']} trên {ev['host'] or ev['agent_name']}: "
                f"{'nhận' if ok else 'bỏ qua'} ({why})")
            return self._reply(202 if ok else 200, {"accepted": ok, "reason": why})

    return ThreadingHTTPServer((host, int(port)), H)
