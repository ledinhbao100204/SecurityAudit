"""Bot Telegram điều khiển secaudit. Chỉ dùng thư viện chuẩn (urllib), long polling: không cần mở cổng vào.

Chỉ chat của chủ bot (bot.owner_chat_id) được ra lệnh; chat khác nhận lời từ chối và bị ghi log.
"""
from __future__ import annotations

import html
import json
import mimetypes
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from .jobs import EST_COST, MODEL_ALIASES, BudgetError, Job, Service

BAND_VI = {"critical": "nghiêm trọng", "high": "cao", "medium": "trung bình", "low": "thấp"}
BAND_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def esc(s: Any) -> str:
    return html.escape(str(s if s is not None else ""), quote=False)


class TelegramAPI:
    def __init__(self, token: str, timeout: int = 60):
        self.base = f"https://api.telegram.org/bot{token}/"
        self.timeout = timeout

    def call(self, method: str, **params: Any) -> Any:
        data = json.dumps({k: v for k, v in params.items() if v is not None}).encode()
        req = urllib.request.Request(self.base + method, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = json.loads(r.read())
        except urllib.error.HTTPError as e:
            body = json.loads(e.read() or b"{}")
        if not body.get("ok"):
            raise RuntimeError(f"Telegram {method}: {body.get('description')}")
        return body.get("result")

    def send_document(self, chat_id: int, path: Path, caption: str = "") -> Any:
        boundary = uuid.uuid4().hex
        parts = []
        for k, v in (("chat_id", str(chat_id)), ("caption", caption), ("parse_mode", "HTML")):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{path.name}"\r\n'
                     f"Content-Type: {ctype}\r\n\r\n".encode() + path.read_bytes() + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(self.base + "sendDocument", data=b"".join(parts),
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read()).get("result")


HELP = """🛡️ <b>Auditor</b> · AI Agent kiểm toán cấu hình &amp; tương quan rủi ro

<b>Các lệnh</b>
/may — danh sách máy và kết quả lần quét gần nhất
/quet [máy|all] — thu thập lại cấu hình, chấm theo quy tắc (không dùng AI, 1–2 phút)
/phantich [haiku|sonnet] — AI agent phân tích lần quét mới nhất, gửi tóm tắt + báo cáo
/baocao — gửi lại báo cáo tổng hợp gần nhất
/kehoach — kế hoạch khắc phục dạng script cho từng máy (chỉ xuất file, không tự chạy)
/trangthai — việc đang chạy, hàng đợi, chi phí hôm nay

<b>Tự động</b>
Khi Wazuh phát hiện dấu hiệu tấn công (mức ≥ 10), Auditor tự kiểm toán lại toàn hệ thống và báo về đây.

Ví dụ: <code>/quet web-01</code>, <code>/phantich sonnet</code>
Giao diện web: http://10.10.10.10:8080"""


class Bot:
    def __init__(self, api: TelegramAPI, service: Service, owner_chat_id: int, log: Callable[[str], None] = print):
        self.api, self.service, self.owner, self.log = api, service, owner_chat_id, log

    # ---- gửi ----------------------------------------------------------------------------------
    def say(self, text: str, markup: Optional[dict] = None) -> None:
        """Gửi tin HTML. Tin dài hơn giới hạn của Telegram được tách theo đoạn/dòng (không cắt giữa thẻ HTML; trước
        01/12/2026 tin bị cắt cứng ở 4000 ký tự nên có thể mất thẻ đóng và Telegram từ chối cả tin, vd kết quả việc #17).
        Nếu Telegram vẫn không đọc được HTML thì gửi lại dạng chữ thường để không mất thông báo."""
        if not self.owner:
            return
        parts = split_message(text)
        for i, part in enumerate(parts):
            mk = markup if i == len(parts) - 1 else None
            try:
                self.api.call("sendMessage", chat_id=self.owner, text=part, parse_mode="HTML",
                              disable_web_page_preview=True, reply_markup=mk)
            except Exception as e:               # noqa: BLE001
                self.log(f"[bot] gửi tin lỗi: {e}")
                if "parse entities" in str(e):
                    try:
                        self.api.call("sendMessage", chat_id=self.owner, text=html.unescape(TAG_RE.sub("", part))[:4000],
                                      disable_web_page_preview=True, reply_markup=mk)
                    except Exception as e2:      # noqa: BLE001
                        self.log(f"[bot] gửi tin (chữ thường) lỗi: {e2}")

    def send_file(self, path: Path, caption: str) -> None:
        try:
            self.api.send_document(self.owner, path, caption[:1000])
        except Exception as e:                   # noqa: BLE001
            self.log(f"[bot] gửi file lỗi: {e}")
            self.say(f"Không gửi được file {esc(path.name)}: {esc(e)}")

    # ---- thông báo từ hàng đợi -----------------------------------------------------------------
    def notify(self, job: Job, stage: str) -> None:
        name = {"scan": "Quét", "analyze": "Phân tích AI", "alert": "Kiểm toán do cảnh báo",
                "full": "Quét + phân tích AI"}.get(job.kind, job.kind)
        if job.source == "web" and stage in ("queued", "started"):
            return                                  # bấm trên web: chỉ báo kết quả về Telegram

        if stage == "queued":
            if job.kind == "alert" and (job.params.get("event") or {}).get("change"):
                e = job.params["event"]
                ch = e["change"]
                diff = "\n".join((ch.get("diff") or "").splitlines()[:10])
                self.say(f"🛠 <b>Cấu hình bảo mật bị thay đổi</b> trên <code>{esc(e.get('host'))}</code>: "
                         f"<code>{esc(ch.get('path'))}</code> ({esc(ch.get('event') or 'thay đổi')})"
                         + (f"\n<pre>{esc(diff)}</pre>" if diff else "")
                         + fmt_injection(e)
                         + f"\n→ Tự động kiểm toán lại toàn hệ thống, so với lần quét trước và phân tích bằng "
                           f"{esc(job.params.get('model'))} (việc #{job.id}).")
            elif job.kind == "alert":
                e = job.params.get("event") or {}
                self.say(f"⚠️ <b>Wazuh cảnh báo</b> trên <code>{esc(e.get('host'))}</code>: {esc(e.get('description'))} "
                         f"(mức {esc(e.get('level'))}{', từ ' + esc(e.get('srcip')) if e.get('srcip') else ''})"
                         + fmt_injection(e) + "\n"
                         f"→ Tự động kiểm toán lại toàn hệ thống và phân tích bằng {esc(job.params.get('model'))} (việc #{job.id}).")
            elif self.service.current or self.service.q.qsize() > 1:
                self.say(f"⏳ {name} #{job.id} đã vào hàng đợi (vị trí {self.service.q.qsize()}).")
            return
        if stage == "started":
            if job.kind != "alert":
                self.say(f"▶️ Bắt đầu {name.lower()} #{job.id}…")
            return
        if stage == "failed":
            self.say(f"❌ {name} #{job.id} thất bại: {esc(job.error)}")
            return
        lines = []
        if "scan" in job.result:
            lines.append(fmt_scan(job.result["scan"], job.result.get("sources")))
        if job.result.get("drift"):
            lines.append(fmt_drift(job.result["drift"]))
        if "agent" in job.result:
            lines.append(fmt_agent(job.result["agent"]))
        if job.kind == "scan":
            lines.append("Gõ /phantich để AI agent phân tích lần quét này.")
        self.say("\n\n".join(lines))
        rep = (job.result.get("agent") or {}).get("report")
        if rep:
            self.send_file(Path(rep), f"Báo cáo tổng hợp · việc #{job.id}" + (" (chạy từ web)" if job.source == "web" else "")
                           + " · mở bằng trình duyệt")

    # ---- nhận lệnh -----------------------------------------------------------------------------
    def handle(self, upd: dict[str, Any]) -> None:
        if "callback_query" in upd:
            cq = upd["callback_query"]
            try:
                self.api.call("answerCallbackQuery", callback_query_id=cq["id"])
            except Exception:                    # noqa: BLE001
                pass
            if cq.get("from", {}).get("id") != self.owner and (cq.get("message") or {}).get("chat", {}).get("id") != self.owner:
                return
            if (cq.get("data") or "").startswith("run:"):
                self._analyze(cq["data"].split(":", 1)[1], confirmed=True)
            return
        msg = upd.get("message") or {}
        chat = (msg.get("chat") or {}).get("id")
        text = (msg.get("text") or "").strip()
        if not text.startswith("/"):
            return
        if not self.owner or chat != self.owner:
            self.log(f"[bot] từ chối lệnh '{text[:40]}' từ chat {chat}")
            try:
                self.api.call("sendMessage", chat_id=chat, text="Bot này chỉ nhận lệnh từ chủ sở hữu."
                              + ("" if self.owner else f" (chat id của bạn: {chat})"))
            except Exception:                    # noqa: BLE001
                pass
            return
        cmd, *args = text.split()
        cmd = cmd.split("@")[0].lower()
        arg = args[0] if args else ""
        if cmd in ("/start", "/help"):
            self.say(HELP)
        elif cmd == "/may":
            self._hosts()
        elif cmd == "/quet":
            hosts = None if arg in ("", "all") else arg
            if hosts and self.service.hosts and any(h not in self.service.hosts for h in hosts.split(",")):
                self.say(f"Không có máy '{esc(arg)}'. Máy hợp lệ: {esc(', '.join(self.service.hosts))}")
                return
            self.service.submit("scan", "telegram", hosts=hosts)
        elif cmd == "/phantich":
            self._analyze(arg or self.service.cfg.default_model, confirmed=False)
        elif cmd == "/baocao":
            rep = self.service.latest_report()
            if rep:
                self.send_file(rep, f"Báo cáo tổng hợp gần nhất · {esc(rep.parent.name)}")
            else:
                self.say("Chưa có báo cáo nào. Dùng /quet rồi /phantich.")
        elif cmd == "/kehoach":
            self._plan()
        elif cmd == "/trangthai":
            self._status()
        else:
            self.say("Lệnh không có. Gõ /help.")

    def _analyze(self, model_arg: str, confirmed: bool) -> None:
        model = MODEL_ALIASES.get(model_arg, model_arg)
        if model not in EST_COST:
            self.say(f"Mô hình '{esc(model_arg)}' không hợp lệ: haiku, sonnet hoặc opus.")
            return
        if model != "claude-haiku-5-5" and not confirmed:
            self.say(f"Chạy {esc(model)} tốn khoảng {EST_COST[model]:.2f} USD. Xác nhận?",
                     {"inline_keyboard": [[{"text": f"Chạy {model_arg}", "callback_data": f"run:{model}"}]]})
            return
        try:
            self.service.submit("analyze", "telegram", model=model)
        except BudgetError as e:
            self.say(f"⛔ {esc(e)}")

    def _hosts(self) -> None:
        run = self.service.latest_run()
        if not run:
            self.say("Chưa có lần quét nào. Dùng /quet.")
            return
        from .jobs import scan_summary
        s = scan_summary(run)
        rows = [f"<code>{esc(h['host']):<10}</code> " + (f"{h['compliance']:.1f} điểm · {h['findings']} phát hiện"
                                                          if h["compliance"] is not None else f"({esc(h['status'])})")
                for h in s["hosts"]]
        self.say(f"🖥️ <b>Lần quét {esc(s['run_id'])}</b>\n" + "\n".join(rows))

    def _plan(self) -> None:
        """Kế hoạch khắc phục của lần phân tích gần nhất: script theo thứ tự agent xếp, lệnh từ thư viện rule."""
        rep = self.service.latest_report()
        inv = getattr(self.service, "inventory_file", None)
        if not rep or not inv:
            self.say("Chưa có lần phân tích AI nào hoàn tất (dùng /phantich), hoặc dịch vụ chưa biết inventory.")
            return
        from ..plan import write_plan
        run, tag = rep.parent.parent.parent, rep.parent.name
        try:
            out = write_plan(run, Path(inv), Path(inv).parent / "network_policy.yaml", tag)
        except Exception as e:                   # noqa: BLE001
            self.say(f"Không tạo được kế hoạch: {esc(e)}")
            return
        files = sorted(f for f in out.iterdir() if f.suffix in (".sh", ".ps1"))
        self.say(f"🧰 <b>Kế hoạch khắc phục</b> · lần quét <code>{esc(run.name)}</code> · phân tích <code>{esc(tag)}</code>\n"
                 f"{len(files)} script, mỗi máy một file. Thứ tự theo lộ trình của agent; lệnh lấy từ thư viện rule đã duyệt "
                 f"(tường lửa sinh từ network_policy). Script <b>không tự chạy</b>: mặc định chỉ in các bước; thêm "
                 f"<code>--apply</code> / <code>-Apply</code> để áp dụng, có sao lưu và hỏi từng bước.")
        for f in files:
            self.send_file(f, f"{f.name} · {run.name}")

    def _status(self) -> None:
        sv = self.service
        cur = sv.current
        lines = [f"Đang chạy: {'#' + str(cur.id) + ' ' + cur.kind if cur else 'không'}",
                 f"Hàng đợi: {sv.q.qsize()} việc",
                 f"Chi phí hôm nay: {sv.spent_today():.2f} / {sv.cfg.daily_budget_usd:.2f} USD"]
        done = [j for j in sv.jobs if j.status in ("done", "failed")][-5:]
        if done:
            lines.append("Gần đây: " + "; ".join(f"#{j.id} {j.kind} {'✓' if j.status == 'done' else '✗'}" for j in done))
        self.say("\n".join(lines))

    def poll_forever(self, stop: threading.Event) -> None:
        offset = None
        while not stop.is_set():
            try:
                ups = self.api.call("getUpdates", offset=offset, timeout=50, allowed_updates=["message", "callback_query"])
                for u in ups:
                    offset = u["update_id"] + 1
                    try:
                        self.handle(u)
                    except Exception as e:       # noqa: BLE001
                        self.log(f"[bot] lỗi xử lý lệnh: {e}")
                        self.say(f"Lỗi: {esc(e)}")
            except Exception as e:               # noqa: BLE001
                self.log(f"[bot] mất kết nối Telegram: {e}; thử lại sau 10 giây")
                time.sleep(10)


# -------------------------------------------------------------------------------------------------
def fmt_scan(s: dict[str, Any], sources: Optional[list[str]] = None) -> str:
    b = s.get("bands") or {}
    lines = [f"✅ <b>Quét xong</b> <code>{esc(s['run_id'])}</code>",
             f"Điểm tuân thủ: <b>{s['compliance']:.1f}</b>/100 · {s['findings']} phát hiện "
             f"({' · '.join(f'{BAND_ICON[k]} {b.get(k, 0)}' for k in ('critical', 'high', 'medium', 'low'))})"
             if s.get("compliance") is not None else "Không có máy nào được chấm điểm"]
    if sources:
        lines.append("Nguồn bổ sung: " + esc(", ".join(sources)))
    if s.get("top"):
        lines.append("Rủi ro cao nhất (tầng 1):")
        lines += [f"{i}. <code>{esc(t['id'])}</code> {esc(t['title'])} ({t['score']})" for i, t in enumerate(s["top"], 1)]
    return "\n".join(lines)


def fmt_drift(d: dict[str, Any]) -> str:
    c0, c1 = (list(d.get("compliance") or []) + [None, None])[:2]
    head = f"🔄 <b>So với lần quét trước</b> <code>{esc(d.get('previous'))}</code>: "
    if not d.get("new_total") and not d.get("resolved_total"):
        head += "không có lỗi mới, không có lỗi nào được sửa"
    else:
        head += f"<b>+{d.get('new_total', 0)}</b> lỗi mới · <b>−{d.get('resolved_total', 0)}</b> lỗi đã hết"
    lines = [head]
    if c0 is not None and c1 is not None and c0 != c1:
        lines.append(f"Điểm tuân thủ: {c0:.1f} → <b>{c1:.1f}</b>")
    for h, (a, b) in list((d.get("hosts") or {}).items())[:5]:
        if a is not None and b is not None:
            lines.append(f"• <code>{esc(h)}</code>: {a:.1f} → {b:.1f}")
    lines += [f"{BAND_ICON.get(x.get('band'), '•')} mới: <code>{esc(x['id'])}</code> {esc(x['title'])}" for x in (d.get("new") or [])[:5]]
    lines += [f"✔️ đã hết: <code>{esc(x['id'])}</code> {esc(x['title'])}" for x in (d.get("resolved") or [])[:3]]
    if d.get("not_compared"):
        lines.append("Không so sánh (thiếu dữ liệu ở một trong hai lần): " + esc(", ".join(d["not_compared"])))
    return "\n".join(lines)


MAX_MSG = 3900
TAG_RE = re.compile(r"<[^>]+>")


def split_message(text: str, limit: int = MAX_MSG) -> list[str]:
    """Tách tin dài theo đoạn (dòng trống) rồi theo dòng; mỗi dòng của bot tự đóng thẻ của nó. Một dòng dài hơn giới hạn
    (hiếm) bị bỏ thẻ rồi cắt, để không gửi HTML hỏng."""
    if len(text) <= limit:
        return [text]
    out: list[str] = []
    cur = ""
    for block in text.split("\n\n"):
        for line in block.split("\n") if len(block) > limit else [block]:
            if len(line) > limit:
                line = html.escape(html.unescape(TAG_RE.sub("", line)))[: limit - 1] + "…"
            sep = "\n\n" if cur and line is block else "\n" if cur else ""
            if len(cur) + len(sep) + len(line) > limit:
                out.append(cur)
                cur, sep = "", ""
            cur += sep + line
    if cur:
        out.append(cur)
    return out


VERDICT = {"malicious": "độc hại", "suspicious": "đáng ngờ, cần xác minh", "benign": "vô hại"}


def fmt_injection(e: dict[str, Any]) -> str:
    """Cờ prompt injection do hook gắn (phát hiện bằng mẫu, trước khi gọi LLM)."""
    hits = e.get("injection_suspected") or []
    if not hits:
        return ""
    kinds = ", ".join(dict.fromkeys(h.get("kind", "?") for h in hits))
    return (f"\n🧲 <b>Nghi prompt injection</b>: dữ liệu từ máy đích chứa câu nhắm vào AI ({esc(kinds)}). "
            "Nội dung này được cách ly, agent không làm theo và phải báo cáo việc cố thao túng.")


def fmt_agent(a: dict[str, Any]) -> str:
    lines = [f"🤖 <b>Agent {esc(a['model'])}</b>: {a['steps']} bước · {a['repairs']} lần tự sửa · "
             f"{(a.get('cost') or 0):.3f} USD · {a.get('duration_s')} giây"]
    ea = a.get("event_assessment")
    if ea:
        v = VERDICT.get(ea.get("verdict") or "")
        lines.append(f"⚠️ <b>Liên hệ với cảnh báo</b>{f' — kết luận: <b>{v}</b>' if v else ''}: {esc(ea.get('explanation'))}")
        if ea.get("manipulation_attempt"):
            lines.append(f"🧲 <b>Phát hiện cố thao túng AI:</b> {esc(ea['manipulation_attempt'])}")
        if ea.get("related_findings"):
            lines.append("Điểm yếu bị lợi dụng: " + ", ".join(f"<code>{esc(f)}</code>" for f in ea["related_findings"]))
        lines += [f"• {esc(x)}" for x in (ea.get("urgent_actions") or [])[:4]]
    if a.get("chains"):
        lines.append(f"<b>Chuỗi tấn công ({len(a['chains'])}):</b>")
        lines += [f"{BAND_ICON.get(c['band'], '•')} {esc(c['name'])} — sửa trước: "
                  + ", ".join(f"<code>{esc(x)}</code>" for x in c["break_points"][:3]) for c in a["chains"][:4]]
    if a.get("top"):
        lines.append("<b>Ưu tiên:</b> " + " → ".join(f"<code>{esc(t['id'])}</code>" for t in a["top"][:5]))
    if a.get("summary"):
        s = a["summary"]
        lines.append(f"<i>{esc(s if len(s) < 900 else s[:900] + '…')}</i>")
    return "\n".join(lines)
