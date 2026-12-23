"""Giao diện web của secaudit: xem kết quả, chạy kiểm toán, theo dõi agent suy luận trực tiếp, cảnh báo SIEM.

Chạy chung tiến trình với bot Telegram (lệnh `secaudit bot`, bật bằng bot.web_bind) và dùng CHUNG hàng đợi việc:
bấm nút trên web hay gõ /quet trên Telegram đều đưa việc vào một chỗ, mỗi lúc một việc, cùng trần chi phí.

Chỉ dùng thư viện chuẩn (http.server) + Jinja2: không cần cài thêm gì, không có bước build frontend.
Bảo vệ: đăng nhập bằng mật khẩu (file quyền 600, tự sinh nếu chưa có), cookie phiên HttpOnly + SameSite=Strict,
kiểm tra Origin cho mọi POST, chỉ phục vụ file .html nằm trong thư mục runs/.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from jinja2 import Environment, PackageLoader, select_autoescape

from .. import BRAND, TAGLINE, drift
from . import data as D

SESSION_TTL = 12 * 3600
COOKIE = "sa_session"


def ensure_password(path: Path) -> tuple[str, bool]:
    """Đọc mật khẩu web; chưa có thì sinh ngẫu nhiên và lưu (chmod 600). Trả (mật khẩu, vừa tạo?)."""
    path = path.expanduser()
    if path.exists():
        return path.read_text(encoding="utf-8").strip(), False
    path.parent.mkdir(parents=True, exist_ok=True)
    pw = secrets.token_urlsafe(12)
    path.write_text(pw + "\n", encoding="utf-8")
    path.chmod(0o600)
    return pw, True


class WebApp:
    def __init__(self, svc: Any, runs_dir: Path, policy_file: Path, password: str, budget: float,
                 log: Callable[[str], None] = print, viewer_password: Optional[str] = None,
                 rules_dirs: str = "rules/linux,rules/windows"):
        self.svc, self.runs_dir, self.policy_file = svc, runs_dir, policy_file
        self.password, self.budget, self.log = password, budget, log
        self.viewer_password = viewer_password          # tài khoản chỉ xem: không gửi việc (không tốn API)
        self.sessions: dict[str, tuple[float, str]] = {}  # token -> (hết hạn, vai trò admin|viewer)
        self.local = threading.local()
        self.rules_dirs = rules_dirs
        self._rules: Optional[dict[str, Any]] = None
        self._compliance: Optional[dict[str, Any]] = None
        self.lock = threading.Lock()
        self.env = Environment(loader=PackageLoader("secaudit.web", "templates"),
                               autoescape=select_autoescape(["html"]))
        self.env.filters["band_vi"] = lambda b: D.BAND_VI.get(b or "", b or "—")
        self.env.filters["pct"] = lambda v: "—" if v is None else f"{v * 100:.0f}%"
        self.env.filters["num"] = lambda v, n=2: "—" if v is None else f"{v:.{n}f}"
        self.env.filters["run_label"] = D.run_label
        self.env.filters["agree_vi"] = lambda a: {"confirmed": "nguồn khác xác nhận", "conflict": "mâu thuẫn giữa các nguồn",
                                                  "single_source": "chỉ tầng 1 thấy", "partial": "khớp một phần"}.get(a or "", a or "—")
        self.env.filters["auth_vi"] = lambda a: ", ".join(f"{k.upper()} {'✓' if v == 'success' else '✗'}"
                                                          for k, v in (a or {}).items()) or "không đăng nhập"

    # ---- phiên đăng nhập ---------------------------------------------------------------------
    def check_password(self, pw: str) -> Optional[str]:
        """Trả vai trò ứng với mật khẩu (so sánh thời gian hằng), None nếu sai."""
        b = pw.encode()
        if hmac.compare_digest(b, self.password.encode()):
            return "admin"
        if self.viewer_password and hmac.compare_digest(b, self.viewer_password.encode()):
            return "viewer"
        return None

    def new_session(self, role: str = "admin") -> str:
        tok = secrets.token_urlsafe(32)
        with self.lock:
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now}
            self.sessions[tok] = (now + SESSION_TTL, role)
        return tok

    def role(self, tok: Optional[str]) -> Optional[str]:
        if not tok:
            return None
        with self.lock:
            v = self.sessions.get(tok)
            return v[1] if v and v[0] > time.time() else None

    def valid(self, tok: Optional[str]) -> bool:
        return self.role(tok) is not None

    def drop(self, tok: Optional[str]) -> None:
        with self.lock:
            self.sessions.pop(tok or "", None)

    # ---- trang -------------------------------------------------------------------------------
    def render(self, name: str, **ctx: Any) -> bytes:
        base = {"spent": self.svc.spent_today(), "budget": self.budget, "current": self.svc.current,
                "queued": self.svc.q.qsize(), "role": getattr(self.local, "role", "admin"),
                "brand": BRAND, "tagline": TAGLINE}
        return self.env.get_template(name).render(**base, **ctx).encode("utf-8")

    def page_overview(self, run_name: Optional[str] = None) -> bytes:
        runs = [r for r in D.list_runs(self.runs_dir) if not r.name.endswith("-B")]
        if not runs:
            return self.render("overview.html", page="overview", run=None)
        latest = self.svc.latest_run()                 # lần quét đủ mọi máy gần nhất
        full = [r for r in runs if (r / "results.json").exists() and D.run_summary(r)["hosts"] >= len(self.svc.hosts)] or runs
        chosen = self.runs_dir / run_name if run_name and "/" not in run_name and (self.runs_dir / run_name / "results.json").exists() else None
        run = chosen or (latest if latest and latest.name in {r.name for r in full} else full[0])
        analysed = [r for r in full if D.latest_agent(r)]
        # Điểm CIS, so với chuẩn, lỗi tầng 1 luôn là của lần quét đang xem; agent chỉ hiện nếu đã phân tích đúng lần quét này
        last_analysed = analysed[0] if analysed and analysed[0].name != run.name and not D.latest_agent(run) else None
        rows = D.host_rows(run)
        la = D.latest_agent(run)
        sm = D.run_summary(run)
        trend = [t for t in (D.run_summary(r) for r in full[:15]) if t.get("host_ids") == sm.get("host_ids")][::-1]
        ag_bands = {b: sum((r["agent"] or {}).get(b, 0) for r in rows) for b in D.BANDS}
        return self.render("overview.html", page="overview", run=run.name, sm=sm, rows=rows,
                           net=D.network_map(self.runs_dir, self.policy_file, rows), chains=D.chains(run) if la else [],
                           agent=la[1] if la else None, agent_dir=la[0].name if la else None,
                           ag_bands=ag_bands if la else None, trend=trend, pending=None,
                           chosen=bool(chosen), last_analysed=last_analysed.name if last_analysed else None)

    def page_run(self) -> bytes:
        hosts = list(self.svc.hosts)
        return self.render("run.html", page="run", hosts=hosts, history=self.svc.history(15),
                           models=[("claude-haiku-5-5", "Haiku 5.5"), ("claude-sonnet-5-5", "Sonnet 5.5")])

    def page_runs(self) -> bytes:
        return self.render("runs.html", page="runs", runs=[D.run_summary(r) for r in D.list_runs(self.runs_dir)[:60]])

    def page_run_detail(self, name: str) -> Optional[bytes]:
        run = self.runs_dir / name
        if "/" in name or not (run / "results.json").exists():
            return None
        rows = D.host_rows(run)
        return self.render("run_detail.html", page="runs", sm=D.run_summary(run), rows=rows, chains=D.chains(run),
                           net=D.network_map(self.runs_dir, self.policy_file, rows),
                           drift=drift.changes_since_previous(run))

    def page_plan(self, name: str, agent: Optional[str]) -> Optional[bytes]:
        """Kế hoạch khắc phục (script) của một lần quét; tạo lại mỗi lần mở từ dữ liệu sẵn có (không gọi API)."""
        from ..plan import write_plan
        run = self.runs_dir / name
        if "/" in name or (agent and "/" in agent) or not (run / "results.json").exists():
            return None
        out = write_plan(run, self.policy_file.parent / "assets.yaml", self.policy_file, agent)
        plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
        files = sorted(f.name for f in out.iterdir() if f.suffix in (".sh", ".ps1", ".md"))
        return self.render("plan.html", page="runs", plan=plan, files=files, run=name, folder=out.name)

    def plan_file(self, rel: str) -> Optional[Path]:
        """runs/<run>/plan/<thư mục>/<file .sh|.ps1|.md|.json>, không cho thoát khỏi runs/."""
        parts = rel.split("/")
        if len(parts) != 3:
            return None
        p = (self.runs_dir / parts[0] / "plan" / parts[1] / parts[2]).resolve()
        if self.runs_dir.resolve() not in p.parents or p.suffix not in (".sh", ".ps1", ".md", ".json") or not p.is_file():
            return None
        return p

    def page_host(self, host: str, run_name: Optional[str]) -> Optional[bytes]:
        run = (self.runs_dir / run_name) if run_name and "/" not in run_name else self.svc.latest_run()
        if not run or not (run / "results.json").exists():
            return None
        d = D.host_detail(run, host, self.policy_file)
        if not d:
            return None
        return self.render("host.html", page="overview", d=d, a=d["asset"], run=run.name)

    def page_guide(self) -> bytes:
        return self.render("guide.html", page="guide")

    def page_alerts(self) -> bytes:
        hist = self.svc.history(300)
        return self.render("alerts.html", page="alerts", alerts=D.alerts(self.svc.state_dir),
                           results=D.job_event_results(hist), cfg=self.svc.cfg)

    def page_experiments(self) -> bytes:
        runs = D.list_runs(self.runs_dir)
        tier1 = [s for s in (D.run_summary(r) for r in runs[:40]) if s["precision"] is not None]
        return self.render("experiments.html", page="experiments", rows=D.all_experiments(self.runs_dir), tier1=tier1,
                           ab=(ab := D.ab_compares(self.runs_dir)), ab_sum=D.ab_summary(ab))

    def rules(self) -> dict[str, Any]:
        if self._rules is None:
            from ..rules import load_ruleset
            try:
                self._rules = {r.id: r for r in load_ruleset(self.rules_dirs).rules}
            except Exception as e:              # noqa: BLE001
                self.log(f"[web] không nạp được bộ quy tắc: {e}")
                self._rules = {}
        return self._rules

    def compliance(self) -> dict[str, Any]:
        if self._compliance is None:
            import yaml
            p = Path(self.rules_dirs.split(",")[0]).parent / "compliance.yaml"
            self._compliance = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {}
        return self._compliance

    def page_rule(self, ref: str) -> Optional[bytes]:
        host, _, rid = ref.rpartition(":")
        rule = self.rules().get(rid)
        if not rule:
            return None
        comp = self.compliance()
        controls = [(c, (comp.get("controls") or {}).get(c, "")) for c in (comp.get("map") or {}).get(rid, [])]
        run = self.svc.latest_run()
        fid = f"{host}:{rid}" if host else None
        return self.render("rule.html", page="rule", rule=rule, host=host or None, controls=controls,
                           hosts=D.rule_hosts(run, rid), run=run.name if run else None,
                           agent=D.agent_item(run, fid) if fid else None,
                           shift=D.expected_shift(self.policy_file.parent.parent, fid) if fid else None)

    # ---- API ---------------------------------------------------------------------------------
    def api_state(self) -> dict[str, Any]:
        cur = self.svc.current
        return {"current": _job_brief(cur) if cur else None, "queued": [_job_brief(j) for j in list(self.svc.q.queue)],
                "spent": self.svc.spent_today(), "budget": self.budget}

    def api_log(self, job_id: int, since: int) -> dict[str, Any]:
        job = self.svc.find(job_id)
        if job is not None:
            lines = list(job.log)
            out = {"job": _job_brief(job), "result": job.result if job.status in ("done", "failed") else None,
                   "error": job.error}
        else:
            p = self.svc.state_dir / "logs" / f"job-{job_id}.log"
            lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
            rec = next((j for j in self.svc.history(500) if j.get("id") == job_id), None)
            if rec is None:
                return {"error": "không có việc này"}
            out = {"job": {k: rec.get(k) for k in ("id", "kind", "status", "params", "created", "started",
                                                     "finished", "cost")},
                   "result": rec.get("result"), "error": rec.get("error")}
        out["lines"] = lines[since:]
        out["next"] = len(lines)
        return out

    def api_submit(self, form: dict[str, str], by: str = "") -> tuple[int, dict[str, Any]]:
        from ..service.jobs import BudgetError
        kind = form.get("kind")
        try:
            if kind == "scan":
                h = form.get("hosts") or ""
                if h and h != "all" and h not in self.svc.hosts:
                    return 400, {"error": f"máy '{h}' không có trong inventory"}
                job = self.svc.submit("scan", "web", hosts="" if h in ("", "all") else h, by=by)
            elif kind == "analyze":
                model = form.get("model") or "claude-haiku-5-5"
                if model not in ("claude-haiku-5-5", "claude-sonnet-5-5"):
                    return 400, {"error": "mô hình không hợp lệ"}
                params: dict[str, Any] = {"model": model, "by": by}
                if form.get("run"):
                    run = self.runs_dir / form["run"]
                    if "/" in form["run"] or not (run / "results.json").exists():
                        return 400, {"error": "lần quét không tồn tại"}
                    params["run_dir"] = str(run)
                job = self.svc.submit("analyze", "web", **params)
            elif kind == "full":                    # quét rồi phân tích ngay
                model = form.get("model") or "claude-haiku-5-5"
                if model not in ("claude-haiku-5-5", "claude-sonnet-5-5"):
                    return 400, {"error": "mô hình không hợp lệ"}
                job = self.svc.submit("full", "web", model=model, by=by)
            else:
                return 400, {"error": "loại việc không hợp lệ"}
        except BudgetError as e:
            return 409, {"error": str(e)}
        self.log(f"[web] việc #{job.id} ({kind}, {form.get('model') or '-'}) gửi từ {by}")
        return 200, {"job": job.id}

    # ---- tệp báo cáo ---------------------------------------------------------------------------
    def report_path(self, rel: str) -> Optional[Path]:
        p = (self.runs_dir / rel).resolve()
        root = self.runs_dir.resolve()
        if root not in p.parents or p.suffix != ".html" or not p.is_file():
            return None
        return p


def _job_brief(j: Any) -> dict[str, Any]:
    return {"id": j.id, "kind": j.kind, "source": j.source, "status": j.status, "model": j.params.get("model"),
            "hosts": j.params.get("hosts"), "created": j.created, "started": j.started, "log_len": len(j.log),
            "event": (j.params.get("event") or {}).get("description") if j.params.get("event") else None}


def make_handler(app: WebApp) -> type[BaseHTTPRequestHandler]:
    class H(BaseHTTPRequestHandler):
        server_version = "secaudit-web"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:     # chỉ ghi lỗi, không ghi mọi request
            if args and str(args[1] if len(args) > 1 else "").startswith(("4", "5")):
                app.log(f"[web] {self.address_string()} {fmt % args}")

        # -- tiện ích --
        def _tok(self) -> Optional[str]:
            c = SimpleCookie(self.headers.get("Cookie") or "")
            return c[COOKIE].value if COOKIE in c else None

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8",
                  headers: Optional[dict[str, str]] = None, csp: bool = True) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
            if csp:
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                                 "img-src 'self' data:; frame-ancestors 'self'; form-action 'self'")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _redirect(self, to: str, headers: Optional[dict[str, str]] = None) -> None:
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", to)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _form(self) -> dict[str, str]:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 64 * 1024:
                return {}
            raw = self.rfile.read(n).decode("utf-8", "replace")
            if "json" in (self.headers.get("Content-Type") or ""):
                try:
                    return {k: str(v) for k, v in json.loads(raw or "{}").items()}
                except ValueError:
                    return {}
            return {k: v[0] for k, v in parse_qs(raw).items()}

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True                     # trình duyệt cũ / curl; cookie SameSite=Strict vẫn chặn CSRF
            return urlparse(origin).netloc == (self.headers.get("Host") or "")

        # -- định tuyến --
        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            u = urlparse(self.path)
            path = u.path.rstrip("/") or "/"
            if path == "/login":
                return self._send(200, app.render("login.html", page="login", error=None))
            if path == "/static/app.css":
                css = (Path(__file__).parent / "static" / "app.css").read_bytes()
                return self._send(200, css, "text/css; charset=utf-8")
            app.local.role = app.role(self._tok())
            if not app.local.role:
                if path.startswith("/api/"):
                    return self._json(401, {"error": "chưa đăng nhập"})
                return self._redirect("/login")
            try:
                if path == "/":
                    return self._send(200, app.page_overview((parse_qs(u.query).get("run") or [None])[0]))
                if path == "/chay":
                    return self._send(200, app.page_run())
                if path == "/lan-quet":
                    return self._send(200, app.page_runs())
                if path.startswith("/lan-quet/"):
                    body = app.page_run_detail(path.split("/", 2)[2])
                    return self._send(200, body) if body else self._send(404, b"Khong tim thay")
                if path.startswith("/quy-tac/"):
                    from urllib.parse import unquote
                    body = app.page_rule(unquote(path[len("/quy-tac/"):]))
                    return self._send(200, body) if body else self._send(404, "Không có quy tắc này".encode("utf-8"))
                if path.startswith("/may/"):
                    rn = (parse_qs(u.query).get("run") or [None])[0]
                    body = app.page_host(path[len("/may/"):], rn)
                    return self._send(200, body) if body else self._send(404, "Không có máy này".encode("utf-8"))
                if path == "/huong-dan":
                    return self._send(200, app.page_guide())
                if path == "/canh-bao":
                    return self._send(200, app.page_alerts())
                if path == "/thuc-nghiem":
                    return self._send(200, app.page_experiments())
                if path.startswith("/ke-hoach/"):
                    from urllib.parse import unquote
                    rest = unquote(path[len("/ke-hoach/"):])
                    if rest.count("/") == 2:
                        f = app.plan_file(rest)
                        if not f:
                            return self._send(404, b"Khong tim thay")
                        return self._send(200, f.read_bytes(), "text/plain; charset=utf-8",
                                          {"Content-Disposition": f'attachment; filename="{f.name}"'})
                    body = app.page_plan(rest, (parse_qs(u.query).get("agent") or [None])[0])
                    return self._send(200, body) if body else self._send(404, b"Khong tim thay")
                if path.startswith("/bao-cao/"):
                    p = app.report_path(path[len("/bao-cao/"):])
                    if not p:
                        return self._send(404, b"Khong tim thay")
                    return self._send(200, p.read_bytes(), csp=False)
                if path == "/api/state":
                    return self._json(200, app.api_state())
                if path.startswith("/api/jobs/") and path.endswith("/log"):
                    jid = int(path.split("/")[3])
                    since = int((parse_qs(u.query).get("since") or ["0"])[0])
                    return self._json(200, app.api_log(jid, max(0, since)))
            except (ValueError, IndexError):
                return self._send(400, b"Yeu cau khong hop le")
            except Exception as e:              # noqa: BLE001 - không để lỗi một trang làm sập dịch vụ
                app.log(f"[web] lỗi {path}: {e!r}")
                return self._send(500, "Lỗi máy chủ: xem bot.log".encode("utf-8"))
            return self._send(404, b"Khong tim thay")

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            if not self._same_origin():
                return self._send(403, b"Origin khong hop le")
            if path == "/login":
                f = self._form()
                time.sleep(0.4)                 # làm chậm dò mật khẩu
                role = app.check_password(f.get("password") or "")
                if role:
                    tok = app.new_session(role)
                    app.log(f"[web] {time.strftime('%d/%m %H:%M:%S')} đăng nhập ({role}) từ {self.client_address[0]}")
                    return self._redirect("/", {"Set-Cookie": f"{COOKIE}={tok}; HttpOnly; SameSite=Strict; Path=/; "
                                                              f"Max-Age={SESSION_TTL}"})
                app.log(f"[web] đăng nhập sai từ {self.client_address[0]}")
                return self._send(401, app.render("login.html", page="login", error="Sai mật khẩu"))
            if not app.valid(self._tok()):
                return self._json(401, {"error": "chưa đăng nhập"})
            if path == "/logout":
                app.drop(self._tok())
                return self._redirect("/login", {"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/"})
            if path == "/api/jobs":
                if app.role(self._tok()) != "admin":
                    return self._json(403, {"error": "tài khoản chỉ xem"})
                code, obj = app.api_submit(self._form(), by=self.client_address[0])
                return self._json(code, obj)
            return self._send(404, b"Khong tim thay")

    return H


def make_web_server(bind: str, app: WebApp) -> ThreadingHTTPServer:
    host, _, port = bind.rpartition(":")
    srv = ThreadingHTTPServer((host or "0.0.0.0", int(port)), make_handler(app))
    srv.daemon_threads = True
    return srv
