"""Hàng đợi công việc của dịch vụ nền: mọi kênh kích hoạt (Telegram, cảnh báo Wazuh) đưa việc vào đây.

Mỗi lúc chỉ chạy MỘT việc (tránh hai lần thu thập đè nhau và chi phí API chồng lên). Việc được chạy bằng chính dòng
lệnh secaudit (subprocess), nên hành vi giống hệt khi gõ tay và có log đầy đủ. Mỗi việc dùng agent phải qua kiểm tra
trần chi phí trong ngày; cảnh báo của cùng một máy chỉ kích hoạt một lần trong khoảng thời gian chờ.
"""
from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .. import drift
from ..config import BotSettings
from ..models import RunResult

VN = timezone(timedelta(hours=7))
# Chi phí ước tính một lần chạy agent (USD), từ các lần chạy thật trên 5 máy; dùng để chặn trước khi chạy.
EST_COST = {"claude-haiku-5-5": 0.15, "claude-sonnet-5-5": 1.00, "claude-opus-5-5": 2.00}
MODEL_ALIASES = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}


@dataclass
class Job:
    id: int
    kind: str                         # scan | analyze | alert
    source: str                       # telegram | wazuh | test
    params: dict[str, Any] = field(default_factory=dict)
    status: str = "queued"            # queued | running | done | failed
    created: str = ""
    started: Optional[str] = None
    finished: Optional[str] = None
    run_dir: Optional[str] = None
    agent_dir: Optional[str] = None
    cost: float = 0.0
    error: Optional[str] = None
    result: dict[str, Any] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)     # output từng dòng khi đang chạy (giao diện web xem trực tiếp)


def _now() -> str:
    return datetime.now(VN).strftime("%Y-%m-%d %H:%M:%S")


# Chống lặp theo LOẠI cảnh báo (01/12/2026). Trước đây thời gian chờ tính chung: một lần kiểm toán do file cấu hình bị đổi
# làm Auditor bỏ qua cả cuộc tấn công xảy ra ngay sau đó. Nay mỗi loại có thời gian chờ riêng: cơn bão cảnh báo cùng loại
# (nhiều rule dò mật khẩu, hay lần hoàn tác cấu hình) vẫn chỉ kích hoạt một lần, nhưng tấn công và thay đổi cấu hình không
# chặn nhau.
ALERT_KINDS = {"config_change": "thay đổi cấu hình", "attack": "tấn công"}


def alert_kind(event: dict[str, Any]) -> str:
    return "config_change" if event.get("change") or event.get("path") else "attack"


Runner = Callable[[list[str]], tuple[int, str]]
Notify = Callable[[Job, str], None]         # (việc, giai đoạn: queued | started | done | failed)


def subprocess_runner(base: list[str]) -> Runner:
    """Chạy `python -m secaudit.cli <global opts> <args>`; trả (mã thoát, 4000 ký tự cuối của output).

    Output được đọc từng dòng và chuyển cho `run.on_line` (nếu Service gắn vào) để giao diện web xem trực tiếp."""
    def run(args: list[str]) -> tuple[int, str]:
        import os
        env = {**os.environ, "PYTHONUNBUFFERED": "1"}
        p = subprocess.Popen([sys.executable, "-m", "secaudit.cli", *base, *args], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
        tail: list[str] = []
        t0 = time.time()
        assert p.stdout is not None
        for line in p.stdout:
            line = line.rstrip("\n")
            tail.append(line)
            tail = tail[-200:]
            if run.on_line:                       # type: ignore[attr-defined]
                run.on_line(line)                 # type: ignore[attr-defined]
            if time.time() - t0 > 3600:
                p.kill()
                tail.append("[hết thời gian 3600s]")
                break
        rc = p.wait()
        return rc, "\n".join(tail)[-4000:]
    run.on_line = None                            # type: ignore[attr-defined]
    return run


class BudgetError(RuntimeError):
    pass


class Service:
    def __init__(self, cfg: BotSettings, runs_dir: Path, runner: Runner, notify: Notify,
                 hosts: Optional[list[str]] = None):
        self.cfg, self.runs_dir, self.runner, self.notify = cfg, runs_dir, runner, notify
        self.hosts = hosts or []
        self.state_dir = runs_dir / "_service"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.q: "queue.Queue[Job]" = queue.Queue()
        self.lock = threading.Lock()
        self.jobs: list[Job] = []
        self.current: Optional[Job] = None
        self.last_alert: dict[str, float] = self._restore_last_alert()   # loại cảnh báo -> lúc kích hoạt gần nhất
        if hasattr(runner, "on_line"):
            runner.on_line = self._on_line         # type: ignore[attr-defined]
        log = self.state_dir / "jobs.jsonl"          # số thứ tự việc nối tiếp qua các lần khởi động lại
        self._next = sum(1 for _ in log.open(encoding="utf-8")) if log.exists() else 0

    def _restore_last_alert(self) -> dict[str, float]:
        """Đọc lại lần kích hoạt gần nhất của mỗi loại từ alerts.jsonl, để khởi động lại bot không xoá thời gian chờ."""
        out: dict[str, float] = {}
        p = self.state_dir / "alerts.jsonl"
        if not p.exists():
            return out
        for line in p.read_text(encoding="utf-8").splitlines()[-500:]:
            try:
                rec = json.loads(line)
                if rec.get("accepted"):
                    t = datetime.strptime(rec["at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=VN).timestamp()
                    k = rec.get("kind") or alert_kind(rec)
                    out[k] = max(out.get(k, 0.0), t)
            except (ValueError, KeyError, TypeError):
                continue
        return out

    # ---- trạng thái ---------------------------------------------------------------------------
    def _log_job(self, job: Job) -> None:
        d = asdict(job)
        log = d.pop("log")
        with (self.state_dir / "jobs.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(d, ensure_ascii=False) + "\n")
        (self.state_dir / "logs").mkdir(exist_ok=True)
        (self.state_dir / "logs" / f"job-{job.id}.log").write_text("\n".join(log), encoding="utf-8")

    def _on_line(self, line: str) -> None:
        job = self.current
        if job is not None:
            job.log.append(line)
            if len(job.log) > 5000:
                del job.log[:1000]

    def _log_alert(self, event: dict[str, Any], accepted: bool, reason: str, job_id: Optional[int]) -> None:
        rec = {"at": _now(), "accepted": accepted, "reason": reason, "job": job_id, "kind": alert_kind(event),
               **{k: event.get(k) for k in ("host", "agent_name", "level", "rule_id", "description", "groups",
                                           "mitre", "srcip", "srcuser", "time")},
               **({"path": event["change"].get("path")} if isinstance(event.get("change"), dict) else {}),
               **({"injection_suspected": event["injection_suspected"]} if event.get("injection_suspected") else {})}
        with (self.state_dir / "alerts.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def history(self, limit: int = 200) -> list[dict[str, Any]]:
        """Việc đã xong (từ log) + việc đang chờ/chạy (trong bộ nhớ), mới nhất trước."""
        p = self.state_dir / "jobs.jsonl"
        done = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []
        with self.lock:
            live = [asdict(j) for j in self.jobs if j.status in ("queued", "running")]
        for d in live:
            d.pop("log", None)
        return (live[::-1] + done[::-1])[:limit]

    def find(self, job_id: int) -> Optional[Job]:
        with self.lock:
            return next((j for j in self.jobs if j.id == job_id), None)

    def spent_today(self) -> float:
        """Tổng chi phí các việc đã xong hôm nay (đọc từ log, nên đúng cả sau khi khởi động lại dịch vụ)."""
        p = self.state_dir / "jobs.jsonl"
        today = datetime.now(VN).strftime("%Y-%m-%d")
        if not p.exists():
            return 0.0
        tot = 0.0
        for line in p.read_text(encoding="utf-8").splitlines():
            j = json.loads(line)
            if j.get("finished", "").startswith(today) and j.get("status") in ("done", "failed"):
                tot += float(j.get("cost") or 0)
        return round(tot, 4)

    def pending_cost(self) -> float:
        with self.lock:
            js = list(self.q.queue) + ([self.current] if self.current else [])
        return sum(EST_COST.get(j.params.get("model", ""), 0.0) for j in js if j.kind in ("analyze", "alert", "full"))

    def latest_run(self) -> Optional[Path]:
        """Lần thu thập mới nhất (bỏ các bản sao kịch bản như <run>-B)."""
        runs = sorted(p for p in self.runs_dir.glob("2*") if (p / "results.json").exists() and p.name.count("-") == 1
                      ) if self.runs_dir.exists() else []          # tên gốc: 20261125T021849Z-6edf; bản sao: ...-6edf-B
        full = [r for r in runs if self._n_hosts(r) >= len(self.hosts)] if self.hosts else runs
        return (full or runs)[-1] if runs else None   # ưu tiên lần quét đủ mọi máy (bỏ lần quét một máy)

    @staticmethod
    def _n_hosts(run: Path) -> int:
        try:
            return len(json.loads((run / "results.json").read_text(encoding="utf-8")).get("hosts") or [])
        except (OSError, ValueError):
            return 0

    def latest_report(self) -> Optional[Path]:
        reps = sorted(self.runs_dir.glob("2*/agent/*/bao_cao.html"), key=lambda p: p.stat().st_mtime)
        return reps[-1] if reps else None

    # ---- nhận việc ----------------------------------------------------------------------------
    def submit(self, kind: str, source: str, **params: Any) -> Job:
        if kind in ("analyze", "alert", "full"):
            model = MODEL_ALIASES.get(params.get("model") or "", params.get("model") or self.cfg.default_model)
            params["model"] = model
            est = EST_COST.get(model, 1.5)
            used = self.spent_today() + self.pending_cost()
            if used + est > self.cfg.daily_budget_usd:
                raise BudgetError(f"Vượt trần chi phí hôm nay: đã dùng/đang chờ {used:.2f} USD + lần này ~{est:.2f} USD "
                                  f"> {self.cfg.daily_budget_usd:.2f} USD (bot.daily_budget_usd)")
        with self.lock:
            self._next += 1
            job = Job(id=self._next, kind=kind, source=source, params=params, created=_now())
            self.jobs.append(job)
            self.jobs = self.jobs[-50:]
        self.q.put(job)
        self.notify(job, "queued")
        return job

    def on_alert(self, event: dict[str, Any]) -> tuple[bool, str]:
        ok, why, job = self._decide_alert(event)
        try:
            self._log_alert(event, ok, why, job.id if job else None)
        except OSError:
            pass
        return ok, why

    def _decide_alert(self, event: dict[str, Any]) -> tuple[bool, str, Optional[Job]]:
        """Cảnh báo SIEM đã chuẩn hoá (host, level, description...). Trả (nhận?, lý do, việc)."""
        host = event.get("host")
        if not host or (self.hosts and host not in self.hosts):
            return False, f"máy '{event.get('agent_name') or event.get('agent_ip')}' không có trong inventory", None
        if int(event.get("level") or 0) < self.cfg.alert_min_level:
            return False, f"mức {event.get('level')} thấp hơn ngưỡng {self.cfg.alert_min_level}", None
        if event.get("srcip") and event.get("srcip") in self.cfg.alert_ignore_sources:
            return False, f"nguồn {event.get('srcip')} là công cụ quét của hệ thống (alert_ignore_sources)", None
        ignored = sorted(set(event.get("groups") or []) & set(self.cfg.alert_ignore_groups))
        if ignored and not event.get("change"):   # file cấu hình bảo mật bị đổi (FIM, mức >= ngưỡng): luôn xét
            return False, f"nhóm {', '.join(ignored)} không phải dấu hiệu tấn công (alert_ignore_groups)", None
        now = time.time()
        kind = alert_kind(event)
        last = self.last_alert.get(kind, 0.0)
        if now - last < self.cfg.alert_cooldown_min * 60:
            return False, (f"vừa kiểm toán toàn hệ thống do cảnh báo {ALERT_KINDS[kind]} {int((now - last) / 60)} phút "
                           f"trước (chờ {self.cfg.alert_cooldown_min} phút; loại cảnh báo khác vẫn được nhận)"), None
        try:
            job = self.submit("alert", "wazuh", model=self.cfg.alert_model, event=event)
        except BudgetError as e:
            return False, str(e), None
        self.last_alert[kind] = now
        return True, "đã đưa vào hàng đợi", job

    # ---- chạy việc ----------------------------------------------------------------------------
    def _scan(self, job: Job) -> Path:
        before = {p.name for p in self.runs_dir.glob("*")} if self.runs_dir.exists() else set()
        args = ["run"] + (["--hosts", job.params["hosts"]] if job.params.get("hosts") else [])
        rc, out = self.runner(args)
        new = sorted(p for p in self.runs_dir.glob("*") if p.name not in before and (p / "results.json").exists())
        if not new:
            raise RuntimeError(f"Thu thập thất bại (mã {rc}): {out[-600:]}")
        run = new[-1]
        job.run_dir = str(run)
        extra = []
        xml = Path(self.cfg.openvas_xml).expanduser() if self.cfg.openvas_xml else None
        if xml and xml.exists():
            rc2, out2 = self.runner(["import-openvas", str(xml), str(run)])
            extra.append("OpenVAS" if rc2 == 0 else f"OpenVAS lỗi: {out2[-200:]}")
        if self.cfg.wazuh_api:
            rc3, out3 = self.runner(["import-wazuh", str(run), "--api", self.cfg.wazuh_api, "--user", self.cfg.wazuh_user,
                                     "--password-file", self.cfg.wazuh_password_file])
            extra.append("Wazuh SCA" if rc3 == 0 else f"Wazuh lỗi: {out3[-200:]}")
        job.result["sources"] = extra
        job.result["scan"] = scan_summary(run)
        d = drift.changes_since_previous(run)
        if d:
            job.result["drift"] = d
        return run

    def _analyze(self, job: Job, run: Path) -> None:
        tag = f"tg{job.id}"
        args = ["agent", str(run), "--model", job.params["model"], "--tag", tag]
        if job.params.get("event"):
            ev = self.state_dir / f"event-{job.id}.json"
            ev.write_text(json.dumps(job.params["event"], ensure_ascii=False, indent=2), encoding="utf-8")
            args += ["--event", str(ev)]
        rc, out = self.runner(args)
        ad = run / "agent" / f"{job.params['model']}-{tag}"
        job.agent_dir = str(ad)
        if not (ad / "assessment.json").exists():
            raise RuntimeError(f"Agent không tạo được kết quả (mã {rc}): {out[-600:]}")
        a = json.loads((ad / "assessment.json").read_text(encoding="utf-8"))
        job.cost = float((a.get("usage") or {}).get("cost_usd") or 0)
        job.result["agent"] = agent_summary(a, ad)
        if a.get("status") != "completed":
            raise RuntimeError(f"Agent chưa hoàn tất: {a.get('error')}")

    def run_job(self, job: Job) -> None:
        job.status, job.started = "running", _now()
        self.current = job
        self.notify(job, "started")
        try:
            if job.kind == "scan":
                self._scan(job)
            elif job.kind == "analyze":
                run = Path(job.params["run_dir"]) if job.params.get("run_dir") else self.latest_run()
                if not run:
                    raise RuntimeError("Chưa có lần quét nào: dùng /quet trước")
                job.run_dir = str(run)
                self._analyze(job, run)
            elif job.kind in ("alert", "full"):
                run = self._scan(job)
                self._analyze(job, run)
            job.status = "done"
        except Exception as e:                       # noqa: BLE001 - mọi lỗi đều báo về cho người dùng
            job.status, job.error = "failed", str(e)[:1500]
        finally:
            job.finished = _now()
            self.current = None
            self._log_job(job)
            self.notify(job, job.status)

    def worker(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                job = self.q.get(timeout=1)
            except queue.Empty:
                continue
            self.run_job(job)


# -------------------------------------------------------------------------------------------------
# Tóm tắt kết quả để gửi đi (bot định dạng)
# -------------------------------------------------------------------------------------------------
def scan_summary(run: Path) -> dict[str, Any]:
    r = RunResult.model_validate_json((run / "results.json").read_text(encoding="utf-8"))
    findings = sorted(((h.asset.id, f) for h in r.hosts for f in h.findings), key=lambda x: -(x[1].risk.score if x[1].risk else 0))
    return {"run_id": r.run_id, "compliance": r.summary.compliance, "findings": r.summary.findings_total,
            "bands": dict(r.summary.band_counts),
            "hosts": [{"host": h.asset.id, "compliance": h.score.compliance if h.score else None,
                       "findings": len(h.findings), "status": h.collection.status} for h in r.hosts],
            "top": [{"id": f"{hid}:{f.rule_id}", "title": f.title, "score": f.risk.score if f.risk else None}
                    for hid, f in findings[:5]]}


def agent_summary(a: dict[str, Any], ad: Path) -> dict[str, Any]:
    items = {it["finding_id"]: it for h in a.get("hosts", {}).values() for it in h.get("findings", [])}
    return {"model": a.get("model"), "status": a.get("status"), "steps": a.get("steps"), "repairs": a.get("repairs"),
            "duration_s": a.get("duration_s"), "cost": (a.get("usage") or {}).get("cost_usd"),
            "summary": a.get("summary"),
            "chains": [{"name": c.get("name"), "band": c.get("band"), "break_points": c.get("break_points", [])}
                       for c in a.get("chains", [])],
            "top": [{"id": f, "score": items[f]["likelihood"] * items[f]["impact"] if f in items else None}
                    for f in a.get("top_priorities", [])[:5]],
            "event": a.get("event"), "event_assessment": a.get("event_assessment"),
            "report": str(ad / "bao_cao.html") if (ad / "bao_cao.html").exists() else None}
