"""Điều phối chu trình: thu thập -> phân tích facts -> đánh giá rule -> chấm điểm -> lưu.

Cấu trúc thư mục một lần chạy (runs/<run_id>/):
    raw/<host>.out      output thô của helper (bằng chứng gốc, có thể replay)
    raw/<host>.err      stderr / chẩn đoán
    raw/<host>.scan.json  kết quả quét cổng từ auditor
    facts/<host>.json   facts đã phân tích + nguồn + vấn đề thu thập
    results.json        RunResult đầy đủ (đầu vào cho báo cáo và AI agent)
"""
from __future__ import annotations

import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from . import SCHEMA_VERSION, __version__
from .config import Settings
from . import openvas, wazuh
from .facts import FactStore, ParseContext, add_exposure_facts, lynis_summary, parse_raw
from .models import Asset, CheckResult, CollectionInfo, HostResult, Inventory, RunResult, RuleSet
from .rules import evaluate_rule
from .scanner import scan_tcp
from .scoring import SCORING_METHOD, compute_risk, fleet_summary, host_score
from .transport import ReplayTransport, Transport

Log = Callable[[str], None]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_dir(base: Path) -> tuple[str, Path]:
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)
    path = base / run_id
    (path / "raw").mkdir(parents=True, exist_ok=True)
    (path / "facts").mkdir(parents=True, exist_ok=True)
    return run_id, path


def select_assets(inv: Inventory, hosts: Optional[list[str]], include_optional: bool) -> list[Asset]:
    out = []
    for a in inv.assets:
        if hosts:
            if a.id in hosts:
                out.append(a)
            continue
        if a.in_scope is True or (a.in_scope == "optional" and include_optional):
            out.append(a)
    if hosts:
        missing = set(hosts) - {a.id for a in out}
        if missing:
            raise KeyError(f"Không có trong inventory: {sorted(missing)}")
    return out


# -----------------------------------------------------------------------------
# Thu thập
# -----------------------------------------------------------------------------
def collect_one(asset: Asset, transport: Transport, settings: Settings, run_dir: Path,
                do_scan: bool, log: Log) -> None:
    raw_dir = run_dir / "raw"
    if asset.os_family not in ("linux", "windows"):
        (raw_dir / f"{asset.id}.err").write_text(f"SKIPPED: chưa hỗ trợ {asset.os}\n", encoding="utf-8")
        log(f"  - {asset.id}: bỏ qua ({asset.os})")
        return
    started = _now()
    r = transport.collect(asset, settings.collection.command_timeout)
    (raw_dir / f"{asset.id}.out").write_text(r.stdout, encoding="utf-8")
    (raw_dir / f"{asset.id}.err").write_text(
        f"# transport: {r.description}\n# started_at: {started}\n# rc: {r.rc}\n# duration_s: {r.duration_s:.2f}\n"
        + r.stderr, encoding="utf-8")
    scan: dict = {"enabled": False}
    if isinstance(transport, ReplayTransport):
        src = transport.dir / f"{asset.id}.scan.json"
        if src.exists():
            scan = json.loads(src.read_text(encoding="utf-8"))
    elif do_scan:
        try:
            ports = scan_tcp(asset.target, settings.scan.ports, settings.scan.timeout, settings.scan.max_workers)
            scan = {"enabled": True, "target": asset.target, "ports_scanned": len(settings.scan.ports),
                    "open": ports, "at": _now()}
        except OSError as e:
            scan = {"enabled": True, "target": asset.target, "error": f"Quét cổng thất bại: {e}"}
    (raw_dir / f"{asset.id}.scan.json").write_text(json.dumps(scan, indent=2), encoding="utf-8")
    log(f"  - {asset.id}: thu thập rc={r.rc} trong {r.duration_s:.1f}s"
        + (f", quét {len(scan.get('open', []))} cổng mở" if scan.get("open") is not None and scan.get("enabled") else ""))


def collect(assets: list[Asset], transport: Transport, settings: Settings, run_dir: Path,
            do_scan: bool, log: Log) -> None:
    with ThreadPoolExecutor(max_workers=max(1, settings.collection.max_workers)) as ex:
        list(ex.map(lambda a: collect_one(a, transport, settings, run_dir, do_scan, log), assets))


# -----------------------------------------------------------------------------
# Đánh giá (chỉ đọc từ thư mục run -> có thể chạy lại khi đổi rule)
# -----------------------------------------------------------------------------
def _read_err_header(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if line.startswith("# ") and ": " in line:
            k, v = line[2:].split(": ", 1)
            out[k] = v
    return out


VERIFY_DIR = Path(__file__).resolve().parents[2] / "rules" / "_retired"
_VERIFY: dict = {}


def verification_ruleset():
    """26 luật trùng check CIS, chạy NGẦM: không tạo phát hiện, không tính điểm; chỉ dùng để hiệu chỉnh check CIS
    của Wazuh khi bộ thu thập có bằng chứng ngược (cấu hình đang hiệu lực, drop-in, giá trị sysctl đang chạy)."""
    if "rs" not in _VERIFY:
        try:
            from .rules import load_ruleset
            _VERIFY["rs"] = load_ruleset(VERIFY_DIR) if VERIFY_DIR.exists() else None
        except Exception:  # bộ luật ngầm lỗi không được làm hỏng lần chạy chính
            _VERIFY["rs"] = None
    return _VERIFY["rs"]


def assess_one(asset: Asset, run_dir: Path, settings: Settings, inv: Inventory,
               ruleset: RuleSet) -> tuple[HostResult, Optional[FactStore]]:
    raw_dir = run_dir / "raw"
    out_p, err_p = raw_dir / f"{asset.id}.out", raw_dir / f"{asset.id}.err"
    err_text = err_p.read_text(encoding="utf-8") if err_p.exists() else ""
    hdr = _read_err_header(err_text)
    if err_text.startswith("SKIPPED"):
        return HostResult(asset=asset, collection=CollectionInfo(
            status="skipped", transport="-", errors=[err_text.split(":", 1)[1].strip()])), None
    raw = out_p.read_text(encoding="utf-8") if out_p.exists() else ""
    transport_name = hdr.get("transport", "?").split(" ", 1)[0]
    diag = [l for l in err_text.splitlines() if l.strip() and not l.startswith("# ")]
    ctx = ParseContext(dormant_account_days=settings.policy.dormant_account_days,
                       supported_os=settings.policy.supported_os,
                       apt_lists_max_age_days=settings.policy.apt_lists_max_age_days,
                       windows_approved_admins=list(settings.policy.windows_approved_admins))
    store, sections, done = parse_raw(raw, ctx)
    info = CollectionInfo(
        status="ok", transport=transport_name, started_at=hdr.get("started_at"),
        duration_s=float(hdr.get("duration_s", 0) or 0),
        helper_version=store.facts.get("meta.helper_version"),
        collected_at=store.facts.get("meta.collected_at"),
        sections={n: (s.rc if not s.absent else 0) for n, s in sections.items()},
    )
    if not sections:
        info.status = "failed"
        info.errors = diag[-5:] or [f"Không có dữ liệu (rc={hdr.get('rc', '?')})"]
        return HostResult(asset=asset, collection=info), None
    if not done:
        info.errors.append("Output bị cắt cụt (thiếu marker kết thúc) - có thể do timeout")
    if store.facts.get("meta.euid") not in (0, None):
        info.errors.append("Helper không chạy với quyền root/Administrator: một số dữ liệu sẽ thiếu")
    exp_ver = (settings.collection.expected_win_helper_version if store.facts.get("meta.os_family") == "windows"
               else settings.collection.expected_helper_version)
    if info.helper_version and info.helper_version != exp_ver:
        info.errors.append(f"Phiên bản helper trên máy đích {info.helper_version} khác bản mong đợi {exp_ver}: "
                           f"chạy lại provision_target.sh")
    info.errors.extend(f"{s}: {p}" for s, p in sorted(store.problems.items()))
    if info.errors:
        info.status = "partial"

    scan_p = raw_dir / f"{asset.id}.scan.json"
    scan = json.loads(scan_p.read_text(encoding="utf-8")) if scan_p.exists() else {"enabled": False}
    if scan.get("error"):
        info.errors.append(scan["error"])
        info.status = "partial"
    elif scan.get("enabled"):
        add_exposure_facts(store, scan.get("open", []), asset.declared_tcp_ports)
    else:
        add_exposure_facts(store, None, asset.declared_tcp_ports)

    results: list[CheckResult] = []
    for rule in ruleset.rules:
        res = evaluate_rule(rule, store, asset)
        if res.status == "FAIL":
            res.risk = compute_risk(rule, asset, inv)
        results.append(res)
    host = HostResult(asset=asset, collection=info, results=results)
    host.score = host_score(results)
    vrs = verification_ruleset()
    if vrs is not None:
        vres = []
        for rule in vrs.rules:
            vr = evaluate_rule(rule, store, asset)
            st = str(getattr(vr.status, "value", vr.status))
            if st in ("PASS", "FAIL"):
                vres.append({"rule_id": vr.rule_id, "title": vr.title, "status": st, "message": vr.message,
                             "evidence": vr.evidence})
        host.sources["verification"] = {
            "note": "Luật kiểm chứng ngầm (rules/_retired): không tạo phát hiện, không tính điểm; chỉ dùng để hiệu chỉnh "
                    "check CIS của Wazuh khi có bằng chứng ngược",
            "results": vres}
    lyn = lynis_summary(store)
    if lyn is not None:
        host.sources["lynis"] = lyn
    facts_dump = {
        "host": asset.id,
        "facts": {k: v for k, v in store.facts.items() if not k.split(".", 1)[-1].startswith("_")},
        "sources": store.sources,
        "problems": store.problems,
    }
    (run_dir / "facts" / f"{asset.id}.json").write_text(
        json.dumps(facts_dump, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return host, store


def assess(assets: list[Asset], run_dir: Path, settings: Settings, inv: Inventory, inv_sha: str,
           ruleset: RuleSet, run_id: str, started_at: str) -> RunResult:
    (run_dir / "facts").mkdir(exist_ok=True)
    hosts = [assess_one(a, run_dir, settings, inv, ruleset)[0] for a in assets]
    result = RunResult(
        schema_version=SCHEMA_VERSION, run_id=run_id, tool_version=__version__,
        started_at=started_at, finished_at=_now(),
        ruleset={"name": ruleset.name, "version": ruleset.version, "sha256": ruleset.sha256,
                 "rule_count": len(ruleset.rules)},
        inventory_sha256=inv_sha, scoring=SCORING_METHOD, hosts=hosts,
        summary=fleet_summary(hosts, inv),
    )
    saved = openvas.load_saved(run_dir)       # kết quả OpenVAS đã nhập trước đó: gắn lại khi đánh giá lại
    if saved:
        openvas.attach(result, saved, inv)
    saved_wz = wazuh.load_saved(run_dir)      # tương tự với Wazuh SCA
    if saved_wz:
        wazuh.attach(result, saved_wz, inv)
    from . import policy
    policy.annotate(result)
    (run_dir / "results.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return result


def run(assets: list[Asset], transport: Transport, settings: Settings, inv: Inventory, inv_sha: str,
        ruleset: RuleSet, runs_dir: Path, do_scan: bool, log: Log) -> tuple[RunResult, Path]:
    started = _now()
    run_id, run_dir = new_run_dir(runs_dir)
    log(f"Run {run_id}: {len(assets)} máy, transport={transport.name}")
    t0 = time.monotonic()
    collect(assets, transport, settings, run_dir, do_scan, log)
    result = assess(assets, run_dir, settings, inv, inv_sha, ruleset, run_id, started)
    log(f"Hoàn tất thu thập + đánh giá trong {time.monotonic() - t0:.1f}s")
    return result, run_dir
