"""Xuất kế hoạch khắc phục thành script cho từng máy (bổ sung 01/12/2026). Script KHÔNG tự chạy.

Phân vai:
  - AI agent quyết định THỨ TỰ và NGỮ CẢNH: giai đoạn trong lộ trình (immediate / short_term / medium_term), thứ tự ưu
    tiên, mức rủi ro theo ngữ cảnh, khuyến nghị riêng cho vai trò của máy.
  - LỆNH lấy từ thư viện rule đã duyệt (remediation.commands / verify / caution trong rules/*.yaml), không bao giờ từ
    văn bản do LLM sinh ra. Riêng FW-001 (bật tường lửa host), lệnh được sinh từ network_policy.yaml: chỉ mở đúng các
    luồng được phép tới máy đó, thay cho lệnh chung `ufw allow 22/tcp`.
  - Script mặc định chỉ IN (chạy thử). Muốn áp dụng phải chạy với --apply (Linux) / -Apply (Windows); mỗi bước hỏi
    xác nhận, sao lưu cấu hình trước, chạy lệnh kiểm tra sau. Lệnh khởi động lại máy không bao giờ được chạy tự động.

  secaudit plan runs/<id> [--agent <thư mục agent>]   -> runs/<id>/plan/<agent>/fix_<máy>.sh|.ps1 + README.md
"""
from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from .models import RunResult

PHASE_ORDER = {"immediate": 0, "short_term": 1, "medium_term": 2}
PHASE_LABEL = {"immediate": "Ngay (24-72 giờ)", "short_term": "Ngắn hạn (2 tuần)", "medium_term": "Trung hạn (3 tháng)",
               None: "Chưa xếp lịch trong lộ trình"}
BACKUP_PATHS = "/etc/ssh /etc/sudoers /etc/sudoers.d /etc/ufw /etc/postgresql /etc/security /etc/apt/apt.conf.d " \
               "/etc/login.defs /etc/pam.d /etc/audit /etc/default/ufw"
REBOOT = ("restart-computer", "shutdown", "reboot")
# Mẫu lệnh trong rule có chỗ trống <user>: điền từ bằng chứng của chính phát hiện đó (tài khoản cụ thể trên máy này).
USER_KEYS = ("accounts.dormant_unlocked", "accounts.uid0_non_root", "accounts.empty_password",
             "password.users_max_days_over_365", "win.accounts.unapproved_admins")
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
PLACEHOLDER_RE = re.compile(r"<[^<>\s]{1,40}>")


def _users(evidence: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for k in USER_KEYS:
        v = evidence.get(k)
        for x in (v if isinstance(v, list) else []):
            name = str(x).split(" (")[0].split(":")[0].strip()
            if USER_RE.match(name) and name not in out:
                out.append(name)
    return out


def fill_placeholders(cmds: list[str], verify: Optional[str], evidence: dict[str, Any],
                      host_ip: Optional[str] = None) -> tuple[list[str], Optional[str], bool]:
    """Điền <user> từ bằng chứng (mỗi tài khoản một dòng) và <IP_MAY> từ inventory. Trả về (lệnh, verify, còn chỗ trống
    không). Dòng chú thích giữ nguyên. Không bao giờ tự điền bí mật (vd <mật_khẩu_mạnh>): bước đó để làm thủ công."""
    users = _users(evidence)
    if host_ip and re.fullmatch(r"[0-9a-fA-F:.]{3,45}", host_ip):
        cmds = [c.replace("<IP_MAY>", host_ip) if not c.lstrip().startswith("#") else c for c in cmds]
    out: list[str] = []
    for c in cmds:
        if "<user>" in c and users and not c.lstrip().startswith("#"):
            out += [c.replace("<user>", u) for u in users]
        else:
            out.append(c)
    if verify and "<user>" in verify and users:
        verify = " ; ".join(verify.replace("<user>", u) for u in users) if len(users) > 1 else verify.replace("<user>", users[0])
    left = any(PLACEHOLDER_RE.search(c) for c in out if not c.lstrip().startswith("#"))
    return out, verify, left


def _ip_of(assets: dict[str, dict[str, Any]], name: str) -> Optional[str]:
    return (assets.get(name) or {}).get("address")


def firewall_commands(host: str, policy: dict[str, Any], assets: dict[str, dict[str, Any]]) -> tuple[str, list[str]]:
    """Lệnh ufw cho máy `host` sinh từ network_policy: chặn mặc định chiều vào, chỉ mở các luồng được phép tới nó."""
    zones = policy.get("zones") or {}
    lines = ["sudo ufw --force reset", "sudo ufw default deny incoming", "sudo ufw default allow outgoing"]
    notes: list[str] = []
    for f in policy.get("flows") or []:
        to: list[str] = []
        for x in f.get("to") or []:
            to += [x] if x in assets else list((zones.get(x) or {}).get("hosts") or [])
        if host not in to:
            continue
        srcs: list[str] = []
        for x in (f.get("from") if isinstance(f.get("from"), list) else [f.get("from")]):
            srcs += ["internet"] if x == "internet" else [x] if x in assets else list((zones.get(x) or {}).get("hosts") or [])
        ports = [str(p).lower() for p in f.get("ports") or []]
        for src in srcs:
            ip = None if src == "internet" else _ip_of(assets, src)
            if src != "internet" and not ip:
                notes.append(f"{f.get('id')}: không biết địa chỉ của {src}, bỏ qua")
                continue
            frm = "any" if src == "internet" else ip
            tag = f"{f.get('id')} {src}"
            if "all" in ports:
                lines.append(f"sudo ufw allow from {frm} comment {shlex.quote(tag)}")
            else:
                for p in ports:
                    lines.append(f"sudo ufw allow from {frm} to any port {p} proto tcp comment {shlex.quote(tag)}")
    lines.append("sudo ufw --force enable")
    summary = "Tường lửa theo network_policy: " + ("; ".join(notes) if notes else "mở đúng các luồng được phép tới máy này")
    return summary, lines


def _load_agent(run_dir: Path, agent: Optional[str]) -> tuple[Optional[str], dict[str, Any]]:
    base = run_dir / "agent"
    cands = [base / agent] if agent else sorted((p for p in base.glob("*") if (p / "assessment.json").exists()),
                                                key=lambda p: (p / "assessment.json").stat().st_mtime)
    for p in reversed(cands):
        f = p / "assessment.json"
        if f.exists():
            a = json.loads(f.read_text(encoding="utf-8"))
            if a.get("status") == "completed":
                return p.name, a
    return None, {}


def build_plan(run_dir: Path, assets: dict[str, dict[str, Any]], policy: dict[str, Any],
               agent: Optional[str] = None) -> dict[str, Any]:
    """Kế hoạch dạng dữ liệu: máy -> danh sách bước (theo giai đoạn rồi theo ưu tiên của agent)."""
    result = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    tag, a = _load_agent(run_dir, agent)
    phase_of: dict[str, str] = {}
    phase_actions: dict[str, list[str]] = {}
    for item in a.get("roadmap") or []:
        if not isinstance(item, dict):
            continue
        ph = item.get("phase")
        phase_actions.setdefault(ph, []).extend(str(x) for x in item.get("actions") or [])
        for fid in item.get("finding_ids") or []:
            if fid not in phase_of or PHASE_ORDER.get(ph, 9) < PHASE_ORDER.get(phase_of[fid], 9):
                phase_of[fid] = ph
    prio = {fid: i for i, fid in enumerate(a.get("top_priorities") or [])}
    assessed = {f["finding_id"]: f for h in (a.get("hosts") or {}).values() for f in h.get("findings") or []
                if isinstance(f, dict) and f.get("finding_id")}
    hosts: dict[str, list[dict[str, Any]]] = {}
    manual: dict[str, list[str]] = {}
    for h in result.hosts:
        hid = h.asset.id
        steps = []
        for r in h.results:
            if r.status != "FAIL":
                continue
            fid = f"{hid}:{r.rule_id}"
            ag = assessed.get(fid) or {}
            rem = r.remediation
            cmds = [ln for ln in (rem.commands or "").splitlines() if ln.strip()] if rem else []
            summary = rem.summary if rem else ""
            verify = rem.verify if rem else None
            template = False
            if r.rule_id == "FW-001" and policy:
                summary, cmds = firewall_commands(hid, policy, assets)
            else:
                cmds, verify, template = fill_placeholders(cmds, verify, r.evidence or {}, _ip_of(assets, hid))
            reboot = [c for c in cmds if c.strip().lower().split(" ")[0] in REBOOT]
            cmds = [c for c in cmds if c not in reboot]
            steps.append({
                "finding_id": fid, "rule_id": r.rule_id, "title": r.title, "phase": phase_of.get(fid),
                "priority": prio.get(fid), "band": ag.get("band") or (r.risk.band if r.risk else None),
                "score": (ag["likelihood"] * ag["impact"]) if isinstance(ag.get("likelihood"), int)
                and isinstance(ag.get("impact"), int) else (r.risk.score if r.risk else None),
                "recommendation": ag.get("recommendation"), "summary": summary, "commands": cmds,
                "verify": verify, "caution": rem.caution if rem else None,
                "reboot": bool(reboot), "template": template})
        steps.sort(key=lambda s: (PHASE_ORDER.get(s["phase"], 9), s["priority"] if s["priority"] is not None else 999,
                                  -(s["score"] or 0), s["rule_id"]))
        if steps:
            hosts[hid] = steps
        ext = [f"{x.get('id')}: {x.get('title') or x.get('name') or ''}".strip() for x in
               (h.sources.get("openvas") or {}).get("results", []) if x.get("threat") in ("Critical", "High")]
        if ext:
            manual[hid] = ext
    return {"run": run_dir.name, "agent": tag, "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "os": {h.asset.id: ("windows" if "windows" in (h.asset.os or "").lower() else "linux") for h in result.hosts},
            "hosts": hosts, "phase_actions": phase_actions, "manual": manual, "summary": a.get("summary")}


# ---- sinh script ---------------------------------------------------------------------------------
def _comment(prefix: str, text: Any, width: int = 110) -> list[str]:
    """Chú thích nhiều dòng: dòng đầu có nhãn, các dòng sau thụt vào. Mọi văn bản tự do (kể cả của LLM) chỉ đi qua đây."""
    import textwrap
    lines = textwrap.wrap(" ".join(str(text or "").split()), max(40, width - len(prefix))) or [""]
    pad = "#" + " " * (len(prefix) - 1)
    return [f"{prefix} {lines[0]}"] + [f"{pad} {ln}" for ln in lines[1:]]


def _template_comment(cmds: list[str]) -> list[str]:
    if not cmds:
        return ["# (không có lệnh trong thư viện rule)"]
    return ["# Lệnh mẫu (cần điền thông tin cụ thể, KHÔNG tự chạy):"] + [f"#     {c}" for c in cmds]


def render_bash(host: str, plan: dict[str, Any]) -> str:
    steps = plan["hosts"][host]
    L = ["#!/usr/bin/env bash",
         f"# Kế hoạch khắc phục cho {host} — sinh bởi Auditor (secaudit plan) lúc {plan['created_at']}",
         f"# Lần quét: {plan['run']} · phân tích AI: {plan['agent'] or 'không có (thứ tự theo điểm tầng 1)'}",
         "# Thứ tự do agent xếp (giai đoạn lộ trình, rồi ưu tiên); LỆNH lấy từ thư viện rule đã duyệt, không do AI sinh.",
         "#",
         "#   bash fix_" + host + ".sh            # chạy thử: chỉ in từng bước, không thay đổi gì",
         "#   bash fix_" + host + ".sh --apply    # áp dụng: sao lưu cấu hình trước, hỏi xác nhận TỪNG bước, kiểm tra sau",
         "#",
         "# Luôn giữ một phiên SSH khác đang mở khi sửa SSH/tường lửa. Quét lại bằng Auditor sau khi xong để xác nhận.",
         "set -u",
         'APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1',
         'TS=$(date +%Y%m%d-%H%M%S)',
         "step() {  # step <mã> <tiêu đề> <lệnh...> ; lệnh là một chuỗi bash",
         '  local id="$1" title="$2" cmd="$3" verify="$4"',
         '  printf "\\n\\033[1m== %s — %s\\033[0m\\n" "$id" "$title"',
         '  printf "%s\\n" "$cmd" | sed "s/^/   \\$ /"',
         '  if [ "$APPLY" != 1 ]; then return 0; fi',
         '  read -r -p "   Áp dụng bước này? [y/N] " ans </dev/tty',
         '  case "$ans" in y|Y) ;; *) echo "   bỏ qua"; return 0;; esac',
         '  if bash -c "$cmd"; then echo "   ✓ đã chạy"; else echo "   ✗ lệnh lỗi (mã $?) — dừng để kiểm tra"; exit 1; fi',
         '  if [ -n "$verify" ]; then',
         '    echo "   kiểm tra: $verify"',
         '    if bash -n -c "$verify" 2>/dev/null; then bash -c "$verify" 2>&1 | sed "s/^/     /"; else echo "     (kiểm tra thủ công)"; fi',
         '  fi',
         "}",
         'if [ "$APPLY" = 1 ]; then',
         f'  echo "Sao lưu cấu hình vào /var/backups/secaudit-pre-fix-$TS.tgz ..."',
         f'  sudo tar czf "/var/backups/secaudit-pre-fix-$TS.tgz" --ignore-failed-read {BACKUP_PATHS} 2>/dev/null',
         '  echo "Hoàn tác toàn bộ: sudo tar xzf /var/backups/secaudit-pre-fix-$TS.tgz -C / && sudo systemctl reload ssh"',
         "else",
         '  echo "CHẠY THỬ: chỉ in các bước. Thêm --apply để áp dụng (có hỏi từng bước)."',
         "fi"]
    cur = "?"
    for s in steps:
        if s["phase"] != cur:
            cur = s["phase"]
            L += ["", "#" * 100, f"# GIAI ĐOẠN: {PHASE_LABEL.get(cur, cur)}"]
            for act in (plan["phase_actions"].get(cur) or [])[:6]:
                L += _comment("#   ·", act)
            L.append("#" * 100)
        L += ["", f"# {s['finding_id']} — {s['title']}  [mức {s['band'] or '?'}"
                  + (f", điểm {s['score']}" if s["score"] else "") + (f", ưu tiên #{s['priority'] + 1}" if s["priority"] is not None else "") + "]"]
        if s["recommendation"]:
            L += _comment("# Khuyến nghị theo ngữ cảnh (agent):", s["recommendation"])
        if s["summary"]:
            L += _comment("# Lệnh mặc định của rule:", s["summary"])
        if s["caution"]:
            L += _comment("# THẬN TRỌNG:", s["caution"])
        if s["reboot"]:
            L.append("# Cần khởi động lại máy sau bước này: Auditor không tự khởi động lại.")
        if not s["commands"] or s["template"]:
            L += _template_comment(s["commands"])
            L.append(f"echo; echo '== {s['finding_id']}: cần làm thủ công (lệnh mẫu cần điền thông tin) — xem chú thích "
                     f"trong script.'")
            continue
        cmd = "\n".join(s["commands"])
        L.append(f"step {shlex.quote(s['finding_id'])} {shlex.quote(s['title'])} {shlex.quote(cmd)} "
                 f"{shlex.quote(s['verify'] or '')}")
    for m in plan["manual"].get(host, []):
        L.append(f"# Thủ công (nguồn ngoài, không có lệnh trong thư viện rule): {m}")
    L += ["", 'echo; echo "Xong. Quét lại bằng Auditor (web: Kiểm toán → Quét) để xác nhận các lỗi đã hết."', ""]
    return "\n".join(L)


def render_powershell(host: str, plan: dict[str, Any]) -> str:
    steps = plan["hosts"][host]
    L = [f"# Kế hoạch khắc phục cho {host} — sinh bởi Auditor (secaudit plan) lúc {plan['created_at']}",
         f"# Lần quét: {plan['run']} · phân tích AI: {plan['agent'] or 'không có'}",
         "# Thứ tự do agent xếp; LỆNH lấy từ thư viện rule đã duyệt, không do AI sinh.",
         f"#   powershell -ExecutionPolicy Bypass -File fix_{host}.ps1          # chạy thử: chỉ in",
         f"#   powershell -ExecutionPolicy Bypass -File fix_{host}.ps1 -Apply   # áp dụng, hỏi từng bước (cần Administrator)",
         "param([switch]$Apply)",
         "$ErrorActionPreference = 'Stop'",
         "function Step($Id, $Title, [scriptblock]$Cmd, $Verify) {",
         '  Write-Host "`n== $Id - $Title" -ForegroundColor Cyan',
         '  ($Cmd.ToString().Trim() -split "`n") | ForEach-Object { Write-Host "   > $($_.Trim())" }',
         "  if (-not $Apply) { return }",
         '  if ((Read-Host "   Ap dung buoc nay? [y/N]") -notmatch "^[yY]$") { Write-Host "   bo qua"; return }',
         '  try { & $Cmd; Write-Host "   da chay" -ForegroundColor Green } catch { Write-Host "   loi: $_" -ForegroundColor Red; exit 1 }',
         '  if ($Verify) { Write-Host "   Kiem tra: $Verify" }',
         "}",
         "if ($Apply) {",
         "  $bk = \"$env:ProgramData\\secaudit-pre-fix-$(Get-Date -Format yyyyMMdd-HHmmss)\"",
         "  New-Item -ItemType Directory -Force $bk | Out-Null",
         "  Get-SmbServerConfiguration | Export-Clixml \"$bk\\smb.xml\"; Get-NetFirewallProfile | Export-Clixml \"$bk\\fw.xml\"",
         "  reg export 'HKLM\\System\\CurrentControlSet\\Control\\Terminal Server' \"$bk\\rdp.reg\" /y | Out-Null",
         "  Write-Host \"Da sao luu cau hinh vao $bk\"",
         "} else { Write-Host 'CHAY THU: chi in cac buoc. Them -Apply de ap dung (co hoi tung buoc).' }"]
    cur = "?"
    need_reboot = []
    for s in steps:
        if s["phase"] != cur:
            cur = s["phase"]
            L += ["", "#" * 100, f"# GIAI ĐOẠN: {PHASE_LABEL.get(cur, cur)}", "#" * 100]
        L += ["", f"# {s['finding_id']} — {s['title']}  [mức {s['band'] or '?'}]"]
        if s["recommendation"]:
            L += _comment("# Khuyến nghị theo ngữ cảnh (agent):", s["recommendation"])
        if s["caution"]:
            L += _comment("# THẬN TRỌNG:", s["caution"])
        if s["reboot"]:
            need_reboot.append(s["finding_id"])
        if not s["commands"] or s["template"]:
            L += _template_comment(s["commands"])
            L.append(f"Write-Host \"`n== {s['finding_id']}: can lam thu cong (lenh mau can dien thong tin).\"")
            continue
        verify = (s["verify"] or "").replace("'", "''")
        title = str(s["title"]).replace("'", "''")
        L += [f"Step '{s['finding_id']}' '{title}' {{", *[f"  {c}" for c in s["commands"]], f"}} '{verify}'"]
    if need_reboot:
        L += ["", f"Write-Host \"`nCan khoi dong lai may de hoan tat: {', '.join(need_reboot)}. Auditor KHONG tu khoi dong lai.\""]
    L += ["Write-Host \"`nXong. Quet lai bang Auditor de xac nhan.\"", ""]
    return "\r\n".join(L)


def render_readme(plan: dict[str, Any]) -> str:
    L = [f"# Kế hoạch khắc phục — lần quét `{plan['run']}`", "",
         f"Phân tích AI: `{plan['agent'] or 'không có'}` · sinh lúc {plan['created_at']}.", "",
         "Script **không tự chạy**: mặc định chỉ in các bước; thêm `--apply` (Linux) / `-Apply` (Windows) để áp dụng, mỗi bước "
         "hỏi xác nhận, sao lưu cấu hình trước và chạy lệnh kiểm tra sau. Thứ tự do agent xếp; lệnh lấy từ thư viện rule "
         "đã duyệt; tường lửa (FW-001) sinh từ `network_policy.yaml`.", ""]
    if plan.get("summary"):
        L += ["## Tóm tắt của agent", "", plan["summary"], ""]
    L += ["## Các bước", "", "| Máy | Giai đoạn | Ưu tiên | Phát hiện | Mức | Có lệnh |", "|---|---|---|---|---|---|"]
    for host, steps in plan["hosts"].items():
        for s in steps:
            L.append(f"| {host} | {PHASE_LABEL.get(s['phase'], s['phase'])} | "
                     f"{s['priority'] + 1 if s['priority'] is not None else '—'} | {s['finding_id']} {s['title']} | "
                     f"{s['band'] or '?'} | {'có' if s['commands'] and not s['template'] else 'thủ công'} |")
    if plan["manual"]:
        L += ["", "## Việc thủ công (nguồn ngoài, chưa có lệnh trong thư viện rule)", ""]
        L += [f"- {h}: {m}" for h, ms in plan["manual"].items() for m in ms]
    return "\n".join(L) + "\n"


def write_plan(run_dir: Path, assets_path: Path, policy_path: Path, agent: Optional[str] = None) -> Path:
    inv = yaml.safe_load(assets_path.read_text(encoding="utf-8")) or {}
    assets = {a["id"]: a for a in inv.get("assets", []) if isinstance(a, dict) and a.get("id")}
    policy = yaml.safe_load(policy_path.read_text(encoding="utf-8")) if policy_path.exists() else {}
    plan = build_plan(run_dir, assets, policy or {}, agent)
    out = run_dir / "plan" / (plan["agent"] or "tang1")
    out.mkdir(parents=True, exist_ok=True)
    for host in plan["hosts"]:
        if plan["os"].get(host) == "windows":
            (out / f"fix_{host}.ps1").write_text(render_powershell(host, plan), encoding="utf-8-sig")
        else:
            p = out / f"fix_{host}.sh"
            p.write_text(render_bash(host, plan), encoding="utf-8")
            p.chmod(0o755)
    (out / "README.md").write_text(render_readme(plan), encoding="utf-8")
    (out / "plan.json").write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    return out
