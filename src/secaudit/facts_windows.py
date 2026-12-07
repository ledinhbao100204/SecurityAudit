"""Chuyển output của collect.ps1 (Windows) thành facts `win.*`.

Mỗi section của collect.ps1 là một dòng JSON. Facts phản ánh TRẠNG THÁI HIỆU LỰC trên máy
(không phải khóa Group Policy như bộ CIS Windows của Wazuh SCA), nên khi hai nguồn mâu thuẫn
AI agent có căn cứ để phân xử.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .facts import FactStore, ParseContext, Section, _int, _usable

WinParser = Callable[[dict[str, Section], FactStore, ParseContext], None]
WIN_PARSERS: list[WinParser] = []

# Tài khoản dịch vụ/tích hợp sẵn không tính là "quản trị viên ngoài danh sách"
_BUILTIN_ADMIN_RID = "-500"


def win_parser(fn: WinParser) -> WinParser:
    WIN_PARSERS.append(fn)
    return fn


def _json(secs: dict[str, Section], name: str, store: FactStore) -> Optional[Any]:
    s = _usable(secs, name, store)
    if not s or s.absent or not s.lines:
        return None
    try:
        data = json.loads("\n".join(s.lines))
    except json.JSONDecodeError as e:
        store.problems[name] = f"JSON lỗi: {e}"
        return None
    if isinstance(data, dict) and set(data) == {"error"}:
        store.problems[name] = f"lệnh thu thập lỗi: {data['error']}"
        return None
    return data


def _bool(v: Any) -> Optional[bool]:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    return str(v).strip().lower() in ("1", "true", "yes", "enabled")


def _short(name: str) -> str:
    """'WS-01\\\\helpdesk' -> 'helpdesk'"""
    return name.split("\\")[-1]


def _age_days(iso: Optional[str], now_epoch: Optional[int]) -> Optional[int]:
    if not iso:
        return None
    try:
        d = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    now = datetime.fromtimestamp(now_epoch, timezone.utc) if now_epoch else datetime.now(timezone.utc)
    return max(0, (now - d).days)


@win_parser
def w_meta(secs, store, ctx):
    m = _json(secs, "meta", store)
    if not isinstance(m, dict):
        return
    store.set("meta.helper_version", m.get("helper_version"), "meta")
    store.set("meta.collected_at", m.get("collected_at"), "meta")
    store.set("meta.epoch", _int(m.get("epoch")), "meta")
    store.set("meta.euid", _int(m.get("euid")), "meta")
    store.set("meta.os_family", "windows", "meta")
    store.set("meta.user", m.get("user"), "meta")


@win_parser
def w_os(secs, store, ctx):
    o = _json(secs, "win_os", store)
    if not isinstance(o, dict):
        return
    src = "Win32_OperatingSystem + HKLM\\...\\CurrentVersion"
    store.set("os.id", "windows", src)
    store.set("os.version_id", o.get("version"), src)
    store.set("os.pretty_name", f"{o.get('caption')} {o.get('display') or ''} (build {o.get('build')}.{o.get('ubr')})".strip(), src)
    store.set("win.os.build", _int(o.get("build")), src)
    store.set("win.os.edition", o.get("edition"), src)


@win_parser
def w_smb(secs, store, ctx):
    d = _json(secs, "win_smb", store)
    if not isinstance(d, dict):
        return
    src = "Get-SmbServerConfiguration / Get-WindowsOptionalFeature SMB1Protocol"
    feat = (d.get("smb1_feature") or "")
    store.set("win.smb.smb1_server", _bool(d.get("smb1_server")), src)
    store.set("win.smb.smb1_feature", feat or None, src)
    store.set("win.smb.smb1_enabled", bool(_bool(d.get("smb1_server")) or feat.lower().startswith("enabled")), src)
    store.set("win.smb.server_require_signing", _bool(d.get("server_require_signing")), "Get-SmbServerConfiguration")
    store.set("win.smb.server_enable_signing", _bool(d.get("server_enable_signing")), "Get-SmbServerConfiguration")
    store.set("win.smb.client_require_signing", _bool(d.get("client_require_signing")), "Get-SmbClientConfiguration")
    store.set("win.smb.server_running", (d.get("lanmanserver_status") or "").lower() == "running", "Get-Service LanmanServer")


@win_parser
def w_rdp(secs, store, ctx):
    d = _json(secs, "win_rdp", store)
    if not isinstance(d, dict):
        return
    src = "HKLM\\System\\CurrentControlSet\\Control\\Terminal Server (+ khóa Policies nếu có)"
    deny = d.get("policy_deny_connections")
    deny = d.get("deny_connections") if deny is None else deny
    enabled = _int(deny) == 0
    ua = d.get("policy_user_auth")
    ua = d.get("user_authentication") if ua is None else ua
    nla = _int(ua) == 1
    store.set("win.rdp.enabled", enabled, src)
    store.set("win.rdp.nla_required", nla, src)
    store.set("win.rdp.nla_missing", bool(enabled and not nla), src)
    store.set("win.rdp.security_layer", _int(d.get("security_layer")), src)


@win_parser
def w_firewall(secs, store, ctx):
    d = _json(secs, "win_firewall", store)
    if not isinstance(d, dict):
        return
    src = "Get-NetFirewallProfile + Get-NetConnectionProfile"
    profiles = d.get("profiles") or []
    if isinstance(profiles, dict):
        profiles = [profiles]
    active = d.get("active") or []
    if isinstance(active, dict):
        active = [active]
    state = {p.get("name"): bool(_bool(p.get("enabled"))) for p in profiles}
    cats = sorted({a.get("category") for a in active if a.get("category")})
    cat_to_profile = {"DomainAuthenticated": "Domain", "Private": "Private", "Public": "Public"}
    store.set("win.firewall.profiles", state, src)
    store.set("win.firewall.disabled_profiles", sorted(n for n, on in state.items() if not on), src)
    store.set("win.firewall.active_categories", cats, src)
    store.set("win.firewall.active_profile_disabled",
              sorted(c for c in cats if state.get(cat_to_profile.get(c, c)) is False), src)


@win_parser
def w_accounts(secs, store, ctx):
    d = _json(secs, "win_accounts", store)
    if not isinstance(d, dict):
        return
    src = "Get-LocalUser + Get-LocalGroupMember (nhóm SID S-1-5-32-544)"
    users = d.get("users") or []
    if isinstance(users, dict):
        users = [users]
    admins = d.get("admins") or []
    if isinstance(admins, dict):
        admins = [admins]
    by_name = {u.get("name"): u for u in users}
    approved = {a.lower() for a in ctx.windows_approved_admins}
    admin_names = [_short(a.get("name") or "") for a in admins]
    unapproved = []
    for a in admins:
        n = _short(a.get("name") or "")
        if (a.get("sid") or "").endswith(_BUILTIN_ADMIN_RID) or n.lower() in approved:
            continue
        if (a.get("class") or "").lower() == "group":
            unapproved.append(n)
            continue
        u = by_name.get(n)
        if u is not None and not u.get("enabled"):
            continue                       # tài khoản đã vô hiệu hoá
        unapproved.append(n)
    enabled = sorted(u["name"] for u in users if u.get("enabled"))
    store.set("win.accounts.enabled_users", enabled, src)
    store.set("win.accounts.admins", admin_names, src)
    store.set("win.accounts.approved_admins", sorted(ctx.windows_approved_admins), "policy.windows_approved_admins")
    store.set("win.accounts.unapproved_admins", sorted(unapproved), src + " so với policy.windows_approved_admins")
    store.set("win.accounts.no_password_required",
              sorted(u["name"] for u in users if u.get("enabled") and not u.get("password_required")), src)
    guest = next((u for u in users if (u.get("sid") or "").endswith("-501")), None)
    store.set("win.accounts.guest_enabled", bool(guest and guest.get("enabled")), src)


@win_parser
def w_secpol(secs, store, ctx):
    d = _json(secs, "win_secpol", store)
    if not isinstance(d, dict):
        return
    src = "secedit /export [System Access]"
    minlen = _int(d.get("MinimumPasswordLength"))
    lockout = _int(d.get("LockoutBadCount"))
    store.set("win.password.min_length", minlen, src)
    store.set("win.password.complexity", _int(d.get("PasswordComplexity")) == 1, src)
    store.set("win.password.max_age_days", _int(d.get("MaximumPasswordAge")), src)
    store.set("win.password.history", _int(d.get("PasswordHistorySize")), src)
    store.set("win.password.lockout_threshold", lockout, src)
    store.set("win.password.lockout_ok", lockout is not None and 1 <= lockout <= 10, src)


@win_parser
def w_update(secs, store, ctx):
    d = _json(secs, "win_update", store)
    if not isinstance(d, dict):
        return
    src = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU + wuauserv + Get-HotFix"
    no_au = _int(d.get("no_auto_update")) == 1
    svc_disabled = (d.get("wuauserv_start") or "").lower() == "disabled"
    au_notify_only = _int(d.get("au_options")) == 2
    store.set("win.update.auto_update_disabled", bool(no_au or svc_disabled or au_notify_only), src)
    store.set("win.update.no_auto_update_policy", no_au, src)
    store.set("win.update.wuauserv_start", d.get("wuauserv_start"), src)
    store.set("win.update.last_hotfix", d.get("last_hotfix"), "Get-HotFix")
    store.set("win.update.last_hotfix_date", d.get("last_hotfix_date"), "Get-HotFix")
    store.set("win.update.last_hotfix_age_days", _age_days(d.get("last_hotfix_date"), store.get("meta.epoch")), "Get-HotFix")


@win_parser
def w_defender(secs, store, ctx):
    d = _json(secs, "win_defender", store)
    if not isinstance(d, dict):
        return
    src = "Get-MpComputerStatus"
    store.set("win.defender.realtime", bool(_bool(d.get("realtime")) and _bool(d.get("antivirus_enabled"))), src)
    store.set("win.defender.signature_age_days", _int(d.get("signature_age")), src)


@win_parser
def w_uac(secs, store, ctx):
    d = _json(secs, "win_uac", store)
    if not isinstance(d, dict):
        return
    src = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
    store.set("win.uac.enabled", _int(d.get("enable_lua")) != 0, src)
    store.set("win.uac.consent_prompt_admin", _int(d.get("consent_prompt_admin")), src)


@win_parser
def w_listen(secs, store, ctx):
    d = _json(secs, "win_listen", store)
    if d is None:
        return
    if isinstance(d, dict):
        d = [d]
    store.set("network.listening", [{"port": x.get("port"), "address": x.get("address"), "process": x.get("process")}
                                    for x in d], "Get-NetTCPConnection -State Listen")
    store.set("network.listening_ports", sorted({_int(x.get("port")) for x in d if x.get("port") is not None}),
              "Get-NetTCPConnection -State Listen")
