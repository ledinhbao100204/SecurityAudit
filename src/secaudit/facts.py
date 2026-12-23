"""Chuyển output thô của helper thành *facts* có cấu trúc.

Thiết kế: mọi logic phân tích cú pháp nằm ở đây (có unit test), còn rule chỉ
khai báo điều kiện trên facts. Nhờ vậy rule đọc được như checklist, và việc
đánh giá lại (re-assess) không cần kết nối lại máy đích.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

# -----------------------------------------------------------------------------
# Định dạng thô
# -----------------------------------------------------------------------------
_BEGIN = re.compile(r"^@@SECAUDIT-BEGIN (\S+)@@$")
_END = re.compile(r"^@@SECAUDIT-END (\S+) rc=(-?\d+)@@$")
ABSENT = "@@ABSENT@@"
DONE = "@@SECAUDIT-DONE@@"


@dataclass
class Section:
    name: str
    lines: list[str]
    rc: int
    absent: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.absent


def split_sections(raw: str) -> tuple[dict[str, Section], bool]:
    """Tách output thành các section. Trả về (sections, có_marker_DONE)."""
    sections: dict[str, Section] = {}
    current: Optional[str] = None
    buf: list[str] = []
    done = False
    for line in raw.splitlines():
        if line == DONE:
            done = True
            continue
        m = _BEGIN.match(line)
        if m:
            current, buf = m.group(1), []
            continue
        m = _END.match(line)
        if m and current == m.group(1):
            absent = len(buf) == 1 and buf[0].strip() == ABSENT
            sections[current] = Section(current, [] if absent else buf, int(m.group(2)), absent)
            current = None
            continue
        if current is not None:
            buf.append(line)
    return sections, done


def split_files(lines: list[str]) -> dict[str, list[str]]:
    """Tách nội dung theo dòng '>>> FILE <path>' (giữ thứ tự)."""
    files: dict[str, list[str]] = {}
    cur: Optional[str] = None
    for line in lines:
        if line.startswith(">>> FILE "):
            cur = line[len(">>> FILE "):].strip()
            files.setdefault(cur, [])
        elif cur is not None:
            files[cur].append(line)
    return files


def kv_lines(lines: list[str], sep: str = "=") -> dict[str, str]:
    out: dict[str, str] = {}
    for line in lines:
        if sep in line:
            k, v = line.split(sep, 1)
            out[k.strip()] = v.strip()
    return out


# -----------------------------------------------------------------------------
# Fact store
# -----------------------------------------------------------------------------
class MissingFact(KeyError):
    pass


@dataclass
class FactStore:
    facts: dict[str, Any] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)
    problems: dict[str, str] = field(default_factory=dict)   # section -> mô tả lỗi

    def set(self, key: str, value: Any, source: str) -> None:
        self.facts[key] = value
        self.sources[key] = source

    def has(self, key: str) -> bool:
        return key in self.facts

    def get(self, key: str) -> Any:
        if key not in self.facts:
            raise MissingFact(key)
        return self.facts[key]

    def explain_missing(self, key: str) -> str:
        ns = key.split(".", 1)[0]
        related = [f"{s}: {p}" for s, p in self.problems.items() if s in FACT_NAMESPACE_SECTIONS.get(ns, ())]
        if related:
            return f"Không thu thập được '{key}' ({'; '.join(related)})"
        return f"Không thu thập được '{key}'"


# Fact namespace -> các section sinh ra nó (để giải thích lỗi)
FACT_NAMESPACE_SECTIONS: dict[str, tuple[str, ...]] = {
    "meta": ("meta",),
    "os": ("os_release", "kernel"),
    "sysctl": ("sysctl",),
    "sshd": ("sshd_effective", "sshd_config"),
    "ufw": ("ufw",),
    "nft": ("nft_chains",),
    "firewall": ("ufw", "nft_chains"),
    "network": ("listen",),
    "services": ("services", "packages", "listen"),
    "packages": ("packages", "apt_upgradable", "apt_meta"),
    "password": ("login_defs", "pwquality", "pam_password", "passwd", "passwd_status"),
    "accounts": ("passwd", "passwd_status", "lastlog", "login_defs", "priv_groups"),
    "sudo": ("sudoers",),
    "files": ("file_perms", "world_writable_etc", "suid", "secret_files", "file_caps"),
    "cron": ("cron_root",),
    "systemd": ("systemd_root",),
    "web": ("web_exposed",),
    "ssh": ("ssh_keys_perms",),
    "logging": ("auditd", "journald"),
    "nginx": ("nginx",),
    "postgres": ("postgres",),
    "lynis": ("lynis",),
    "exposure": ("listen",),
    "win": ("win_os", "win_smb", "win_rdp", "win_firewall", "win_accounts", "win_secpol",
            "win_update", "win_defender", "win_uac", "win_listen"),
}


@dataclass
class ParseContext:
    dormant_account_days: int = 90
    supported_os: dict[str, list[str]] = field(default_factory=dict)
    apt_lists_max_age_days: int = 7
    windows_approved_admins: list[str] = field(default_factory=lambda: ["Administrator", "secaudit"])
    windows_patch_max_age_days: int = 60


# -----------------------------------------------------------------------------
# Hằng số
# -----------------------------------------------------------------------------
DB_PORTS = {5432: "postgresql", 3306: "mysql", 33060: "mysqlx", 27017: "mongodb",
            6379: "redis", 9200: "elasticsearch", 1433: "mssql", 1521: "oracle", 11211: "memcached"}
WILDCARD_ADDRS = {"0.0.0.0", "*", "::", "[::]"}
INSECURE_PACKAGES = {
    "telnetd": "telnet server", "inetutils-telnetd": "telnet server", "telnetd-ssl": "telnet server",
    "rsh-server": "rsh/rlogin server", "rsh-redone-server": "rsh/rlogin server",
    "tftpd": "tftp server", "tftpd-hpa": "tftp server", "atftpd": "tftp server",
    "nis": "NIS", "talkd": "talk server", "inetutils-talkd": "talk server",
    "vsftpd": "FTP server (cleartext)", "proftpd-basic": "FTP server (cleartext)",
    "pure-ftpd": "FTP server (cleartext)",
}
INSECURE_PORTS = {23: "telnet", 21: "ftp", 69: "tftp", 512: "rexec", 513: "rlogin", 514: "rsh"}
NON_INTERACTIVE_SHELLS = ("nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/halt", "/sbin/shutdown")

# --- 1.3.0 (06/12/2026, sau thử nghiệm mù) --------------------------------------------------------
# File SUID/SGID có sẵn trên Ubuntu Server 24.04 (cài mặc định hoặc theo gói phổ biến trong lab)
SUID_ALLOWLIST = {
    "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/gpasswd", "/usr/bin/mount", "/usr/bin/newgrp", "/usr/bin/passwd",
    "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/umount", "/usr/bin/fusermount3", "/usr/bin/fusermount", "/usr/bin/pkexec",
    "/usr/bin/at", "/usr/sbin/pppd", "/usr/bin/vmware-user-suid-wrapper", "/usr/bin/ntfs-3g",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "/usr/lib/openssh/ssh-keysign",
    "/usr/lib/polkit-1/polkit-agent-helper-1", "/usr/libexec/polkit-agent-helper-1", "/usr/lib/snapd/snap-confine",
    "/usr/lib/eject/dmcrypt-get-device", "/usr/lib/xorg/Xorg.wrap",
    # SGID
    "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/crontab", "/usr/bin/ssh-agent", "/usr/bin/wall",
    "/usr/bin/write.ul", "/usr/bin/bsd-write", "/usr/bin/dotlockfile", "/usr/bin/mlocate", "/usr/bin/plocate",
    "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd", "/usr/lib/x86_64-linux-gnu/utempter/utempter",
}
# Chương trình bị lạm dụng để leo thang đặc quyền khi có bit SUID (trích GTFOBins)
GTFOBINS_SUID = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "find", "vim", "vim.basic", "vim.tiny", "vi", "nano", "less", "more",
    "python", "python3", "perl", "ruby", "php", "lua", "node", "awk", "gawk", "mawk", "nawk", "nmap", "cp", "mv",
    "tar", "zip", "env", "tee", "dd", "chmod", "chown", "docker", "busybox", "socat", "nc", "ncat", "wget", "curl",
    "rsync", "git", "make", "gdb", "strace", "xargs", "time", "timeout", "nice", "ionice", "taskset", "stdbuf",
    "flock", "openssl", "base64", "xxd", "sed", "ed", "cat", "head", "tail", "sort", "od", "hexdump", "systemctl",
    "journalctl", "install", "ln", "cpio", "rlwrap", "watch", "expect", "ssh", "scp", "run-parts", "start-stop-daemon",
}
# --- 1.4.0 ------------------------------------------------------------------------------------------
DANGEROUS_CAPS = {"cap_setuid", "cap_setgid", "cap_sys_admin", "cap_dac_override", "cap_dac_read_search",
                  "cap_sys_ptrace", "cap_sys_module", "cap_chown", "cap_fowner", "cap_sys_rawio", "cap_bpf"}
CAPS_ALLOWLIST = {"/usr/lib/snapd/snap-confine"}   # thành phần hệ thống được thiết kế để giữ capability
# nhóm tương đương root: thành viên leo thang được nếu công cụ tương ứng được cài (disk: đọc/ghi đĩa thô)
ROOT_EQUIV_GROUPS = {"docker": "docker", "lxd": "lxd", "lxc": "lxd", "libvirt": "libvirt", "disk": None}

LOOPBACK_PREFIXES = ("127.", "::1", "localhost")

WEAK_SSH_PATTERNS = {
    "ciphers": [r"-cbc$", r"^arcfour", r"^3des", r"^blowfish", r"^cast128", r"^rijndael"],
    "macs": [r"md5", r"ripemd160", r"-96(-etm@openssh\.com)?$"],
    "kexalgorithms": [r"^diffie-hellman-group1-sha1$", r"^diffie-hellman-group-exchange-sha1$",
                      r"^diffie-hellman-group14-sha1$", r"^gss-.*-sha1-"],
}

# Mặc định biên dịch của OpenSSH 9.x (dùng khi chỉ đọc được sshd_config)
SSHD_COMPILED_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "logingracetime": "120",
    "usepam": "no",
}
SSHD_KEY_ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}


# -----------------------------------------------------------------------------
# Tiện ích
# -----------------------------------------------------------------------------
def _int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _duration_seconds(v: str) -> Optional[int]:
    """'120' | '2m' | '1m30s' -> giây (theo cú pháp TIME FORMATS của sshd)."""
    v = v.strip().lower()
    if v.isdigit():
        return int(v)
    total, matched = 0, False
    for num, unit in re.findall(r"(\d+)([smhdw]?)", v):
        matched = True
        total += int(num) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    return total if matched else None


def _strip_quotes(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def _pg_value(rest: str) -> str:
    """Giá trị tham số postgresql.conf, bỏ comment cuối dòng nhưng tôn trọng dấu nháy."""
    rest = rest.strip()
    if rest.startswith("'"):
        end = rest.find("'", 1)
        while end != -1 and end + 1 < len(rest) and rest[end + 1] == "'":
            end = rest.find("'", end + 2)
        return rest[1:end] if end != -1 else rest[1:]
    return rest.split("#", 1)[0].strip()


# -----------------------------------------------------------------------------
# Parsers theo section
# -----------------------------------------------------------------------------
Parser = Callable[[dict[str, Section], FactStore, ParseContext], None]
PARSERS: list[Parser] = []


def parser(fn: Parser) -> Parser:
    PARSERS.append(fn)
    return fn


def _usable(secs: dict[str, Section], name: str, store: FactStore) -> Optional[Section]:
    """Trả về section nếu dùng được; ghi nhận lỗi nếu section hỏng."""
    s = secs.get(name)
    if s is None:
        store.problems[name] = "thiếu section trong output"
        return None
    if s.absent:
        return s
    if s.rc != 0:
        store.problems[name] = f"lệnh thu thập lỗi (rc={s.rc})"
        return None
    return s


@parser
def p_meta(secs, store, ctx):
    s = _usable(secs, "meta", store)
    if not s:
        return
    kv = kv_lines(s.lines)
    store.set("meta.helper_version", kv.get("helper_version"), "meta")
    store.set("meta.collected_at", kv.get("collected_at"), "meta")
    store.set("meta.epoch", _int(kv.get("epoch")), "meta")
    store.set("meta.euid", _int(kv.get("euid")), "meta")


@parser
def p_os(secs, store, ctx):
    s = _usable(secs, "os_release", store)
    if s and not s.absent:
        kv = {k: _strip_quotes(v) for k, v in kv_lines(s.lines).items()}
        os_id, ver = kv.get("ID", ""), kv.get("VERSION_ID", "")
        store.set("os.id", os_id, "/etc/os-release")
        store.set("os.version_id", ver, "/etc/os-release")
        store.set("os.pretty_name", kv.get("PRETTY_NAME"), "/etc/os-release")
        store.set("os.supported", ver in ctx.supported_os.get(os_id, []), "/etc/os-release + policy.supported_os")
    k = _usable(secs, "kernel", store)
    if k and k.lines:
        store.set("os.kernel", k.lines[0].strip(), "uname -r")


@parser
def p_sysctl(secs, store, ctx):
    s = _usable(secs, "sysctl", store)
    if not s:
        return
    for k, v in kv_lines(s.lines).items():
        if v != "":
            store.set(f"sysctl.{k}", _int(v) if _int(v) is not None else v, f"sysctl {k}")


def _sshd_from_config(files: dict[str, list[str]]) -> dict[str, str]:
    """Mô phỏng cách sshd đọc cấu hình: giá trị đầu tiên thắng, xử lý Include,
    bỏ qua khối Match (chỉ quan tâm cấu hình toàn cục)."""
    values: dict[str, str] = {}
    main = files.get("/etc/ssh/sshd_config", [])
    others = [p for p in files if p != "/etc/ssh/sshd_config"]

    def process(lines: list[str], depth: int = 0) -> None:
        for line in lines:
            parts = line.strip().split(None, 1)
            if not parts:
                continue
            key = parts[0].lower()
            key = SSHD_KEY_ALIASES.get(key, key)
            val = parts[1].strip() if len(parts) > 1 else ""
            if key == "match":
                return
            if key == "include" and depth < 5:
                for pattern in val.split():
                    if not pattern.startswith("/"):
                        pattern = "/etc/ssh/" + pattern
                    for p in sorted(x for x in others if fnmatch.fnmatch(x, pattern)):
                        process(files[p], depth + 1)
                continue
            values.setdefault(key, val.split("#", 1)[0].strip().strip('"'))

    process(main)
    for k, v in SSHD_COMPILED_DEFAULTS.items():
        values.setdefault(k, v)
    return values


@parser
def p_sshd(secs, store, ctx):
    eff = _usable(secs, "sshd_effective", store)
    cfg = _usable(secs, "sshd_config", store)
    if eff is not None and eff.absent:
        store.set("sshd.present", False, "sshd -T (không có sshd)")
        return
    values: dict[str, str] = {}
    source = ""
    if eff is not None and eff.lines:
        for line in eff.lines:
            parts = line.strip().split(None, 1)
            if parts:
                values[parts[0].lower()] = parts[1] if len(parts) > 1 else ""
        source = "sshd -T (cấu hình hiệu lực)"
    elif cfg is not None and not cfg.absent:
        values = _sshd_from_config(split_files(cfg.lines))
        source = "sshd_config (dự phòng: sshd -T không chạy được)"
        store.problems.pop("sshd_effective", None)
    else:
        if eff is not None and not eff.lines:
            store.problems["sshd_effective"] = "sshd -T không trả về dữ liệu"
        return
    store.set("sshd.present", True, source)
    store.set("sshd.source", source, source)
    for key in ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
                "permitemptypasswords", "x11forwarding", "usepam"):
        if key in values:
            store.set(f"sshd.{key}", values[key].lower(), source)
    if "maxauthtries" in values:
        store.set("sshd.maxauthtries", _int(values["maxauthtries"]), source)
    if "logingracetime" in values:
        store.set("sshd.logingracetime", _duration_seconds(values["logingracetime"]), source)
    weak: list[str] = []
    for kind, patterns in WEAK_SSH_PATTERNS.items():
        for alg in values.get(kind, "").split(","):
            alg = alg.strip()
            if alg and any(re.search(p, alg) for p in patterns):
                weak.append(f"{kind}: {alg}")
    store.set("sshd.weak_algorithms", weak, source)


@parser
def p_firewall(secs, store, ctx):
    ufw = _usable(secs, "ufw", store)
    nft = _usable(secs, "nft_chains", store)
    detail: list[str] = []
    ufw_ok = False
    if ufw is not None:
        if ufw.absent:
            store.set("ufw.present", False, "ufw")
        else:
            text = "\n".join(ufw.lines)
            status = re.search(r"^Status:\s*(\w+)", text, re.M)
            default = re.search(r"^Default:\s*(\w+)\s*\(incoming\)", text, re.M)
            st = status.group(1).lower() if status else None
            din = default.group(1).lower() if default else None
            store.set("ufw.present", True, "ufw status verbose")
            store.set("ufw.status", st, "ufw status verbose")
            store.set("ufw.default_incoming", din, "ufw status verbose")
            ufw_ok = st == "active" and din in ("deny", "reject")
            detail.append(f"ufw: {st or '?'}" + (f", mặc định chiều vào: {din}" if din else ""))
    drop_chains: list[str] = []
    if nft is not None and not nft.absent:
        table, chain = "", ""
        for line in nft.lines:
            s = line.strip()
            m = re.match(r"table (\S+) (\S+)", s)
            if m:
                table = f"{m.group(1)} {m.group(2)}"
                continue
            m = re.match(r"chain (\S+)", s)
            if m:
                chain = m.group(1)
                continue
            if "hook input" in s and re.search(r"policy (drop|reject)", s):
                drop_chains.append(f"{table}/{chain}")
        store.set("nft.input_drop_chains", drop_chains, "nft list chains")
        detail.append("nftables: " + (", ".join(drop_chains) + " (policy drop)" if drop_chains
                                      else "không có chain input nào mặc định chặn"))
    if ufw is None and nft is None:
        return
    store.set("firewall.active", ufw_ok or bool(drop_chains), "ufw + nftables")
    store.set("firewall.detail", "; ".join(detail) or "không có công cụ firewall nào", "ufw + nftables")


def _parse_ss(lines: list[str]) -> list[dict[str, Any]]:
    out = []
    for line in lines:
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        host, _, port = local.rpartition(":")
        host = host.split("%", 1)[0]
        proc = re.search(r'\(\("([^"]+)"', line)
        out.append({
            "proto": proto,
            "address": host.strip("[]") if host not in ("[::]",) else "::",
            "raw_address": host,
            "port": _int(port),
            "process": proc.group(1) if proc else None,
        })
    return out


@parser
def p_listen(secs, store, ctx):
    s = _usable(secs, "listen", store)
    if s is not None and s.absent:
        store.problems["listen"] = "máy đích không có lệnh ss (gói iproute2)"
    if not s or s.absent:
        return
    socks = _parse_ss(s.lines)
    store.set("network.listen_collected", True, "ss -tulpn")
    store.set("network.listening", sorted({
        f"{x['proto']} {x['raw_address']}:{x['port']} ({x['process'] or '?'})" for x in socks
    }), "ss -tulpn")
    exposed_db = sorted({
        f"{DB_PORTS[x['port']]} trên {x['raw_address']}:{x['port']} ({x['process'] or '?'})"
        for x in socks
        if x["proto"].startswith("tcp") and x["port"] in DB_PORTS
        and (x["raw_address"] in WILDCARD_ADDRS or x["address"] in WILDCARD_ADDRS)
    })
    store.set("network.db_ports_on_all_interfaces", exposed_db, "ss -tulpn")
    store.set("network.db_listening", any(x["port"] in DB_PORTS for x in socks), "ss -tulpn")
    store.set("network._sockets", socks, "ss -tulpn")


@parser
def p_services_packages(secs, store, ctx):
    svc = _usable(secs, "services", store)
    if svc and not svc.absent:
        store.set("services.running", [l.split()[0] for l in svc.lines if l.strip()], "systemctl list-units")
    pk = _usable(secs, "packages", store)
    if not pk:
        return
    installed: dict[str, str] = {}
    sources: dict[str, dict[str, Any]] = {}     # gói nguồn -> {version, binaries}
    for line in pk.lines:
        cols = line.split("\t")
        if len(cols) >= 3 and cols[2].startswith("ii"):
            installed[cols[0]] = cols[1]
            # helper >= 1.2.0 có thêm tên/phiên bản gói nguồn (dùng để tra CVE)
            if len(cols) >= 5 and cols[3]:
                src = sources.setdefault(cols[3], {"version": cols[4] or cols[1], "binaries": []})
                src["binaries"].append(cols[0])
    store.set("packages.installed", installed, "dpkg-query")
    if sources:
        store.set("packages._sources", sources, "dpkg-query (gói nguồn)")
        store.set("packages.source_count", len(sources), "dpkg-query (gói nguồn)")
    store.set("packages.installed_count", len(installed), "dpkg-query")
    insecure = [f"gói {p} ({INSECURE_PACKAGES[p]})" for p in sorted(installed) if p in INSECURE_PACKAGES]
    if store.has("network._sockets"):
        for x in store.get("network._sockets"):
            if x["port"] in INSECURE_PORTS and x["address"] not in ("127.0.0.1", "::1"):
                insecure.append(f"cổng {x['port']}/{x['proto']} {INSECURE_PORTS[x['port']]} ({x['process'] or '?'})")
    store.set("services.insecure_present", sorted(set(insecure)), "dpkg-query + ss")


@parser
def p_apt(secs, store, ctx):
    up = _usable(secs, "apt_upgradable", store)
    if up is not None:
        if up.absent:
            store.set("packages.apt_present", False, "apt")
        else:
            store.set("packages.apt_present", True, "apt")
            sec, allp = [], []
            for line in up.lines:
                m = re.match(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+(?:\s+\[upgradable from: ([^\]]+)\])?", line)
                if not m:
                    continue
                name, suites, new, old = m.groups()
                item = f"{name} {old or '?'} → {new}"
                allp.append(item)
                if "-security" in suites:
                    sec.append(item)
            store.set("packages.upgradable_count", len(allp), "apt list --upgradable")
            store.set("packages.security_upgradable", sec, "apt list --upgradable")
            store.set("packages.security_upgradable_count", len(sec), "apt list --upgradable")
    meta = _usable(secs, "apt_meta", store)
    if not meta or meta.absent:
        return
    kv = kv_lines([l for l in meta.lines if not l.startswith(">>> ")])
    epoch = store.facts.get("meta.epoch")
    mtime = _int(kv.get("lists_mtime"))
    if epoch and mtime:
        store.set("packages.apt_lists_age_days", round((epoch - mtime) / 86400, 1), "/var/lib/apt/lists")
    text = "\n".join(meta.lines)
    pkg_ok = kv.get("unattended_pkg", "").startswith("ii")
    periodic = bool(re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', text))
    timer = kv.get("apt_daily_upgrade_timer", "")
    timer_ok = timer not in ("disabled", "masked")
    store.set("packages.unattended_upgrades_enabled", pkg_ok and periodic and timer_ok,
              "unattended-upgrades + 20auto-upgrades")
    store.set("packages.unattended_detail",
              f"gói: {'có' if pkg_ok else 'không'}, Unattended-Upgrade \"1\": {'có' if periodic else 'không'}, "
              f"timer apt-daily-upgrade: {timer or 'không rõ'}", "unattended-upgrades + 20auto-upgrades")


@parser
def p_password(secs, store, ctx):
    ld = _usable(secs, "login_defs", store)
    login_defs: dict[str, str] = {}
    if ld and not ld.absent:
        for line in ld.lines:
            parts = line.split(None, 1)
            if len(parts) == 2:
                login_defs[parts[0]] = parts[1].strip()
        if "PASS_MAX_DAYS" in login_defs:
            store.set("password.login_defs_max_days", _int(login_defs["PASS_MAX_DAYS"]), "/etc/login.defs")
        store.set("password._uid_min", _int(login_defs.get("UID_MIN")) or 1000, "/etc/login.defs")
    pam = _usable(secs, "pam_password", store)
    pwq = _usable(secs, "pwquality", store)
    if pam is None or pwq is None:
        return
    pam_lines = [] if pam.absent else pam.lines
    pwq_line = next((l for l in pam_lines if l.split()[:1] == ["password"] and "pam_pwquality.so" in l), None)
    unix_line = next((l for l in pam_lines if l.split()[:1] == ["password"] and "pam_unix.so" in l), None)
    enabled = pwq_line is not None
    store.set("password.pwquality_enabled", enabled, "/etc/pam.d/common-password")

    def arg(line: Optional[str], name: str) -> Optional[str]:
        if not line:
            return None
        m = re.search(rf"\b{name}=(\S+)", line)
        return m.group(1) if m else None

    conf: dict[str, str] = {}
    if not pwq.absent:
        for _path, lines in split_files(pwq.lines).items():
            conf.update(kv_lines(lines))
    if enabled:
        minlen = _int(arg(pwq_line, "minlen")) or _int(conf.get("minlen")) or 8
        src = "pam_pwquality" + (" (tham số PAM)" if arg(pwq_line, "minlen") else
                                 " (pwquality.conf)" if conf.get("minlen") else " (mặc định 8)")
    else:
        minlen = _int(arg(unix_line, "minlen")) or 6
        src = "pam_unix (pam_pwquality chưa bật, mặc định 6)"
    store.set("password.minlen", minlen, src)
    hash_alg = None
    if unix_line:
        for alg in ("gost_yescrypt", "yescrypt", "sha512", "sha256", "blowfish", "bigcrypt", "md5"):
            if re.search(rf"\b{alg}\b", unix_line):
                hash_alg = alg
                break
    if hash_alg is None and "ENCRYPT_METHOD" in login_defs:
        hash_alg = login_defs["ENCRYPT_METHOD"].lower()
    if hash_alg:
        store.set("password.hash_method", hash_alg, "pam_unix / ENCRYPT_METHOD")


def _parse_lastlog(lines: list[str]) -> dict[str, Optional[datetime]]:
    """user -> thời điểm đăng nhập cuối (None = chưa từng)."""
    out: dict[str, Optional[datetime]] = {}
    for line in lines[1:] if lines and lines[0].startswith("Username") else lines:
        if not line.strip():
            continue
        user = line.split()[0]
        if "**Never logged in**" in line:
            out[user] = None
            continue
        m = re.search(r"(\w{3} \w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} [+-]\d{4} \d{4})\s*$", line)
        if m:
            try:
                out[user] = datetime.strptime(re.sub(r"\s+", " ", m.group(1)), "%a %b %d %H:%M:%S %z %Y")
            except ValueError:
                pass
    return out


@parser
def p_accounts(secs, store, ctx):
    pw = _usable(secs, "passwd", store)
    st = _usable(secs, "passwd_status", store)
    if not pw:
        return
    users = []
    for line in pw.lines:
        f = line.split(":")
        if len(f) >= 7:
            users.append({"name": f[0], "uid": _int(f[2]), "shell": f[6]})
    store.set("accounts.uid0_non_root", [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"], "getent passwd")
    uid_min = store.facts.get("password._uid_min", 1000)
    interactive = [u for u in users
                   if (u["uid"] or 0) >= uid_min and u["uid"] != 65534
                   and not any(u["shell"].endswith(s) for s in NON_INTERACTIVE_SHELLS)]
    store.set("accounts.interactive_users", [u["name"] for u in interactive], "getent passwd")
    if not st:
        return
    status: dict[str, tuple[str, Optional[int]]] = {}
    for line in st.lines:
        f = line.split()
        if len(f) >= 2:
            status[f[0]] = (f[1], _int(f[4]) if len(f) > 4 else None)
    store.set("accounts.empty_password", sorted(u for u, (s, _) in status.items() if s == "NP"), "passwd -S -a")
    over = []
    for u in interactive:
        s, max_days = status.get(u["name"], ("?", None))
        if s == "P" and (max_days is None or max_days < 0 or max_days > 365):
            over.append(f"{u['name']} ({max_days if max_days is not None else '?'} ngày)")
    store.set("password.users_max_days_over_365", over, "passwd -S -a")

    ll = _usable(secs, "lastlog", store)
    if not ll or ll.absent:
        return
    last = _parse_lastlog(ll.lines)
    epoch = store.facts.get("meta.epoch")
    now = datetime.fromtimestamp(epoch, tz=timezone.utc) if epoch else datetime.now(timezone.utc)
    dormant = []
    for u in interactive:
        s, _ = status.get(u["name"], ("?", None))
        if s != "P":
            continue
        when = last.get(u["name"], None)
        if when is None:
            dormant.append(f"{u['name']} (chưa từng đăng nhập, mật khẩu còn hiệu lực)")
        else:
            days = (now - when).days
            if days > ctx.dormant_account_days:
                dormant.append(f"{u['name']} (không đăng nhập {days} ngày)")
    store.set("accounts.dormant_unlocked", dormant, f"passwd -S + lastlog (ngưỡng {ctx.dormant_account_days} ngày)")


def _sudo_nopasswd_all(path: str, line: str) -> bool:
    if line.startswith(("Defaults", "@include", "#include", "Cmnd_Alias", "User_Alias",
                        "Host_Alias", "Runas_Alias")):
        return False
    m = re.match(r"^(\S+)\s+([^=]+)=\s*(.*)$", line)
    if not m or m.group(1) == "root":
        return False
    nopasswd = False
    for spec in m.group(3).split(","):
        spec = re.sub(r"^\s*\([^)]*\)\s*", "", spec.strip())   # bỏ (runas)
        while True:
            t = re.match(r"^(NOPASSWD|PASSWD|SETENV|NOSETENV|NOEXEC|EXEC|LOG_INPUT|NOLOG_INPUT|"
                         r"LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*", spec)
            if not t:
                break
            if t.group(1) == "NOPASSWD":
                nopasswd = True
            elif t.group(1) == "PASSWD":
                nopasswd = False
            spec = spec[t.end():]
        if nopasswd and spec.strip() == "ALL":
            return True
    return False


@parser
def p_sudoers(secs, store, ctx):
    s = _usable(secs, "sudoers", store)
    if not s:
        return
    hits = []
    for path, lines in split_files(s.lines).items():
        joined: list[str] = []
        acc = ""
        for line in lines:
            if line.rstrip().endswith("\\"):
                acc += line.rstrip()[:-1] + " "
                continue
            joined.append((acc + line).strip())
            acc = ""
        for line in joined:
            if _sudo_nopasswd_all(path, line):
                hits.append(f"{path}: {line}")
    store.set("sudo.nopasswd_all", hits, "/etc/sudoers + /etc/sudoers.d")


@parser
def p_files(secs, store, ctx):
    fp = _usable(secs, "file_perms", store)
    if fp:
        perms = {}
        for line in fp.lines:
            f = line.split()
            if len(f) == 4:
                perms[f[0]] = {"mode": f[1], "owner": f[2], "group": f[3]}
        bad = []
        for path in ("/etc/shadow", "/etc/gshadow"):
            p = perms.get(path)
            if not p:
                continue
            mode = int(p["mode"], 8)
            if mode & ~0o640 or p["owner"] != "root" or p["group"] not in ("root", "shadow"):
                bad.append(f"{path} {p['mode']} {p['owner']}:{p['group']}")
        store.set("files.perms", {k: f"{v['mode']} {v['owner']}:{v['group']}" for k, v in perms.items()}, "stat")
        store.set("files.shadow_perms_bad", bad, "stat")
    ww = _usable(secs, "world_writable_etc", store)
    if ww:
        store.set("files.world_writable_etc", [l.strip() for l in ww.lines if l.strip()], "find /etc -perm -0002")


@parser
def p_logging(secs, store, ctx):
    a = _usable(secs, "auditd", store)
    if a:
        kv = kv_lines(a.lines)
        installed = kv.get("installed") == "yes"
        state = kv.get("active", "")
        store.set("logging.auditd_installed", installed, "auditd")
        if installed and state == "":
            store.problems["auditd"] = "không xác định được trạng thái (systemctl không phản hồi)"
        else:
            store.set("logging.auditd_active", state == "active", "systemctl is-active auditd")
            store.set("logging.auditd_state", state or "không cài", "systemctl is-active auditd")
    j = _usable(secs, "journald", store)
    if j:
        storage = None
        for _p, lines in split_files([l for l in j.lines if not l.startswith("var_log_journal=")]).items():
            for line in lines:
                m = re.match(r"^\s*Storage\s*=\s*(\S+)", line)
                if m:
                    storage = m.group(1).lower()
        has_dir = "var_log_journal=yes" in j.lines
        persistent = storage == "persistent" or (storage in (None, "auto") and has_dir)
        store.set("logging.journald_persistent", persistent, "journald.conf + /var/log/journal")
        store.set("logging.journald_storage", f"Storage={storage or 'auto (mặc định)'}, /var/log/journal: "
                  f"{'có' if has_dir else 'không'}", "journald.conf")


@parser
def p_nginx(secs, store, ctx):
    s = _usable(secs, "nginx", store)
    if not s:
        return
    if s.absent:
        store.set("nginx.present", False, "nginx")
        return
    kv = kv_lines([l for l in s.lines if not l.startswith(("directive:", "autoindex:"))])
    autoidx = [re.sub(r"[;\s]+$", "", l[len("autoindex:"):].strip()) for l in s.lines if l.startswith("autoindex:")]
    store.set("nginx.autoindex_on", sorted({a for a in autoidx if a.lower().split()[-1:] == ["on"]}), "nginx -T")
    directives = [l[len("directive:"):].strip() for l in s.lines if l.startswith("directive:")]
    values = [re.sub(r"[;\s]+$", "", d.split(None, 1)[1]).lower() for d in directives if len(d.split()) > 1]
    store.set("nginx.present", True, "nginx")
    store.set("nginx.version", kv.get("version"), "nginx -v")
    store.set("nginx.server_tokens", values or ["(không khai báo → mặc định on)"], "nginx -T")
    store.set("nginx.server_tokens_off", bool(values) and all(v == "off" for v in values), "nginx -T")


@parser
def p_postgres(secs, store, ctx):
    s = _usable(secs, "postgres", store)
    if not s:
        return
    if s.absent:
        store.set("postgres.present", False, "/etc/postgresql")
        return
    clusters: dict[str, dict[str, Any]] = {}
    cur = None
    file_lines: list[str] = []
    for line in s.lines:
        if line.startswith(">>> CLUSTER "):
            cur = line[len(">>> CLUSTER "):].strip()
            clusters[cur] = {"lines": []}
        elif cur:
            clusters[cur]["lines"].append(line)
    listen, enc, trust, anyaddr = {}, {}, [], []
    for name, c in clusters.items():
        conf: dict[str, str] = {}
        for path, lines in split_files(c["lines"]).items():
            if path.endswith("pg_hba.conf"):
                for l in lines:
                    f = l.split()
                    if not f or f[0] in ("include", "include_if_exists", "include_dir"):
                        continue
                    method = f[3] if f[0] == "local" and len(f) > 3 else (f[4] if len(f) > 4 else "")
                    if f[0].startswith("host") and len(f) > 5 and re.match(r"^\d+\.\d+\.\d+\.\d+$", f[4] or ""):
                        method = f[5]   # dạng địa chỉ + netmask tách rời
                    if method == "trust":
                        trust.append(f"{name}: {' '.join(f)}")
                    if f[0].startswith("host") and len(f) > 3 and f[3] in ("0.0.0.0/0", "::/0", "all", "0.0.0.0"):
                        anyaddr.append(f"{name}: {' '.join(f)}")
            else:
                for l in lines:
                    m = re.match(r"^\s*([a-z_]+)\s*=?\s*(.*)$", l)
                    if m:
                        conf[m.group(1)] = _pg_value(m.group(2))
        listen[name] = conf.get("listen_addresses", "localhost (mặc định)")
        enc[name] = conf.get("password_encryption", "scram-sha-256 (mặc định)")
    store.set("postgres.present", True, "/etc/postgresql")
    store.set("postgres.clusters", sorted(clusters), "/etc/postgresql")
    store.set("postgres.listen_addresses", listen, "postgresql.conf")
    store.set("postgres.password_encryption", enc, "postgresql.conf")
    store.set("postgres.weak_password_encryption",
              [f"{k}: {v}" for k, v in enc.items() if not v.startswith("scram-sha-256")], "postgresql.conf")
    store.set("postgres.hba_trust_entries", trust, "pg_hba.conf")
    store.set("postgres.hba_any_address_entries", anyaddr, "pg_hba.conf")



def _lynis_item(value: str) -> dict[str, str]:
    """'SSH-7408|Thông điệp|chi tiết|giải pháp|' -> dict. Lynis dùng '-' cho trường trống."""
    parts = (value.split("|") + ["", "", "", ""])[:4]
    clean = lambda x: "" if x.strip() in ("", "-") else x.strip()
    return {"test_id": clean(parts[0]), "message": clean(parts[1]),
            "details": clean(parts[2]), "solution": clean(parts[3])}


@parser
def p_lynis(secs, store, ctx):
    """Kết quả Lynis: nguồn kiểm tra độc lập, KHÔNG dùng trong rule của tầng 1.
    Tầng 1 chỉ trình bày; việc đối chiếu với kết quả rule là nhiệm vụ của AI agent."""
    s = secs.get("lynis")
    if s is None:            # helper < 1.2.0: không có section này
        return
    if s.absent:
        store.set("lynis.present", False, "lynis")
        return
    if s.rc != 0:
        store.problems["lynis"] = "Lynis bị dừng do quá thời gian" if s.rc == 124 else f"Lynis lỗi (rc={s.rc})"
        store.set("lynis.present", True, "lynis")
        return
    warnings, suggestions, kv = [], [], {}
    for line in s.lines:
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k == "warning[]":
            warnings.append(_lynis_item(v))
        elif k == "suggestion[]":
            suggestions.append(_lynis_item(v))
        else:
            kv[k] = v.strip()
    store.set("lynis.present", True, "lynis")
    if not kv.get("lynis_version") and not kv.get("tests_executed", "").strip("|"):
        # Lynis thoát ngay mà không ghi báo cáo (rc=0): thường do một lần chạy Lynis khác đang diễn ra,
        # vd. lynis.timer chạy bù ngay sau khi máy khởi động (phát hiện 04/12/2026). Báo lỗi thay vì im lặng.
        store.problems["lynis"] = ("Lynis không tạo báo cáo (có thể đang có một lần chạy Lynis khác, "
                                   "vd. lynis.timer): kiểm tra 'systemctl status lynis.timer' trên máy đích")
        return
    store.set("lynis.version", kv.get("lynis_version"), "lynis report")
    store.set("lynis.hardening_index", _int(kv.get("hardening_index")), "lynis report")
    tests = [t for t in kv.get("tests_executed", "").split("|") if t]
    store.set("lynis.tests_executed_count", len(tests), "lynis report")
    store.set("lynis.warnings", warnings, "lynis report")
    store.set("lynis.suggestions", suggestions, "lynis report")


def lynis_summary(store: FactStore) -> Optional[dict[str, Any]]:
    """Gói kết quả Lynis để đưa vào results.json (HostResult.sources['lynis'])."""
    if not store.has("lynis.present"):
        return None
    if not store.get("lynis.present"):
        return {"present": False}
    return {
        "present": True,
        "error": store.problems.get("lynis"),
        "version": store.facts.get("lynis.version"),
        "hardening_index": store.facts.get("lynis.hardening_index"),
        "tests_executed": store.facts.get("lynis.tests_executed_count"),
        "warnings": store.facts.get("lynis.warnings", []),
        "suggestions": store.facts.get("lynis.suggestions", []),
    }


def sec_missing(secs: dict[str, Section], name: str, store: FactStore, flag: str) -> bool:
    """Section mới (helper 1.3.0): thiếu hẳn thì ghi cờ = False thay vì báo lỗi thu thập."""
    if name not in secs:
        store.set(flag, False, f"helper không có section {name}")
        return True
    store.set(flag, True, name)
    return False


@parser
def p_suid(secs, store, ctx):
    if sec_missing(secs, "suid", store, "files.suid_collected"):    # helper < 1.3.0: không có section, luật → không áp dụng
        return
    s = _usable(secs, "suid", store)
    if s is None or s.absent:          # helper < 1.3.0 không có section này
        return
    found, unexpected = [], []
    for line in s.lines:
        f = line.split(None, 3)
        if len(f) != 4:
            continue
        mode, owner, group, path = f
        found.append(path)
        base = path.rsplit("/", 1)[-1]
        gtfo = base in GTFOBINS_SUID or re.sub(r"[\d.]+$", "", base) in GTFOBINS_SUID
        if path not in SUID_ALLOWLIST or gtfo:
            m = int(mode, 8)
            kind = "SUID" if m & 0o4000 else "SGID"
            unexpected.append(f"{path} {mode} {owner}:{group} ({kind}{', GTFOBins: leo thang được' if gtfo else ''})")
    store.set("files.suid_all_count", len(found), "find / -perm /6000")
    store.set("files.suid_unexpected", sorted(unexpected), "find / -perm /6000 so với danh sách mặc định")


@parser
def p_secret_files(secs, store, ctx):
    if sec_missing(secs, "secret_files", store, "files.secrets_collected"):    # helper < 1.3.0: không có section, luật → không áp dụng
        return
    s = _usable(secs, "secret_files", store)
    if s is None or s.absent:
        return
    items: dict[str, dict[str, Any]] = {}
    for line in s.lines:
        f = line.split(None, 4)
        if len(f) != 5 or f[0] not in ("name", "pkey"):
            continue
        kind, mode, owner, group, path = f
        if kind == "name" and path.endswith((".pem", ".crt", ".cer")):   # chứng chỉ công khai: chỉ tính khi chứa khoá riêng
            continue
        it = items.setdefault(path, {"mode": mode, "owner": owner, "group": group, "why": set()})
        it["why"].add("chứa khoá riêng" if kind == "pkey" else "tên tệp bí mật")
    out = [f"{p} {v['mode']} {v['owner']}:{v['group']} ({', '.join(sorted(v['why']))})" for p, v in sorted(items.items())]
    store.set("files.secrets_world_readable", out, "find -perm -0004 (tên tệp + dấu hiệu PRIVATE KEY)")


def _writable_by_others(mode: str, owner: str, is_dir: bool = False) -> bool:
    try:
        m = int(mode, 8)
    except ValueError:
        return False
    if owner != "root":
        return True
    if m & 0o022:
        return not (is_dir and m & 0o1000)   # thư mục sticky (/tmp): người khác không thay được file của root
    return False


@parser
def p_cron_root(secs, store, ctx):
    if sec_missing(secs, "cron_root", store, "cron.collected"):    # helper < 1.3.0: không có section, luật → không áp dụng
        return
    s = _usable(secs, "cron_root", store)
    if s is None or s.absent:
        return
    targets, unsafe = [], []
    for line in s.lines:
        f = line.split("|")
        if len(f) != 4:
            continue
        src, fst, dst, path = f
        if path.startswith(("/dev/", "/proc/", "/sys/")):
            continue
        fm, fo, fg = (fst.split() + ["", "", ""])[:3]
        dm, do, dg = (dst.split() + ["", "", ""])[:3]
        targets.append(path)
        why = []
        if _writable_by_others(fm, fo):
            why.append(f"tệp {fm} {fo}:{fg}")
        if _writable_by_others(dm, do, is_dir=True):
            why.append(f"thư mục {dm} {do}:{dg}")
        if why:
            unsafe.append(f"{path} (chạy bằng root từ {src}; người khác ghi được: {', '.join(why)})")
    store.set("cron.root_targets_count", len(set(targets)), "crontab/cron.d/cron.*")
    store.set("cron.root_writable_targets", sorted(set(unsafe)), "stat các tệp mà cron chạy bằng root")


@parser
def p_systemd_root(secs, store, ctx):
    if sec_missing(secs, "systemd_root", store, "systemd.collected"):
        return
    s = _usable(secs, "systemd_root", store)
    if s is None or s.absent:
        return
    unsafe = []
    for line in s.lines:
        f = line.split("|")
        if len(f) != 4:
            continue
        unit, fst, dst, path = f
        fm, fo, fg = (fst.split() + ["", "", ""])[:3]
        dm, do, dg = (dst.split() + ["", "", ""])[:3]
        why = []
        if _writable_by_others(fm, fo):
            why.append(f"tệp {fm} {fo}:{fg}")
        if _writable_by_others(dm, do, is_dir=True):
            why.append(f"thư mục {dm} {do}:{dg}")
        if why:
            unsafe.append(f"{path} (dịch vụ {unit} chạy bằng root; người khác ghi được: {', '.join(why)})")
    store.set("systemd.root_writable_exec", sorted(set(unsafe)), "systemctl show ExecStart/FragmentPath + stat")


@parser
def p_file_caps(secs, store, ctx):
    if sec_missing(secs, "file_caps", store, "files.caps_collected"):
        return
    s = _usable(secs, "file_caps", store)
    if s is None:
        return
    if s.absent:                       # máy không có getcap
        store.set("files.caps_collected", False, "không có lệnh getcap")
        return
    bad = []
    for line in s.lines:
        m = re.match(r"^(\S+)\s+(?:=\s+)?(.+)$", line.strip())
        if not m:
            continue
        path, caps = m.group(1), m.group(2).lower()
        if path in CAPS_ALLOWLIST:
            continue
        hit = sorted(c for c in DANGEROUS_CAPS if c in caps)
        if hit:
            bad.append(f"{path} ({caps.strip()}; nguy hiểm: {', '.join(hit)})")
    store.set("files.dangerous_caps", sorted(bad), "getcap -r")


@parser
def p_priv_groups(secs, store, ctx):
    if sec_missing(secs, "priv_groups", store, "accounts.priv_groups_collected"):
        return
    s = _usable(secs, "priv_groups", store)
    if s is None or s.absent:
        return
    tools = {}
    members: dict[str, list[str]] = {}
    for line in s.lines:
        if line.startswith("tool "):
            k, _, v = line[5:].partition("=")
            tools[k.strip()] = v.strip() == "yes"
            continue
        p = line.split(":")
        if len(p) == 4:
            members[p[0]] = [u for u in p[3].split(",") if u]
    store.set("accounts.priv_group_members", {g: m for g, m in members.items() if m}, "getent group")
    admins = set(members.get("sudo", [])) | set(members.get("admin", [])) | set(members.get("wheel", []))
    out = []
    for g, tool in ROOT_EQUIV_GROUPS.items():
        who = [u for u in members.get(g, []) if u not in admins]   # quản trị viên đã có sudo: không phải leo thang mới
        if who and (tool is None or tools.get(tool)):
            out.append(f"{g}: {', '.join(who)}" + (f" ({tool} đang cài: thành viên chiếm được root)" if tool else
                                                   " (đọc/ghi đĩa thô: đọc được /etc/shadow)"))
    store.set("accounts.root_equivalent_members", out, "getent group + công cụ đã cài")


@parser
def p_web_exposed(secs, store, ctx):
    if sec_missing(secs, "web_exposed", store, "web.exposed_collected"):
        return
    s = _usable(secs, "web_exposed", store)
    if s is None or s.absent:
        return
    out = []
    for line in s.lines:
        f = line.split(None, 3)
        if len(f) == 4:
            kind, mode, owner, path = f
            out.append(f"{path}{'/' if kind == 'd' else ''} ({mode} {owner})")
    store.set("web.sensitive_files_in_webroot", sorted(out), "find trong thư mục root của nginx, /var/www, /srv")


@parser
def p_ssh_keys_perms(secs, store, ctx):
    if sec_missing(secs, "ssh_keys_perms", store, "ssh.keys_collected"):
        return
    s = _usable(secs, "ssh_keys_perms", store)
    if s is None or s.absent:
        return
    bad = []
    for line in s.lines:
        f = line.split("|")
        if len(f) != 3:
            continue
        user, st, path = f
        mode, owner, group = (st.split() + ["", "", ""])[:3]
        try:
            m = int(mode, 8)
        except ValueError:
            continue
        ok_owner = owner in (user, "root")
        if path.endswith("/.ssh") or "/.ssh/authorized_keys" in path:
            if not ok_owner or m & 0o022:
                bad.append(f"{path} {mode} {owner}:{group} (của {user}: người khác ghi được hoặc sai chủ sở hữu)")
        elif m & 0o002 or not ok_owner:   # thư mục home
            bad.append(f"{path} {mode} {owner}:{group} (home của {user}: người khác ghi được hoặc sai chủ sở hữu)")
    store.set("ssh.key_files_bad_perms", sorted(bad), "stat ~/.ssh, authorized_keys")


# -----------------------------------------------------------------------------
def is_windows_output(sections: dict[str, Section]) -> bool:
    return "win_os" in sections


def parse_raw(raw: str, ctx: ParseContext) -> tuple[FactStore, dict[str, Section], bool]:
    sections, done = split_sections(raw)
    store = FactStore()
    from . import facts_windows
    for p in (facts_windows.WIN_PARSERS if is_windows_output(sections) else PARSERS):
        p(sections, store, ctx)
    return store, sections, done


def add_exposure_facts(store: FactStore, open_ports: Optional[list[int]], declared: set[int]) -> None:
    """Facts từ quét cổng bên ngoài (chạy trên auditor, không trên máy đích)."""
    socks = store.facts.get("network._sockets")
    if socks is not None:               # 1.3.0: dịch vụ đang lắng nghe trên interface mạng nhưng không khai báo
        unexp = sorted({f"{x['raw_address']}:{x['port']} ({x['process'] or '?'})" for x in socks
                        if x["proto"].startswith("tcp") and x["port"] is not None and x["port"] not in declared
                        and not str(x["address"]).startswith(LOOPBACK_PREFIXES)})
        store.set("network.undeclared_listening", unexp, "ss -tlnp so với dịch vụ khai báo trong inventory")
    if open_ports is None:
        store.set("exposure.scanned", False, "quét cổng bị tắt")
        return
    store.set("exposure.scanned", True, "quét TCP connect từ auditor")
    store.set("exposure.open_tcp_ports", sorted(open_ports), "quét TCP connect từ auditor")
    store.set("exposure.declared_tcp_ports", sorted(declared), "inventory (assets.yaml)")
    store.set("exposure.unexpected_tcp_ports", sorted(set(open_ports) - declared), "quét cổng so với inventory")
