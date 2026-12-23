#!/usr/bin/env python3
"""Sinh output mẫu của helper cho 4 máy lab (web-01, db-01, jump-01, golden-01).

Mỗi máy được dựng từ cấu hình Ubuntu 24.04 mặc định rồi áp đúng các lỗi trong
lab/ground_truth.csv. Dùng cho: unit test, demo offline (replay) khi chưa dựng VM,
và làm dữ liệu cố định khi phát triển AI agent.

    python3 tools/make_lab_samples.py samples/lab
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

NOW = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)
EPOCH = int(NOW.timestamp())


def sec(name: str, body: str | list[str], rc: int = 0) -> str:
    if isinstance(body, list):
        body = "\n".join(body)
    body = body.strip("\n")
    return f"@@SECAUDIT-BEGIN {name}@@\n" + (body + "\n" if body else "") + f"@@SECAUDIT-END {name} rc={rc}@@\n"


ABSENT = "@@ABSENT@@"

OS_RELEASE = """PRETTY_NAME="Ubuntu 24.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.3 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
UBUNTU_CODENAME=noble"""

SSHD_BASE = {
    "port": "22", "addressfamily": "any", "listenaddress": "[::]:22", "usepam": "yes",
    "logingracetime": "120", "maxauthtries": "6", "maxsessions": "10", "clientaliveinterval": "0",
    "clientalivecountmax": "3", "permitrootlogin": "without-password", "ignorerhosts": "yes",
    "hostbasedauthentication": "no", "pubkeyauthentication": "yes", "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "no", "printmotd": "no", "x11forwarding": "yes",
    "permitemptypasswords": "no", "permituserenvironment": "no", "allowtcpforwarding": "yes",
    "allowagentforwarding": "yes", "loglevel": "INFO", "syslogfacility": "AUTH",
    "ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "macs": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
    "subsystem": "sftp /usr/lib/openssh/sftp-server",
}

LOGIN_DEFS = """MAIL_DIR        /var/mail
FAILLOG_ENAB		yes
LOG_UNKFAIL_ENAB	no
LOG_OK_LOGINS		no
SYSLOG_SU_ENAB		yes
SYSLOG_SG_ENAB		yes
FTMP_FILE	/var/log/btmp
SU_NAME		su
HUSHLOGIN_FILE	.hushlogin
ENV_SUPATH	PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH	PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games
TTYGROUP	tty
TTYPERM		0600
UMASK		022
HOME_MODE	0750
PASS_MAX_DAYS	{max_days}
PASS_MIN_DAYS	0
PASS_WARN_AGE	7
UID_MIN			 1000
UID_MAX			60000
GID_MIN			 1000
GID_MAX			60000
LOGIN_RETRIES		5
LOGIN_TIMEOUT		60
DEFAULT_HOME	yes
USERGROUPS_ENAB yes
ENCRYPT_METHOD SHA512"""

SYSTEM_USERS = [
    ("root", 0, "/bin/bash"), ("daemon", 1, "/usr/sbin/nologin"), ("bin", 2, "/usr/sbin/nologin"),
    ("sys", 3, "/usr/sbin/nologin"), ("sync", 4, "/bin/sync"), ("games", 5, "/usr/sbin/nologin"),
    ("man", 6, "/usr/sbin/nologin"), ("lp", 7, "/usr/sbin/nologin"), ("mail", 8, "/usr/sbin/nologin"),
    ("news", 9, "/usr/sbin/nologin"), ("uucp", 10, "/usr/sbin/nologin"), ("proxy", 13, "/usr/sbin/nologin"),
    ("www-data", 33, "/usr/sbin/nologin"), ("backup", 34, "/usr/sbin/nologin"), ("list", 38, "/usr/sbin/nologin"),
    ("irc", 39, "/usr/sbin/nologin"), ("_apt", 42, "/usr/sbin/nologin"), ("nobody", 65534, "/usr/sbin/nologin"),
    ("systemd-network", 998, "/usr/sbin/nologin"), ("systemd-timesync", 996, "/usr/sbin/nologin"),
    ("messagebus", 101, "/usr/sbin/nologin"), ("systemd-resolve", 992, "/usr/sbin/nologin"),
    ("polkitd", 991, "/usr/sbin/nologin"), ("syslog", 102, "/usr/sbin/nologin"),
    ("uuidd", 103, "/usr/sbin/nologin"), ("tcpdump", 104, "/usr/sbin/nologin"),
    ("tss", 105, "/bin/false"), ("landscape", 106, "/usr/sbin/nologin"),
    ("fwupd-refresh", 989, "/usr/sbin/nologin"), ("sshd", 107, "/usr/sbin/nologin"),
    ("secaudit", 990, "/bin/sh"),
]

BASE_PACKAGES = {
    "adduser": "3.137ubuntu1", "apt": "2.8.3", "bash": "5.2.21-2ubuntu4", "coreutils": "9.4-3ubuntu6",
    "iproute2": "6.1.0-1ubuntu6", "libc6": "2.39-0ubuntu8.6", "libssl3t64": "3.0.13-0ubuntu3.6",
    "linux-image-6.8.0-87-generic": "6.8.0-87.88", "login": "1:4.13+dfsg1-4ubuntu3.2",
    "openssh-server": "1:9.6p1-3ubuntu13.14", "openssl": "3.0.13-0ubuntu3.6", "passwd": "1:4.13+dfsg1-4ubuntu3.2",
    "sudo": "1.9.15p5-3ubuntu5.24.04.1", "systemd": "255.4-1ubuntu8.11", "ufw": "0.36.2-6",
    "unattended-upgrades": "2.9.1+nmu4ubuntu1",
}

SUDOERS_DEFAULT = """>>> FILE /etc/sudoers
Defaults	env_reset
Defaults	mail_badpass
Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults	use_pty
root	ALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo	ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
>>> FILE /etc/sudoers.d/secaudit
secaudit ALL=(root) NOPASSWD: /usr/local/lib/secaudit/collect \"\""""

NFT_NO_FIREWALL = """table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
	}
	chain OUTPUT {
		type filter hook output priority filter; policy accept;
	}
}"""

NFT_UFW = """table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
	chain OUTPUT {
		type filter hook output priority filter; policy accept;
	}
	chain ufw-before-input {
	}
	chain ufw-user-input {
	}
}
table ip6 filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
	chain ufw6-user-input {
	}
}"""

PAM_NO_PWQ = "password	[success=1 default=ignore]	pam_unix.so obscure yescrypt\npassword	requisite			pam_deny.so\npassword	required			pam_permit.so"
PAM_PWQ = ("password	requisite			pam_pwquality.so retry=3\n"
           "password	[success=1 default=ignore]	pam_unix.so obscure use_authtok try_first_pass yescrypt\n"
           "password	requisite			pam_deny.so\npassword	required			pam_permit.so")


def ss_line(proto: str, state: str, local: str, peer: str, proc: str, pid: int) -> str:
    return f"{proto:<5} {state:<6} 0      4096   {local:>24}   {peer:<20} users:((\"{proc}\",pid={pid},fd=3))"


def lastlog_line(user: str, when: datetime | None, src: str = "10.10.10.1") -> str:
    if when is None:
        return f"{user:<16}{'':<9}{'':<43}**Never logged in**"
    return f"{user:<16} pts/0    {src:<42} {when.strftime('%a %b %e %H:%M:%S %z %Y')}"


def build(host: dict) -> str:
    sshd = dict(SSHD_BASE, **host.get("sshd", {}))
    users = SYSTEM_USERS + host["users"]
    passwd = [f"{n}:x:{u}:{u if u != 65534 else 65534}::/home/{n}:{sh}" for n, u, sh in users]
    status_lines = []
    for n, u, _sh in users:
        st, maxd = host.get("status", {}).get(n, ("L", 99999))
        status_lines.append(f"{n} {st} 2026-09-15 0 {maxd} 7 -1")
    ll = ["Username         Port     From                                       Latest"]
    for n, _u, _sh in users:
        ll.append(lastlog_line(n, host.get("lastlog", {}).get(n)))
    pk = dict(BASE_PACKAGES, **host.get("packages", {}))
    for p in host.get("remove_packages", []):
        pk.pop(p, None)
    # helper >= 1.2.0: thêm cột gói nguồn + phiên bản gói nguồn (để tra CVE)
    packages = [f"{k}\t{v}\tii \t{SOURCE_OF.get(k, k)}\t{v}" for k, v in sorted(pk.items())]

    out = []
    out.append(sec("meta", ["helper_version=1.2.0", f"collected_at={NOW.strftime('%Y-%m-%dT%H:%M:%SZ')}",
                            f"epoch={EPOCH}", f"hostname={host['id']}", "euid=0"]))
    out.append(sec("os_release", OS_RELEASE))
    out.append(sec("kernel", "6.8.0-87-generic"))
    out.append(sec("sysctl", ["kernel.randomize_va_space=2", "net.ipv4.ip_forward=0",
                              "net.ipv6.conf.all.forwarding=0"]))
    out.append(sec("sshd_effective", [f"{k} {v}" for k, v in sshd.items()]))
    out.append(sec("sshd_config", host.get("sshd_config", ">>> FILE /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server")))
    out.append(sec("ufw", host["ufw"]))
    out.append(sec("nft_chains", host["nft"]))
    out.append(sec("listen", host["listen"]))
    out.append(sec("services", host["services"]))
    out.append(sec("packages", packages))
    out.append(sec("apt_upgradable", host.get("upgradable", [])))
    auto = ">>> FILE /etc/apt/apt.conf.d/20auto-upgrades\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";"
    out.append(sec("apt_meta", [f"lists_mtime={EPOCH - 3600 * 5}", "unattended_pkg=ii ",
                                "apt_daily_upgrade_timer=enabled", auto]))
    out.append(sec("login_defs", LOGIN_DEFS.format(max_days=host.get("pass_max_days", 99999))))
    out.append(sec("pwquality", host.get("pwquality", ABSENT)))
    out.append(sec("pam_password", host.get("pam", PAM_NO_PWQ)))
    out.append(sec("passwd", passwd))
    out.append(sec("passwd_status", status_lines))
    out.append(sec("lastlog", ll))
    out.append(sec("sudoers", SUDOERS_DEFAULT + host.get("sudoers_extra", "")))
    out.append(sec("file_perms", ["/etc/passwd 644 root root", "/etc/shadow 640 root shadow",
                                  "/etc/group 644 root root", "/etc/gshadow 640 root shadow"]))
    out.append(sec("world_writable_etc", ""))
    out.append(sec("auditd", host.get("auditd", ["installed=no", "active=inactive"])))
    out.append(sec("journald", ">>> FILE /etc/systemd/journald.conf\n[Journal]\nvar_log_journal=yes"))
    out.append(sec("nginx", host.get("nginx", ABSENT)))
    out.append(sec("postgres", host.get("postgres", ABSENT)))
    out.append(sec("lynis", lynis_section(host["lynis"]) if host.get("lynis") else ABSENT))
    out.append("@@SECAUDIT-DONE@@\n")
    return "".join(out)


RECENT = NOW - timedelta(days=2, hours=3)

# Gói nhị phân -> gói nguồn (chỉ các trường hợp tên khác nhau)
SOURCE_OF = {"libssl3t64": "openssl", "nginx-common": "nginx", "postgresql-client-16": "postgresql-16",
             "libpq5": "postgresql-16", "inetutils-telnetd": "inetutils", "libpam-pwquality": "libpwquality",
             "libc6": "glibc", "libc-bin": "glibc", "openssh-server": "openssh", "openssh-client": "openssh"}


def lynis_section(spec: dict) -> list[str]:
    """Mô phỏng các khoá report.dat mà helper giữ lại (dữ liệu minh hoạ cho replay/test)."""
    lines = ["report_datetime_start=2026-11-16 08:18:02", "lynis_version=3.0.9",
             f"hardening_index={spec['index']}",
             "tests_executed=" + "|".join(f"T-{i:04d}" for i in range(spec.get("tests", 254))) + "|"]
    lines += [f"warning[]={w}|" for w in spec.get("warnings", [])]
    lines += [f"suggestion[]={g}|" for g in spec.get("suggestions", [])]
    lines.append("report_datetime_end=2026-11-16 08:19:31")
    return lines


LYNIS_COMMON_SUGG = ["BOOT-5122|Set a password on GRUB boot loader to prevent altering boot configuration|-|-",
                     "PKGS-7370|Install debsums utility for the verification of packages|-|-",
                     "KRNL-6000|One or more sysctl values differ from the scan profile|-|-",
                     "BANN-7126|Add a legal banner to /etc/issue|-|-"]

COMMON_LISTEN = [
    ss_line("udp", "UNCONN", "127.0.0.54:53", "0.0.0.0:*", "systemd-resolve", 501),
    ss_line("tcp", "LISTEN", "127.0.0.53%lo:53", "0.0.0.0:*", "systemd-resolve", 501),
    ss_line("tcp", "LISTEN", "0.0.0.0:22", "0.0.0.0:*", "sshd", 900),
    ss_line("tcp", "LISTEN", "[::]:22", "[::]:*", "sshd", 900),
]
COMMON_SERVICES = ["cron.service loaded active running Regular background program processing daemon",
                   "ssh.service loaded active running OpenBSD Secure Shell server",
                   "systemd-journald.service loaded active running Journal Service",
                   "unattended-upgrades.service loaded active running Unattended Upgrades Shutdown"]

NGINX_LISTEN = [ss_line("tcp", "LISTEN", "0.0.0.0:80", "0.0.0.0:*", "nginx", 1100),
                ss_line("tcp", "LISTEN", "[::]:80", "[::]:*", "nginx", 1100)]

HOSTS = {
    # GT-01..05: root SSH, mật khẩu SSH, không firewall, nginx lộ phiên bản, chưa vá
    "web-01": {
        "id": "web-01",
        "sshd": {"permitrootlogin": "yes", "passwordauthentication": "yes"},
        "users": [("vu", 1000, "/bin/bash")],
        "status": {"vu": ("P", 99999)},
        "lastlog": {"vu": RECENT},
        "ufw": "Status: inactive",
        "nft": NFT_NO_FIREWALL,
        "listen": COMMON_LISTEN + NGINX_LISTEN,
        "services": COMMON_SERVICES + ["nginx.service loaded active running A high performance web server"],
        "packages": {"nginx": "1.24.0-2ubuntu7.1", "nginx-common": "1.24.0-2ubuntu7.1"},
        "upgradable": [
            "libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.7 amd64 [upgradable from: 3.0.13-0ubuntu3.6]",
            "nginx/noble-updates,noble-security 1.24.0-2ubuntu7.5 amd64 [upgradable from: 1.24.0-2ubuntu7.1]",
            "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.7 amd64 [upgradable from: 3.0.13-0ubuntu3.6]",
            "tzdata/noble-updates 2025b-0ubuntu0.24.04.1 all [upgradable from: 2025a-0ubuntu0.24.04]",
        ],
        "nginx": ["version=nginx/1.24.0 (Ubuntu)", "active=active", "directive: server_tokens on;"],
        "lynis": {"index": 58, "warnings": [
            "FIRE-4590|No firewall found|-|-",
            "PKGS-7392|Found one or more vulnerable packages.|-|-"],
            "suggestions": LYNIS_COMMON_SUGG + [
            "SSH-7408|Consider hardening SSH configuration|PermitRootLogin (set YES to NO)|-",
            "SSH-7408|Consider hardening SSH configuration|MaxAuthTries (set 6 to 3)|-",
            "AUTH-9262|Install a PAM module for password strength testing like pam_cracklib or pam_passwdqc|-|-",
            "AUTH-9286|Configure maximum password age in /etc/login.defs|-|-",
            "ACCT-9628|Enable auditd to collect audit information|-|-",
            "HTTP-6643|Install Apache mod_evasive to guard webserver against DoS/brute force attempts|-|-"]},
        "scan": [22, 80],
    },
    # GT-06..10: PostgreSQL lắng nghe mọi interface + trust, mật khẩu yếu, không hết hạn, telnet
    "db-01": {
        "id": "db-01",
        "users": [("bao", 1000, "/bin/bash")],
        "status": {"bao": ("P", 99999)},
        "lastlog": {"bao": RECENT},
        "ufw": ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
                "New profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
                "22/tcp                     ALLOW IN    Anywhere\n5432/tcp                   ALLOW IN    Anywhere"),
        "nft": NFT_UFW,
        "listen": COMMON_LISTEN + [
            ss_line("tcp", "LISTEN", "0.0.0.0:5432", "0.0.0.0:*", "postgres", 1300),
            ss_line("tcp", "LISTEN", "[::]:5432", "[::]:*", "postgres", 1300),
            ss_line("tcp", "LISTEN", "0.0.0.0:23", "0.0.0.0:*", "inetd", 777),
        ],
        "services": COMMON_SERVICES + ["postgresql@16-main.service loaded active running PostgreSQL Cluster 16-main",
                                       "inetutils-inetd.service loaded active running Internet superserver"],
        "packages": {"postgresql-16": "16.10-0ubuntu0.24.04.1", "postgresql-common": "257build1.1",
                     "inetutils-telnetd": "2:2.5-3ubuntu4", "inetutils-inetd": "2:2.5-3ubuntu4",
                     "libpam-pwquality": "1.4.5-3build1"},
        "pwquality": ">>> FILE /etc/security/pwquality.conf\nminlen = 6",
        "pam": PAM_PWQ,
        "postgres": "\n".join([
            ">>> CLUSTER 16/main",
            ">>> FILE /etc/postgresql/16/main/postgresql.conf",
            "data_directory = '/var/lib/postgresql/16/main'		# use data in another directory",
            "hba_file = '/etc/postgresql/16/main/pg_hba.conf'	# host-based authentication file",
            "listen_addresses = '*'		# what IP address(es) to listen on;",
            "port = 5432				# (change requires restart)",
            "max_connections = 100			# (change requires restart)",
            "ssl = on",
            "shared_buffers = 128MB			# min 128kB",
            "include_dir = 'conf.d'			# include files ending in '.conf' from",
            ">>> FILE /var/lib/postgresql/16/main/postgresql.auto.conf",
            ">>> FILE /etc/postgresql/16/main/pg_hba.conf",
            "local   all             postgres                                peer",
            "local   all             all                                     peer",
            "host    all             all             127.0.0.1/32            scram-sha-256",
            "host    all             all             ::1/128                 scram-sha-256",
            "host    all             all             10.10.10.0/24           trust",
            "local   replication     all                                     peer",
            "host    replication     all             127.0.0.1/32            scram-sha-256",
        ]),
        "lynis": {"index": 55, "warnings": [
            "INSE-8016|Found telnet server running via inetd|-|-",
            "PKGS-7392|Found one or more vulnerable packages.|-|-"],
            "suggestions": LYNIS_COMMON_SUGG + [
            "SSH-7408|Consider hardening SSH configuration|MaxAuthTries (set 6 to 3)|-",
            "AUTH-9230|Configure password hashing rounds in /etc/login.defs|-|-",
            "AUTH-9286|Configure maximum password age in /etc/login.defs|-|-",
            "ACCT-9628|Enable auditd to collect audit information|-|-",
            "DBS-1826|Check PostgreSQL authentication methods (pg_hba.conf)|-|-"]},
        "scan": [22, 5432],      # ufw chặn cổng 23 từ bên ngoài, nhưng telnet vẫn đang lắng nghe
    },
    # GT-11..13: sudo NOPASSWD ALL, tài khoản cũ không khoá, không có auditd
    "jump-01": {
        "id": "jump-01",
        "sshd": {"permitrootlogin": "no", "passwordauthentication": "no"},
        "users": [("bao", 1000, "/bin/bash"), ("ops", 1001, "/bin/bash"), ("olddev", 1002, "/bin/bash")],
        "status": {"bao": ("P", 365), "ops": ("L", 99999), "olddev": ("P", 365)},
        "lastlog": {"bao": RECENT},
        "pass_max_days": 365,
        "sudoers_extra": "\n>>> FILE /etc/sudoers.d/ops\nops ALL=(ALL) NOPASSWD: ALL",
        "ufw": ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
                "New profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
                "22/tcp                     ALLOW IN    Anywhere"),
        "nft": NFT_UFW,
        "listen": COMMON_LISTEN,
        "services": COMMON_SERVICES,
        "auditd": ["installed=no", "active=inactive"],
        "lynis": {"index": 62, "warnings": [],
            "suggestions": LYNIS_COMMON_SUGG + [
            "SSH-7408|Consider hardening SSH configuration|MaxAuthTries (set 6 to 3)|-",
            "AUTH-9262|Install a PAM module for password strength testing like pam_cracklib or pam_passwdqc|-|-",
            "ACCT-9628|Enable auditd to collect audit information|-|-",
            "AUTH-9284|Check locked user accounts in /etc/passwd|-|-"]},
        "scan": [22],
    },
    # Đối chứng: đã hardening theo toàn bộ bộ rule -> mọi rule áp dụng phải ĐẠT
    "golden-01": {
        "id": "golden-01",
        "sshd": {"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                 "x11forwarding": "no", "maxauthtries": "4", "logingracetime": "60"},
        "users": [("vu", 1000, "/bin/bash")],
        "status": {"vu": ("P", 365)},
        "lastlog": {"vu": RECENT},
        "pass_max_days": 365,
        "ufw": ("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
                "New profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n"
                "22/tcp                     ALLOW IN    Anywhere\n80,443/tcp                 ALLOW IN    Anywhere"),
        "nft": NFT_UFW,
        "listen": COMMON_LISTEN + NGINX_LISTEN,
        "services": COMMON_SERVICES + ["nginx.service loaded active running A high performance web server",
                                       "auditd.service loaded active running Security Auditing Service"],
        "packages": {"nginx": "1.24.0-2ubuntu7.5", "nginx-common": "1.24.0-2ubuntu7.5",
                     "auditd": "1:3.1.2-2.1build1.1", "libpam-pwquality": "1.4.5-3build1"},
        "pwquality": ">>> FILE /etc/security/pwquality.conf\n>>> FILE /etc/security/pwquality.conf.d/50-secaudit.conf\nminlen = 14",
        "pam": PAM_PWQ,
        "auditd": ["installed=yes", "active=active"],
        "nginx": ["version=nginx/1.24.0 (Ubuntu)", "active=active", "directive: server_tokens off;"],
        "lynis": {"index": 74, "warnings": [], "suggestions": LYNIS_COMMON_SUGG + [
            "SSH-7408|Consider hardening SSH configuration|AllowTcpForwarding (set YES to NO)|-"]},
        "scan": [22, 80],
    },
}


def main(dest: str) -> None:
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=True)
    for hid, spec in HOSTS.items():
        (out / f"{hid}.out").write_text(build(spec), encoding="utf-8")
        (out / f"{hid}.scan.json").write_text(json.dumps({
            "enabled": True, "target": hid, "ports_scanned": 41, "open": spec["scan"],
            "at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=2), encoding="utf-8")
        print(f"wrote {out / hid}.out")
    # Windows: output thật của collect.ps1 trên ws-01 (25/11/2026), không sinh tổng hợp
    win = Path(__file__).resolve().parent / "samples" / "ws-01.out"
    (out / "ws-01.out").write_text(win.read_text(encoding="utf-8"), encoding="utf-8")
    (out / "ws-01.scan.json").write_text(json.dumps({
        "enabled": True, "target": "ws-01", "ports_scanned": 41, "open": [22, 135, 139, 445, 3389],
        "at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "samples/lab")
