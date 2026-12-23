"""Cách lấy output thô của helper từ máy đích.

* SSHTransport  : dùng OpenSSH client của hệ thống (known_hosts, StrictHostKeyChecking,
                  BatchMode). Không tự cài thư viện SSH để giữ bề mặt tấn công nhỏ và
                  hưởng đúng các cơ chế xác thực host key đã được kiểm chứng của OpenSSH.
* LocalTransport: chạy helper ngay trên máy hiện tại (tự kiểm tra auditor, hoặc thử nghiệm).
* ReplayTransport: đọc lại output đã lưu -> demo offline, đánh giá lại khi đổi rule,
                  và cung cấp dữ liệu cố định cho phát triển AI agent.
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Protocol

from .config import SSHSettings
from .models import Asset


@dataclass
class TransportResult:
    stdout: str
    stderr: str
    rc: int
    duration_s: float
    description: str


class Transport(Protocol):
    name: str

    def collect(self, asset: Asset, timeout: int) -> TransportResult: ...


def packaged_helper() -> Path:
    return Path(str(resources.files("secaudit") / "helper" / "collect.sh"))


def _run(argv: list[str], timeout: int, description: str) -> TransportResult:
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return TransportResult(p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"),
                               p.returncode, time.monotonic() - t0, description)
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace")
        return TransportResult(out, f"Hết thời gian chờ sau {timeout}s", 124, time.monotonic() - t0, description)
    except FileNotFoundError as e:
        return TransportResult("", f"Không tìm thấy chương trình: {e.filename}", 127, time.monotonic() - t0, description)


class SSHTransport:
    name = "ssh"

    def __init__(self, cfg: SSHSettings):
        self.cfg = cfg

    def argv(self, asset: Asset) -> list[str]:
        known_hosts = Path(os.path.expanduser(self.cfg.known_hosts))
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        return [
            "ssh",
            "-T",                                   # không cấp pty
            "-o", "BatchMode=yes",                  # không bao giờ hỏi mật khẩu
            "-o", f"StrictHostKeyChecking={self.cfg.strict_host_key_checking}",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "IdentitiesOnly=yes",
            "-o", f"ConnectTimeout={self.cfg.connect_timeout}",
            "-o", "ServerAliveInterval=15",
            "-o", "LogLevel=ERROR",
            "-i", os.path.expanduser(self.cfg.identity_file),
            "-p", str(self.cfg.port),
            f"{self.cfg.user}@{asset.target}",
            # Phía máy đích dùng forced command nên lệnh này chỉ mang tính tài liệu
            self.cfg.remote_command,
        ]

    def collect(self, asset: Asset, timeout: int) -> TransportResult:
        r = _run(self.argv(asset), timeout, f"ssh {self.cfg.user}@{asset.target}")
        if r.rc == 255 and not r.stdout:
            r.stderr = "Lỗi kết nối SSH (rc=255): " + r.stderr.strip()
        return r


class LocalTransport:
    name = "local"

    def __init__(self, helper: Path | None = None):
        installed = Path("/usr/local/lib/secaudit/collect")
        self.helper = helper or (installed if installed.exists() else packaged_helper())

    def collect(self, asset: Asset, timeout: int) -> TransportResult:
        if os.geteuid() == 0:
            argv = ["bash", str(self.helper)]
        elif str(self.helper).startswith("/usr/local/lib/secaudit/"):
            argv = ["sudo", "-n", str(self.helper)]      # đúng quyền như khi chạy qua SSH
        else:
            argv = ["bash", str(self.helper)]            # không root: thiếu một số section
        return _run(argv, timeout, f"local {self.helper}")


class ReplayTransport:
    name = "replay"

    def __init__(self, directory: Path):
        self.dir = directory

    def collect(self, asset: Asset, timeout: int) -> TransportResult:
        for cand in (self.dir / f"{asset.id}.out", self.dir / f"{asset.id}.txt"):
            if cand.exists():
                err = cand.with_suffix(".err")
                return TransportResult(cand.read_text(encoding="utf-8"),
                                       err.read_text(encoding="utf-8") if err.exists() else "",
                                       0, 0.0, f"replay {cand}")
        return TransportResult("", f"Không có dữ liệu replay cho {asset.id} trong {self.dir}", 2, 0.0,
                               f"replay {self.dir}")
