"""Nạp cấu hình công cụ và inventory."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .models import Inventory

DEFAULT_SCAN_PORTS = [
    21, 22, 23, 25, 53, 69, 80, 110, 111, 135, 139, 143, 389, 443, 445, 512, 513, 514,
    873, 1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5900, 5985, 5986,
    6379, 8000, 8080, 8443, 9000, 9090, 9200, 11211, 27017,
]


class SSHSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str = "secaudit"
    identity_file: str = "~/.ssh/secaudit_ed25519"
    known_hosts: str = "~/.config/secaudit/known_hosts"
    port: int = 22
    connect_timeout: int = 10
    # "yes" = chỉ kết nối host đã biết (mặc định, an toàn)
    # "accept-new" = tin host key ở lần đầu (TOFU) - chỉ dùng khi đăng ký máy mới
    strict_host_key_checking: Literal["yes", "accept-new"] = "yes"
    remote_command: str = "sudo -n /usr/local/lib/secaudit/collect"


class CollectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_workers: int = 4
    command_timeout: int = 420
    expected_helper_version: str = "1.4.0"
    expected_win_helper_version: str = "w1.0.0"     # collect.ps1 trên máy Windows


class ScanSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    ports: list[int] = Field(default_factory=lambda: list(DEFAULT_SCAN_PORTS))
    timeout: float = 1.0
    max_workers: int = 64


class PolicySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dormant_account_days: int = 90
    supported_os: dict[str, list[str]] = Field(
        default_factory=lambda: {"ubuntu": ["22.04", "24.04", "26.04"], "debian": ["12", "13"]}
    )
    apt_lists_max_age_days: int = 7
    # Thành viên nhóm Administrators được phép trên máy Windows (tài khoản built-in RID 500 luôn được bỏ qua)
    windows_approved_admins: list[str] = Field(default_factory=lambda: ["Administrator", "secaudit"])


class BotSettings(BaseModel):
    """Dịch vụ chạy nền trên auditor-01: bot Telegram + nhận cảnh báo Wazuh + hàng đợi công việc."""
    model_config = ConfigDict(extra="forbid")

    owner_chat_id: int = 0                   # chỉ chat này được ra lệnh; 0 = chưa cấu hình (bot từ chối mọi lệnh)
    token_file: str = "~/.config/secaudit/telegram"
    daily_budget_usd: float = 1.0            # trần chi phí API mỗi ngày cho mọi lần chạy agent do dịch vụ khởi động
    default_model: str = "claude-haiku-5-5"
    openvas_xml: str = ""                    # XML OpenVAS gắn lại vào mỗi lần quét mới (trống = không gắn)
    wazuh_api: str = ""                      # vd https://10.10.10.50:55000 (trống = không lấy Wazuh SCA)
    wazuh_user: str = "wazuh"
    wazuh_password_file: str = "~/.config/secaudit/wazuh_api"
    hook_bind: str = ""                      # vd 10.10.10.10:8787 (trống = không nhận cảnh báo Wazuh)
    hook_secret_file: str = "~/.config/secaudit/hook_secret"
    hook_allow_from: list[str] = Field(default_factory=lambda: ["10.10.10.50"])
    # Giao diện web (chạy chung tiến trình với bot, dùng chung hàng đợi việc)
    web_bind: str = ""                       # vd 10.10.10.10:8080 (trống = tắt)
    web_password_file: str = "~/.config/secaudit/web_password"   # tự tạo mật khẩu ngẫu nhiên nếu chưa có
    web_viewer_password_file: str = "~/.config/secaudit/web_viewer_password"   # tài khoản chỉ xem (không có file = tắt)
    alert_min_level: int = 10
    alert_cooldown_min: int = 15            # theo loại cảnh báo (tấn công / thay đổi cấu hình), toàn hệ thống: mỗi lần kiểm toán do cảnh báo quét lại mọi máy
    # Nhóm rule Wazuh KHÔNG kích hoạt kiểm toán: không phải dấu hiệu tấn công đang diễn ra
    # (CVE từ vulnerability-detector, kết quả SCA, dịch vụ khởi động/dừng khi bảo trì)
    alert_ignore_groups: list[str] = Field(default_factory=lambda: [
        "vulnerability-detector", "sca", "service_availability", "audit_daemon", "ossec"])
    # Nguồn là công cụ của chính hệ thống (OpenVAS trên tools-01, auditor) -> không phải tấn công
    alert_ignore_sources: list[str] = Field(default_factory=lambda: ["10.10.10.50", "10.10.10.10"])
    alert_model: str = "claude-haiku-5-5"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ssh: SSHSettings = Field(default_factory=SSHSettings)
    collection: CollectionSettings = Field(default_factory=CollectionSettings)
    scan: ScanSettings = Field(default_factory=ScanSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    bot: BotSettings = Field(default_factory=BotSettings)
    runs_dir: str = "runs"


def load_settings(path: Optional[Path]) -> Settings:
    if path is None or not path.exists():
        return Settings()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return Settings.model_validate(data)


def load_inventory(path: Path) -> tuple[Inventory, str]:
    raw = path.read_bytes()
    data = yaml.safe_load(raw.decode("utf-8")) or {}
    # Chỉ giữ các khoá Inventory hiểu; phần "lab" là mô tả, không cần cho engine
    inv = Inventory.model_validate({k: v for k, v in data.items() if k in {"version", "scales", "assets"}})
    return inv, hashlib.sha256(raw).hexdigest()
