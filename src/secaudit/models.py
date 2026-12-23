"""Mô hình dữ liệu dùng chung (Pydantic).

Đây là "hợp đồng" giữa các tầng: collector -> rule engine -> scoring -> report,
và sau này là đầu vào của AI agent. Mọi thay đổi ở đây phải tăng SCHEMA_VERSION.
"""
from __future__ import annotations

from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["PASS", "FAIL", "ERROR", "NOT_APPLICABLE"]
RiskBand = Literal["low", "medium", "high", "critical"]

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Nhóm kiểm tra theo đề cương đồ án (7 nhóm) + nhãn tiếng Việt cho báo cáo
CATEGORY_TO_GROUP = {
    "os": "os_config",
    "filesystem": "os_config",
    "logging": "os_config",
    "accounts": "accounts",
    "privilege": "accounts",
    "password_policy": "password_policy",
    "remote_access": "services",
    "services": "services",
    "web": "services",
    "database": "services",
    "firewall": "firewall",
    "network_exposure": "open_ports",
    "patching": "software",
}
GROUP_LABELS = {
    "os_config": "Cấu hình hệ điều hành",
    "accounts": "Tài khoản & đặc quyền",
    "password_policy": "Chính sách mật khẩu",
    "services": "Dịch vụ đang chạy",
    "firewall": "Firewall",
    "open_ports": "Cổng mở",
    "software": "Phiên bản phần mềm",
}
CATEGORY_LABELS = {
    "os": "Hệ điều hành",
    "filesystem": "Hệ thống file",
    "logging": "Ghi log & giám sát",
    "accounts": "Tài khoản",
    "privilege": "Đặc quyền",
    "password_policy": "Chính sách mật khẩu",
    "remote_access": "Truy cập từ xa (SSH)",
    "services": "Dịch vụ",
    "web": "Web server",
    "database": "Cơ sở dữ liệu",
    "firewall": "Firewall",
    "network_exposure": "Phơi nhiễm mạng",
    "patching": "Cập nhật & phiên bản",
}
Category = Literal[
    "os", "filesystem", "logging", "accounts", "privilege", "password_policy",
    "remote_access", "services", "web", "database", "firewall",
    "network_exposure", "patching",
]


# -----------------------------------------------------------------------------
# Inventory
# -----------------------------------------------------------------------------
class Asset(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    address: Optional[str] = None          # IP hoặc tên máy; mặc định = id
    os: str = "Ubuntu Server 24.04 LTS"
    role: str
    in_scope: Union[bool, Literal["optional"]] = True
    exposure: Literal["internal", "mgmt", "public"] = "internal"
    criticality: Severity = "medium"
    data_classification: Optional[str] = None
    services: list[str] = Field(default_factory=list)
    business_function: Optional[str] = None
    depends_on: list[str] = Field(default_factory=list)
    physical_host: Optional[str] = None
    zone: Optional[str] = None             # vùng mạng logic: dmz / internal / management

    @property
    def target(self) -> str:
        return self.address or self.id

    @property
    def os_family(self) -> str:
        return "windows" if "windows" in self.os.lower() else "linux"

    @property
    def declared_tcp_ports(self) -> set[int]:
        ports: set[int] = set()
        for svc in self.services:
            _, _, port = svc.rpartition(":")
            if port.isdigit():
                ports.add(int(port))
        return ports


class Inventory(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: int = 1
    scales: dict[str, dict[str, int]] = Field(
        default_factory=lambda: {
            "criticality": {"low": 1, "medium": 2, "high": 3, "critical": 4},
            "exposure": {"internal": 1, "mgmt": 2, "public": 3},
        }
    )
    assets: list[Asset]

    @field_validator("assets")
    @classmethod
    def _unique_ids(cls, v: list[Asset]) -> list[Asset]:
        ids = [a.id for a in v]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise ValueError(f"Trùng id tài sản: {sorted(dup)}")
        return v

    def get(self, asset_id: str) -> Asset:
        for a in self.assets:
            if a.id == asset_id:
                return a
        raise KeyError(asset_id)


# -----------------------------------------------------------------------------
# Rule
# -----------------------------------------------------------------------------
OPERATORS = {
    "eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte",
    "is_true", "is_false", "empty", "not_empty", "regex", "not_regex",
    "contains", "not_contains",
}


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    fact: Optional[str] = None
    op: Optional[str] = None
    value: Any = None
    all_: Optional[list["Condition"]] = Field(default=None, alias="all")
    any_: Optional[list["Condition"]] = Field(default=None, alias="any")

    @model_validator(mode="after")
    def _shape(self) -> "Condition":
        forms = sum(x is not None for x in (self.fact, self.all_, self.any_))
        if forms != 1:
            raise ValueError("Điều kiện phải có đúng một trong: fact / all / any")
        if self.fact is not None:
            if self.op not in OPERATORS:
                raise ValueError(f"Toán tử không hợp lệ: {self.op!r}. Hợp lệ: {sorted(OPERATORS)}")
            needs_value = self.op not in {"is_true", "is_false", "empty", "not_empty"}
            if needs_value and self.value is None:
                raise ValueError(f"Toán tử {self.op} cần 'value'")
        return self

    def facts(self) -> list[str]:
        if self.fact:
            return [self.fact]
        out: list[str] = []
        for c in (self.all_ or []) + (self.any_ or []):
            out.extend(c.facts())
        return out


class AppliesTo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    os_family: list[str] = Field(default_factory=lambda: ["linux"])
    roles: Optional[list[str]] = None
    requires: list[str] = Field(default_factory=list)   # fact boolean phải True


class Remediation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    commands: Optional[str] = None
    verify: Optional[str] = None
    caution: Optional[str] = None


class References(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cis: Optional[str] = None
    attack: list[str] = Field(default_factory=list)
    other: list[str] = Field(default_factory=list)

    @field_validator("attack")
    @classmethod
    def _attack_ids(cls, v: list[str]) -> list[str]:
        import re
        for t in v:
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", t):
                raise ValueError(f"Mã ATT&CK sai định dạng: {t}")
        return v


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z]{2,5}-\d{3}$")
    title: str
    category: Category
    severity: Severity
    likelihood: int = Field(default=2, ge=1, le=3)
    impact: Optional[int] = Field(default=None, ge=1, le=4)
    description: str
    rationale: str
    applies_to: AppliesTo = Field(default_factory=AppliesTo)
    check: Condition
    evidence: list[str] = Field(default_factory=list)
    remediation: Remediation
    references: References = Field(default_factory=References)

    @property
    def impact_value(self) -> int:
        return self.impact or SEVERITY_ORDER[self.severity]

    @property
    def group(self) -> str:
        return CATEGORY_TO_GROUP[self.category]


class RuleSet(BaseModel):
    name: str
    version: str
    sha256: str
    rules: list[Rule]


# -----------------------------------------------------------------------------
# Kết quả
# -----------------------------------------------------------------------------
class Risk(BaseModel):
    likelihood: int          # 1..5
    impact: int              # 1..5
    score: int               # 1..25
    band: RiskBand


class CheckResult(BaseModel):
    rule_id: str
    title: str
    category: str
    group: str
    severity: Severity
    status: Status
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    risk: Optional[Risk] = None
    remediation: Optional[Remediation] = None
    references: Optional[References] = None
    description: Optional[str] = None
    rationale: Optional[str] = None


class CollectionInfo(BaseModel):
    status: Literal["ok", "partial", "failed", "skipped"]
    transport: str
    started_at: Optional[str] = None
    duration_s: float = 0.0
    helper_version: Optional[str] = None
    collected_at: Optional[str] = None
    errors: list[str] = Field(default_factory=list)
    sections: dict[str, int] = Field(default_factory=dict)   # tên -> rc (-1 = thiếu)


class HostScore(BaseModel):
    compliance: Optional[float]     # % có trọng số theo severity
    pass_rate: Optional[float]      # % không trọng số
    coverage: float                 # % rule áp dụng được đánh giá thành công
    status_counts: dict[str, int]
    band_counts: dict[str, int]
    max_risk: Optional[int] = None


class HostResult(BaseModel):
    asset: Asset
    collection: CollectionInfo
    results: list[CheckResult] = Field(default_factory=list)
    score: Optional[HostScore] = None
    # Kết quả từ các nguồn kiểm tra khác (Lynis, OpenVAS, CVE...). Tầng 1 chỉ lưu và
    # trình bày; AI agent đối chiếu các nguồn này với kết quả rule.
    sources: dict[str, Any] = Field(default_factory=dict)

    @property
    def findings(self) -> list[CheckResult]:
        return [r for r in self.results if r.status == "FAIL"]


class FleetSummary(BaseModel):
    compliance: Optional[float]
    hosts_total: int
    hosts_assessed: int
    findings_total: int
    band_counts: dict[str, int]
    group_matrix: dict[str, dict[str, Optional[float]]]   # group -> host -> % pass


class RunResult(BaseModel):
    schema_version: str
    run_id: str
    tool_version: str
    started_at: str
    finished_at: str
    ruleset: dict[str, Any]
    inventory_sha256: str
    scoring: dict[str, Any]
    hosts: list[HostResult]
    summary: FleetSummary
