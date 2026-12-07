"""Rule engine: nạp, kiểm tra hợp lệ và đánh giá rule khai báo bằng YAML."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .facts import FactStore, MissingFact
from .models import Asset, CheckResult, Condition, Rule, RuleSet


class RuleLoadError(Exception):
    pass


def load_ruleset(directory: "Path | str") -> RuleSet:
    """`directory`: một thư mục, hoặc nhiều thư mục phân tách bằng dấu phẩy (vd. rules/linux,rules/windows)."""
    dirs = [Path(d.strip()) for d in str(directory).split(",") if d.strip()]
    pairs = sorted((f"{d.name}/{p.relative_to(d).as_posix()}", p) for d in dirs for p in d.rglob("*.yaml"))
    files = [p for _, p in pairs]
    if not files:
        raise RuleLoadError(f"Không có file rule nào trong {directory}")
    rel = {p: r for r, p in pairs}
    h = hashlib.sha256()
    meta = {"name": "secaudit-linux", "version": "0.0.0"}
    rules: list[Rule] = []
    errors: list[str] = []
    for f in files:
        raw = f.read_bytes()
        h.update((rel[f] if len(dirs) > 1 else f.relative_to(dirs[0]).as_posix()).encode() + b"\0" + raw)
        try:
            data = yaml.safe_load(raw) or {}
        except yaml.YAMLError as e:
            errors.append(f"{f.name}: YAML không hợp lệ: {e}")
            continue
        if "ruleset" in data and (meta["version"] == "0.0.0" or len(dirs) == 1):
            meta.update(data["ruleset"])
        for i, item in enumerate(data.get("rules", []) or []):
            try:
                rules.append(Rule.model_validate(item))
            except ValidationError as e:
                rid = item.get("id", f"#{i}") if isinstance(item, dict) else f"#{i}"
                errors.append(f"{f.name} / {rid}: {e}")
    ids = [r.id for r in rules]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        errors.append(f"Trùng rule id: {dup}")
    if errors:
        raise RuleLoadError("\n".join(errors))
    return RuleSet(name=meta["name"], version=str(meta["version"]), sha256=h.hexdigest(),
                   rules=sorted(rules, key=lambda r: r.id))


# -----------------------------------------------------------------------------
_OP_TEXT = {
    "eq": "= {v}", "ne": "≠ {v}", "in": "∈ {v}", "not_in": "∉ {v}", "lt": "< {v}", "lte": "≤ {v}",
    "gt": "> {v}", "gte": "≥ {v}", "is_true": "đúng", "is_false": "sai", "empty": "rỗng",
    "not_empty": "không rỗng", "regex": "khớp /{v}/", "not_regex": "không khớp /{v}/",
    "contains": "chứa {v}", "not_contains": "không chứa {v}",
}


def _fmt(v: Any) -> str:
    if isinstance(v, str):
        return f"'{v}'"
    if isinstance(v, list) and len(v) > 4:
        return f"[{', '.join(map(str, v[:4]))}, … (+{len(v) - 4})]"
    return str(v)


def _norm(v: Any) -> Any:
    return v.lower() if isinstance(v, str) else v


def _apply(op: str, actual: Any, expected: Any) -> bool:
    if op in ("lt", "lte", "gt", "gte"):
        if actual is None:
            raise MissingFact("giá trị rỗng")
        a, b = float(actual), float(expected)
        return {"lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b}[op]
    if op == "eq":
        return _norm(actual) == _norm(expected)
    if op == "ne":
        return _norm(actual) != _norm(expected)
    if op == "in":
        return _norm(actual) in [_norm(x) for x in expected]
    if op == "not_in":
        return _norm(actual) not in [_norm(x) for x in expected]
    if op == "is_true":
        return actual is True
    if op == "is_false":
        return actual is False
    if op == "empty":
        return actual is not None and len(actual) == 0
    if op == "not_empty":
        return actual is not None and len(actual) > 0
    if op == "regex":
        return re.search(str(expected), str(actual)) is not None
    if op == "not_regex":
        return re.search(str(expected), str(actual)) is None
    if op == "contains":
        return expected in actual
    if op == "not_contains":
        return expected not in actual
    raise ValueError(op)


def evaluate_condition(c: Condition, store: FactStore) -> tuple[bool, list[str]]:
    """Trả về (đạt?, danh sách giải thích các điều kiện không đạt)."""
    if c.fact is not None:
        actual = store.get(c.fact)
        ok = _apply(c.op, actual, c.value)
        if ok:
            return True, []
        want = _OP_TEXT[c.op].format(v=_fmt(c.value))
        return False, [f"{c.fact} = {_fmt(actual)} (yêu cầu: {want})"]
    if c.all_ is not None:
        fails: list[str] = []
        for sub in c.all_:
            ok, why = evaluate_condition(sub, store)
            fails.extend(why)
        return not fails, fails
    fails = []
    for sub in c.any_ or []:
        ok, why = evaluate_condition(sub, store)
        if ok:
            return True, []
        fails.extend(why)
    return False, ["không điều kiện nào thoả: " + " | ".join(fails)]


def _evidence(rule: Rule, store: FactStore) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in list(dict.fromkeys(rule.check.facts() + rule.evidence)):
        if key.split(".", 1)[-1].startswith("_"):
            continue
        out[key] = store.facts.get(key, "<không thu thập được>")
    return out


def evaluate_rule(rule: Rule, store: FactStore, asset: Asset) -> CheckResult:
    base = dict(rule_id=rule.id, title=rule.title, category=rule.category, group=rule.group,
                severity=rule.severity, remediation=rule.remediation, references=rule.references,
                description=rule.description, rationale=rule.rationale)
    if asset.os_family not in rule.applies_to.os_family:
        return CheckResult(**base, status="NOT_APPLICABLE", message=f"Không áp dụng cho {asset.os_family}")
    if rule.applies_to.roles and asset.role not in rule.applies_to.roles:
        return CheckResult(**base, status="NOT_APPLICABLE", message=f"Không áp dụng cho vai trò {asset.role}")
    for req in rule.applies_to.requires:
        if not store.has(req):
            return CheckResult(**base, status="ERROR", message=store.explain_missing(req),
                               evidence=_evidence(rule, store))
        if not store.get(req):
            return CheckResult(**base, status="NOT_APPLICABLE",
                               message=f"Không áp dụng ({req} = {_fmt(store.get(req))})")
    try:
        ok, why = evaluate_condition(rule.check, store)
    except MissingFact as e:
        key = e.args[0] if e.args else "?"
        return CheckResult(**base, status="ERROR", message=store.explain_missing(key),
                           evidence=_evidence(rule, store))
    except (TypeError, ValueError) as e:
        return CheckResult(**base, status="ERROR", message=f"Lỗi đánh giá: {e}", evidence=_evidence(rule, store))
    return CheckResult(**base, status="PASS" if ok else "FAIL",
                       message="Đạt yêu cầu" if ok else "; ".join(why),
                       evidence=_evidence(rule, store))
