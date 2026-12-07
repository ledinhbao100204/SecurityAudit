"""Thu thập Windows (collect.ps1) -> facts win.* -> rules/windows."""
from pathlib import Path

from secaudit.facts import ParseContext, parse_raw
from secaudit.models import Asset
from secaudit.rules import evaluate_rule, load_ruleset

DATA = Path(__file__).resolve().parents[1] / "tools" / "samples" / "ws-01.out"
ROOT = Path(__file__).resolve().parents[1]


def _store():
    raw = DATA.read_text(encoding="utf-8")
    store, secs, done = parse_raw(raw, ParseContext(windows_approved_admins=["Administrator", "secaudit", "vu"]))
    assert done and not store.problems
    return store


def test_windows_facts():
    f = _store().facts
    assert f["meta.os_family"] == "windows" and f["meta.euid"] == 0
    assert f["win.smb.smb1_enabled"] is True
    assert f["win.rdp.nla_missing"] is True
    assert f["win.firewall.active_profile_disabled"] == ["Public"]
    assert f["win.accounts.unapproved_admins"] == ["helpdesk"]
    assert f["win.update.auto_update_disabled"] is True
    assert f["win.password.min_length"] == 0 and f["win.password.lockout_ok"] is False


def test_windows_rules_match_injected_faults():
    rs = load_ruleset(f"{ROOT}/rules/linux,{ROOT}/rules/windows")
    asset = Asset.model_validate({"id": "ws-01", "address": "10.10.10.51", "os": "Windows 10 Enterprise LTSC 2021",
                                  "role": "workstation", "zone": "office"})
    store = _store()
    status = {r.id: evaluate_rule(r, store, asset).status for r in rs.rules}
    fails = {k for k, v in status.items() if v == "FAIL"}
    assert fails == {"WIN-001", "WIN-002", "WIN-003", "WIN-004", "WIN-005", "WIN-006", "WIN-007", "WIN-008"}
    assert status["WIN-009"] == status["WIN-010"] == status["WIN-011"] == "PASS"
    # rule Linux không áp dụng cho Windows
    assert status["SSH-001"] == "NOT_APPLICABLE"


def test_linux_output_still_uses_linux_parsers():
    store, secs, _ = parse_raw("@@SECAUDIT-BEGIN meta@@\nhelper_version=1.2.0\neuid=0\n@@SECAUDIT-END meta rc=0@@\n",
                               ParseContext())
    assert store.facts.get("meta.helper_version") == "1.2.0"
    assert not any(k.startswith("win.") for k in store.facts)
