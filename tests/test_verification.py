"""Luật kiểm chứng ngầm (07/12/2026): hiệu chỉnh check CIS của Wazuh mà không tạo phát hiện."""
from types import SimpleNamespace as NS

from secaudit.wazuh import apply_adjustments, cis_score, scan_age


def _summary():
    return {"counts": {"passed": 2, "failed": 1}, "policies": [{"policy_id": "cis_ubuntu24-04", "end_scan": "2026-12-06T07:00:00+00:00"}],
            "passed": [{"id": "WZ-35542", "title": "ASLR"}, {"id": "WZ-1", "title": "x"}],
            "failed": [{"id": "WZ-35680", "title": "minlen"}]}


def test_hidden_rules_adjust_cis_both_ways():
    host = NS(results=[], sources={"verification": {"results": [
        {"rule_id": "OS-002", "status": "FAIL", "message": "sysctl kernel.randomize_va_space = 0"},
        {"rule_id": "PWD-001", "status": "PASS", "message": "minlen = 14 (pwquality.conf.d)"}]}})
    s = _summary()
    s["cis"] = cis_score(s, host, {"OS-002": "35542", "PWD-001": "35680"})
    assert s["cis"]["raw"] == 66.7 and s["cis"]["adjusted"] == 66.7 and len(s["cis"]["adjustments"]) == 2
    apply_adjustments(s)
    assert {x["id"] for x in s["failed"]} == {"WZ-35542"} and s["failed"][0]["adjusted_by"] == "OS-002"
    assert {x["id"] for x in s["passed"]} == {"WZ-1", "WZ-35680"}


def test_visible_rule_wins_over_hidden_and_scan_age():
    host = NS(results=[NS(rule_id="OS-002", status="PASS", message="2")],
              sources={"verification": {"results": [{"rule_id": "OS-002", "status": "FAIL", "message": "0"}]}})
    s = _summary()
    s["cis"] = cis_score(s, host, {"OS-002": "35542"})
    assert s["cis"]["adjustments"] == []
    scan_age(s, "2026-12-06T20:00:00Z")
    assert s["scan_age_hours"] == 13.0
