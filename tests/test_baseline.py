"""Máy chuẩn (golden-01 đã hardening) = 100 điểm; máy khác chấm theo các mục máy chuẩn đạt."""
from types import SimpleNamespace as NS

from secaudit.baseline import compute


def _host(hid, results, passed, failed, pol="cis_ubuntu24-04"):
    return NS(asset=NS(id=hid, os_family="linux"),
              results=[NS(rule_id=i, title=i, status=s, severity=v, risk=None) for i, s, v in results],
              sources={"wazuh": {"policies": [{"policy_id": pol}],
                                 "passed": [{"id": i, "title": i, "cis": i} for i in passed],
                                 "failed": [{"id": i, "title": i, "cis": i, "severity": "high", "risk": {"score": 12}}
                                            for i in failed]}})


BASE = {"host": "golden-01", "run_id": "r", "rules_passed": ["SSH-002", "WEB-001"], "cis_policy": "cis_ubuntu24-04",
        "cis_passed": ["WZ-1", "WZ-2"]}
CAT = {"cis_ubuntu24-04": {"1": {"severity": "high"}, "2": {"severity": "low"}}}


def test_reference_is_100_and_ignores_items_reference_fails():
    g = _host("golden-01", [("SSH-002", "PASS", "high"), ("WEB-001", "PASS", "low"), ("FS-003", "FAIL", "high")],
              ["WZ-1", "WZ-2"], ["WZ-3"])
    b = compute(g, BASE, CAT)
    assert b["score"] == 100.0 and b["gap_count"] == 0


def test_other_host_weighted_and_gaps_sorted():
    w = _host("web-01", [("SSH-002", "FAIL", "high"), ("WEB-001", "PASS", "low")], ["WZ-2"], ["WZ-1"])
    b = compute(w, BASE, CAT)
    # trọng số: SSH-002 4 (lỗi) + WEB-001 1 (đạt) + WZ-1 4 (lỗi) + WZ-2 1 (đạt) -> 2/10
    assert b["score"] == 20.0 and b["gap_count"] == 2 and {g["id"] for g in b["gaps"]} == {"SSH-002", "WZ-1"}
    assert b["cis_score"] == 20.0 and b["rules_score"] == 20.0
