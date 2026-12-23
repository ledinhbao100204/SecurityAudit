"""Tầng 2 thấy đúng check CIS đã được hiệu chỉnh (07/12/2026)."""
from types import SimpleNamespace as NS

from secaudit.agent.tools import t_get_source_results


def _ctx():
    wz = {"agent_id": "002", "failed": [{"id": "WZ-35665", "title": "sudo", "cis": "5.2.4", "adjusted_by": "PRIV-001",
                                         "wazuh_result": "passed", "evidence": "ops ALL=(ALL) NOPASSWD: ALL"}], "passed": []}
    h = NS(sources={"wazuh": wz, "verification": {"results": [{"rule_id": "PRIV-001", "status": "FAIL"}]}})
    return NS(hosts={"jump-01": h}, run_dir=None, known_issue=lambda x: None)


def test_adjusted_check_detail_shows_official_result():
    it = t_get_source_results(_ctx(), {"host": "jump-01", "source": "wazuh", "item_id": "WZ-35665"})
    assert it["result"] == "failed" and it["wazuh_result"] == "passed" and it["adjusted_by"] == "PRIV-001"


def test_hidden_verification_source_not_exposed():
    assert "error" in t_get_source_results(_ctx(), {"host": "jump-01", "source": "verification"})
