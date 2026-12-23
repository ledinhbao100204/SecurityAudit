"""Script tổng hợp thực nghiệm: đọc kế hoạch và tính độ lặp lại."""
import sys

import pytest


@pytest.fixture()
def exp(root):
    sys.path.insert(0, str(root / "tools"))
    import experiments
    return experiments


def test_plan_and_repeatability(exp):
    p = exp.parse_plan("A:sonnet:a2 B:haiku:bn1:medium:off A:haiku:x1:::lynis+wazuh")
    assert p[0]["model"] == "claude-sonnet-5-5" and p[1]["scen"] == "B" and p[1]["thinking"] == "off"
    assert p[2]["exclude"] == "lynis,wazuh" and p[2]["effort"] is None and p[0]["exclude"] is None
    with pytest.raises(SystemExit):
        exp.parse_plan("C:sonnet:x")
    r = exp.repeatability([{"bands": {"a": "high", "b": "low"}}, {"bands": {"a": "high", "b": "high"}},
                           {"bands": {"a": "critical"}}])
    # cặp (1,2): a giống, b lệch 2 mức; (1,3) và (2,3): a lệch 1 mức
    assert r["pairs_findings"] == 4 and r["same_band"] == 0.25 and r["within_one"] == 0.75
    assert exp.repeatability([{"bands": {}}]) is None
