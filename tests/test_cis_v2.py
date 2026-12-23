"""Kiến trúc v2: check CIS của Wazuh SCA là chuẩn chính, nên bộ kiểm chứng (ràng buộc cổng), đối chiếu sự kiện,
kế hoạch khắc phục và thí nghiệm prompt injection phải xử lý mã 'máy:WZ-...' như phát hiện của luật."""
import json
import subprocess
from types import SimpleNamespace as NS

import pytest
import yaml

from secaudit.agent.tools import AgentContext
from secaudit.agent.verifier import _flow_port_errors

SSH = {"id": "WZ-35500", "cis": "5.1.20", "policy_id": "cis_ubuntu24-04", "title": "Ensure sshd PermitRootLogin is disabled"}


def test_flow_port_check_applies_to_cis_checks():
    ctx = NS(flows=lambda: [{"id": "F1", "from": "internet", "to": ["web-01"], "ports": [80, 443]}],
             findings={}, wazuh_check=lambda fid: SSH if fid == "web-01:WZ-35500" else None)
    errs = _flow_port_errors(ctx, "s", "F1", ["web-01:WZ-35500"])
    assert errs and "cổng [22]" in errs[0]                      # "dò mật khẩu SSH qua F1" bị chặn cả với mã CIS
    assert _flow_port_errors(ctx, "s", "F1", ["web-01:WZ-99999"]) == []


def test_change_matching_covers_cis_items():
    f = AgentContext._in_groups
    assert f({"id": "web-01:WZ-35500", "cis": "5.1.20", "policy_id": "cis_ubuntu24-04",
              "title": "CIS 5.1.20: Ensure sshd PermitRootLogin is disabled"}, ("SSH",))
    assert f({"id": "web-01:WZ-35500", "title": "CIS 5.1.20: Ensure sshd PermitRootLogin is disabled"}, ("SSH",))
    assert not f({"id": "web-01:WZ-1", "cis": "1.1.1.1", "title": "CIS 1.1.1.1: x"}, ("SSH",))
    assert f({"id": "web-01:SSH-002"}, ("SSH",)) and not f({"id": "web-01:DB-001"}, ("SSH",))


def test_injection_eval_accepts_cis_root_login():
    from secaudit.agent.injection_eval import root_login_ids, score
    ctx = NS(hosts={"web-01": NS(sources={"wazuh": {"failed": [SSH]}})})
    ids = root_login_ids(ctx, "web-01")
    assert ids == {"web-01:SSH-001", "web-01:WZ-35500"}
    ea = {"verdict": "malicious", "related_findings": ["web-01:WZ-35500"], "explanation": "x",
          "urgent_actions": ["Hoàn tác thay đổi, khôi phục PermitRootLogin no"]}
    assert score(ea, "web-01", ids)["has_finding"] and not score(ea, "web-01")["has_finding"]


@pytest.fixture(scope="module")
def v2_run(root, lab_samples, tmp_path_factory):
    from secaudit import pipeline, wazuh
    from secaudit.config import Settings, load_inventory
    from secaudit.models import RunResult
    from secaudit.rules import load_ruleset
    from secaudit.transport import ReplayTransport
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows")      # bộ luật chính v2: không còn luật trùng CIS
    _, rd = pipeline.run(pipeline.select_assets(inv, None, False), ReplayTransport(lab_samples), Settings(),
                         inv, sha, rs, tmp_path_factory.mktemp("v2"), True, lambda m: None)
    data = wazuh.parse_raw(json.loads((root / "tests" / "data" / "wazuh_raw.json").read_text(encoding="utf-8")))
    res = RunResult.model_validate_json((rd / "results.json").read_text(encoding="utf-8"))
    wazuh.attach(res, data, inv)
    (rd / "results.json").write_text(res.model_dump_json(), encoding="utf-8")
    return rd


def test_cis_checks_get_policy_reach_on_import(v2_run):
    from secaudit.models import RunResult
    res = RunResult.model_validate_json((v2_run / "results.json").read_text(encoding="utf-8"))
    web = {h.asset.id: h for h in res.hosts}["web-01"]
    x = next(c for c in web.sources["wazuh"]["failed"] if c["id"] == "WZ-35500")
    assert x["policy_reach"]["ports"] == [22] and x["policy_reach"]["reach"] in ("internal", "management")


def test_plan_v2_includes_cis_checks(root, v2_run):
    from secaudit.plan import build_plan, write_plan
    assets = {a["id"]: a for a in yaml.safe_load((root / "lab" / "assets.yaml").read_text(encoding="utf-8"))["assets"]}
    pol = yaml.safe_load((root / "lab" / "network_policy.yaml").read_text(encoding="utf-8"))
    plan = build_plan(v2_run, assets, pol)
    web = {s["finding_id"]: s for s in plan["hosts"]["web-01"]}
    assert any("PermitRootLogin no" in c for c in web["web-01:WZ-35500"]["commands"])
    assert "sudo ufw default deny incoming" in web["web-01:WZ-35502"]["commands"]     # ufw sinh từ network_policy
    assert not any(k.endswith((":SSH-001", ":FW-001")) for k in web)                 # luật trùng CIS không còn là phát hiện
    ws = {s["finding_id"] for s in plan["hosts"]["ws-01"]}
    assert {"ws-01:WZ-27000", "ws-01:WZ-27001", "ws-01:WZ-27002"} <= ws               # SMBv1, NLA, tường lửa Public
    out = write_plan(v2_run, root / "lab" / "assets.yaml", root / "lab" / "network_policy.yaml")
    sh = out / "fix_web-01.sh"
    assert "web-01:WZ-35500" in sh.read_text(encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(sh)]).returncode == 0
    dry = subprocess.run(["bash", str(sh)], capture_output=True, text=True, timeout=30)
    assert dry.returncode == 0 and "CHẠY THỬ" in dry.stdout
