"""Kịch bản B: cùng dữ liệu, khác ngữ cảnh. Kiểm tra bộ đáp án, đánh giá lại tầng 1 và công cụ so sánh."""
import json
import shutil

import yaml

from secaudit import pipeline
from secaudit.agent.compare import compare, to_markdown
from secaudit.agent.tools import AgentContext
from secaudit.cli import main
from secaudit.config import Settings, load_inventory
from secaudit.models import RunResult
from secaudit.rules import load_ruleset
from secaudit.transport import ReplayTransport


def _run_a(root, lab_samples, tmp_path):
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    _, rd = pipeline.run(pipeline.select_assets(inv, None, False), ReplayTransport(lab_samples), Settings(),
                         inv, sha, rs, tmp_path / "runs", True, lambda m: None)
    return rd


def _tier1(rd):
    run = RunResult.model_validate_json((rd / "results.json").read_text(encoding="utf-8"))
    return {f"{h.asset.id}:{r.rule_id}": r.risk.score for h in run.hosts for r in h.findings if r.risk}


def test_scenario_b_files_consistent(root):
    b = root / "lab" / "scenarios" / "b"
    inv, _ = load_inventory(b / "assets.yaml")
    assert inv.get("web-01").criticality == "critical" and inv.get("db-01").criticality == "low"
    pol = yaml.safe_load((b / "network_policy.yaml").read_text(encoding="utf-8"))
    assert all(not (f["from"] == "internet" and "jump-01" in f["to"]) for f in pol["flows"])
    gt_ids = {l.split(",")[0] for l in (root / "lab" / "ground_truth.csv").read_text(encoding="utf-8").splitlines()[1:]}
    exp = yaml.safe_load((b / "expected_chains.yaml").read_text(encoding="utf-8"))
    assert set(exp["expected_priority"]) <= gt_ids and len(exp["expected_priority"]) == 13
    shifts = yaml.safe_load((b / "expected_shift.yaml").read_text(encoding="utf-8"))["shifts"]
    assert {s["expect"] for s in shifts} <= {"up", "down"}


def test_reassess_with_b_context_and_compare(root, lab_samples, tmp_path):
    rd_a = _run_a(root, lab_samples, tmp_path)
    rd_b = rd_a.parent / (rd_a.name + "-B")
    shutil.copytree(rd_a, rd_b)
    args = ["-i", str(root / "lab" / "scenarios" / "b" / "assets.yaml"), "-r", f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired"]
    assert main(args + ["assess", str(rd_b)]) == 0
    ta, tb = _tier1(rd_a), _tier1(rd_b)
    assert tb["web-01:SSH-001"] > ta["web-01:SSH-001"] and tb["db-01:DB-001"] < ta["db-01:DB-001"]
    assert tb["jump-01:ACC-001"] == ta["jump-01:ACC-001"]          # tầng 1 không đọc network_policy

    ctx_b = AgentContext.load(rd_b, root / "lab" / "scenarios" / "b" / "assets.yaml",
                              root / "lab" / "scenarios" / "b" / "network_policy.yaml")
    assert not ctx_b.flow_allows("F5", "internet", "jump-01") and ctx_b.flow_allows("F7", "ws-01", "jump-01")

    def fake_agent(rd, tag, delta):
        d = rd / "agent" / f"fake-{tag}"
        d.mkdir(parents=True)
        hosts = {}
        for fid, sc in _tier1(rd).items():
            h = fid.split(":")[0]
            L, I = 1, sc
            if fid in delta:
                I = max(1, sc + delta[fid])
            hosts.setdefault(h, {"host": h, "findings": []})["findings"].append(
                {"finding_id": fid, "likelihood": L, "impact": I})
        (d / "assessment.json").write_text(json.dumps({"model": "fake", "hosts": hosts, "chains": [],
                                                       "top_priorities": sorted(_tier1(rd))}), encoding="utf-8")
        return d
    da = fake_agent(rd_a, "a", {})
    db = fake_agent(rd_b, "b", {"jump-01:ACC-001": -3})                 # agent hạ rủi ro bastion ở B
    c = compare(da, db, root / "lab" / "scenarios" / "b" / "expected_shift.yaml")
    row = next(r for r in c["shifts"] if r["finding"] == "jump-01:ACC-001")
    assert row["agent_ok"] and not row["tier1_ok"]
    assert c["network_only"]["tier1_ok"] == 0 and c["network_only"]["agent_ok"] >= 1
    assert "Kendall tau" in to_markdown(c)
