"""Nhập Wazuh SCA (bản xuất giả lập theo đúng dạng API) và dùng trong agent."""
import json

import pytest

from secaudit import openvas, pipeline, wazuh
from secaudit.agent.tools import READ_TOOLS, AgentContext
from secaudit.agent.verifier import verify_final, verify_host
from secaudit.cli import main
from secaudit.config import Settings, load_inventory
from secaudit.models import RunResult
from secaudit.rules import load_ruleset
from secaudit.transport import ReplayTransport


@pytest.fixture()
def raw_path(root):
    return root / "tests" / "data" / "wazuh_raw.json"


@pytest.fixture()
def run_dir(root, lab_samples_no_win, tmp_path):
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    _, rd = pipeline.run(pipeline.select_assets(inv, None, False), ReplayTransport(lab_samples_no_win), Settings(),
                         inv, sha, rs, tmp_path / "runs", True, lambda m: None)
    data = openvas.parse_report(root / "tests" / "data" / "openvas_lab.xml")
    res = RunResult.model_validate_json((rd / "results.json").read_text(encoding="utf-8"))
    openvas.attach(res, data, inv)
    openvas.save(data, rd)
    (rd / "results.json").write_text(res.model_dump_json(), encoding="utf-8")
    return rd


def test_parse_normalizes_api_shape(raw_path):
    d = wazuh.parse_raw(json.loads(raw_path.read_text(encoding="utf-8")))
    assert "000" in d["agents"]                                                # gồm cả manager (tools-01, thí nghiệm ý 4)
    web = d["agents"]["001"]
    p = web["policies"][0]
    assert (p["pass"], p["fail"], p["not_applicable"]) == (1, 4, 1)
    c = next(x for x in p["checks"] if x["check_id"] == 35500)
    assert c["id"] == "WZ-35500" and c["cis"] == "5.1.20" and c["compliance"]["pci_dss_v4.0"] == ["2.2.1", "2.2.6"]
    with pytest.raises(wazuh.WazuhError):
        wazuh.parse_raw({"agents": []})


def test_cli_import_from_file_survives_reassess(root, run_dir, raw_path, capsys):
    args = ["-i", str(root / "lab" / "assets.yaml"), "-r", f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired"]
    assert main(args + ["import-wazuh", str(run_dir), "--from-file", str(raw_path)]) == 0
    out = capsys.readouterr().out
    assert "web-01" in out and "ws-01" in out and "lab-unknown" in out and "CHƯA CÓ POLICY" in out
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    hosts = {h.asset.id: h for h in res.hosts}
    assert hosts["ws-01"].sources["wazuh"]["counts"]["failed"] == 3
    assert (run_dir / "sources" / "wazuh_raw.json").exists()
    assert main(args + ["assess", str(run_dir)]) == 0                        # đánh giá lại không làm mất Wazuh
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    assert "wazuh" in {h.asset.id: h for h in res.hosts}["web-01"].sources


def _ctx(root, run_dir, raw_path, **kw):
    data = wazuh.parse_raw(json.loads(raw_path.read_text(encoding="utf-8")))
    inv, _ = load_inventory(root / "lab" / "assets.yaml")
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    wazuh.attach(res, data, inv)
    wazuh.save({}, data, run_dir)
    (run_dir / "results.json").write_text(res.model_dump_json(), encoding="utf-8")
    return AgentContext.load(run_dir, root / "lab" / "assets.yaml", root / "lab" / "network_policy.yaml",
                             root / "rules" / "compliance.yaml", **kw)


def test_agent_tools_and_known_issues(root, run_dir, raw_path):
    ctx = _ctx(root, run_dir, raw_path)
    ov = READ_TOOLS["get_overview"](ctx, {})
    ws = next(h for h in ov["hosts"] if h["host"] == "ws-01")
    assert ws["wazuh_sca"]["counts"]["failed"] == 3
    r = READ_TOOLS["get_source_results"](ctx, {"host": "web-01", "source": "wazuh", "all": True})
    ids = {x["id"]: x for x in r["failed"]}
    # WZ-35503 (nftables, mục 4.3) bị coi là không áp dụng vì máy theo ufw: CIS chỉ yêu cầu một cách cấu hình firewall
    assert set(ids) == {"WZ-35500", "WZ-35501", "WZ-35502"} and "passed" not in r
    assert "known_issue" in ids["WZ-35502"]                                                  # 4.2.7
    assert "known_issue" not in ids["WZ-35500"]
    q = READ_TOOLS["get_source_results"](ctx, {"host": "ws-01", "source": "wazuh", "query": "smb"})
    assert [x["id"] for x in q["failed"]] == ["WZ-27000"]
    full = READ_TOOLS["get_source_results"](ctx, {"host": "web-01", "source": "wazuh", "item_id": "WZ-35502"})
    assert "Khắc phục" in full["remediation"] and full["known_issue"]
    assert "ws-01:WZ-27001" in ctx.ext_findings and "ws-01" in ctx.hosts_needing_assessment()


def test_verifier_wazuh_refs_and_windows_review(root, run_dir, raw_path):
    ctx = _ctx(root, run_dir, raw_path)
    from test_agent import good_final, good_host
    gh = good_host(ctx, "web-01")
    gh["findings"][0]["evidence_refs"] = ["wazuh:WZ-35500"]
    assert verify_host(ctx, gh)[0] == []
    gh["findings"][0]["evidence_refs"] = ["wazuh:WZ-1"]
    assert any("WZ-1" in e for e in verify_host(ctx, gh)[0])
    ov_ok = [{"source": "openvas", "test_id": i, "assessment": "x", "relevance": "low"}
             for i in ctx.must_cover_external("ws-01")]
    errs = verify_host(ctx, {"host": "ws-01", "findings": [], "other_source_issues": ov_ok})[0]
    assert any("Wazuh SCA" in e for e in errs)                                 # có Wazuh mà không nêu check nào
    ws_ok = ov_ok + [{"source": "wazuh", "test_id": "WZ-27001", "assessment": "RDP không NLA", "relevance": "high"}]
    assert verify_host(ctx, {"host": "ws-01", "findings": [], "other_source_issues": ws_ok})[0] == []
    # chuỗi dùng được check Wazuh của ws-01 qua luồng F7
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    accepted["ws-01"] = {"host": "ws-01", "findings": [], "other_source_issues": ws_ok}
    fin = good_final(ctx)
    fin["chains"].append({"id": "C2", "name": "Máy trạm tới bastion", "entry_point": "ws-01", "target": "jump-01",
                          "steps": [{"host": "ws-01", "finding_ids": ["ws-01:WZ-27001"], "technique": "T1021.001",
                                     "explanation": "RDP không NLA"},
                                    {"host": "jump-01", "finding_ids": [], "technique": "T1021.004", "via_flow": "F7",
                                     "explanation": "SSH tới bastion"}],
                          "likelihood": 3, "impact": 4, "band": "high", "narrative": "…",
                          "break_points": ["ws-01:WZ-27001"]})
    assert verify_final(ctx, fin, accepted)[0] == []


def test_exclude_sources_for_ablation(root, run_dir, raw_path):
    ctx = _ctx(root, run_dir, raw_path, exclude_sources=["wazuh", "openvas"])
    assert ctx.excluded_sources == ["openvas", "wazuh"]
    assert all("wazuh" not in h.sources and "openvas" not in h.sources for h in ctx.result.hosts)
    assert not any(k.split(":")[1].startswith(("WZ-", "OV-")) for k in ctx.ext_findings)
    assert "ws-01" not in ctx.hosts_needing_assessment()


def test_verifier_rejects_confirmed_with_wazuh_pass(root, lab_samples, tmp_path, raw_path):
    """ws-01 có dữ liệu tầng 1 (collect.ps1): viện dẫn check Wazuh PASS cho một FAIL thì phải ghi conflict."""
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    _, rd = pipeline.run(pipeline.select_assets(inv, None, False), ReplayTransport(lab_samples), Settings(),
                         inv, sha, rs, tmp_path / "runs", True, lambda m: None)
    ctx = _ctx(root, rd, raw_path)
    assert "ws-01" in ctx.hosts_needing_assessment()
    from test_agent import good_host
    gh = good_host(ctx, "ws-01")
    f = next(x for x in gh["findings"] if x["finding_id"] == "ws-01:WIN-001")
    f["evidence_refs"] = ["wazuh:WZ-27003"]                                  # check PASS
    f["source_agreement"] = "confirmed"
    assert any("source_agreement phải là 'conflict'" in e for e in verify_host(ctx, gh)[0])
    f["source_agreement"] = "conflict"
    assert not any("WZ-27003" in e for e in verify_host(ctx, gh)[0])
    # check PASS có known_issue (CIS Windows chỉ đọc GPO) được đưa ra kể cả khi không xin include_passed
    out = READ_TOOLS["get_source_results"](ctx, {"host": "ws-01", "source": "wazuh"})
    assert "passed" not in out


def test_verifier_tolerates_stringified_arrays(root, run_dir, raw_path):
    ctx = _ctx(root, run_dir, raw_path)
    from test_agent import good_host
    gh = good_host(ctx, "web-01")
    gh["findings"] = json.dumps(gh["findings"], ensure_ascii=False)
    errs, warns = verify_host(ctx, gh)
    assert errs == [] and any("chuỗi JSON" in w for w in warns)
    gh["findings"] = ["x"]
    assert any("phải là object" in e for e in verify_host(ctx, gh)[0])



def test_cis_score_adjusts_with_evidence():
    from types import SimpleNamespace as NS
    from secaudit.wazuh import cis_score
    summ = {"counts": {"passed": 8, "failed": 2}, "policies": [{"name": "CIS X v1"}],
            "passed": [{"id": "WZ-2", "title": "b"}], "failed": [{"id": "WZ-1", "title": "a"}]}
    host = NS(results=[NS(rule_id="R1", status="PASS", message="drop-in: no"),
                       NS(rule_id="R2", status="FAIL", message="registry: on"),
                       NS(rule_id="R3", status="FAIL", message="x")])
    cs = cis_score(summ, host, {"R1": "1", "R2": "2"})
    assert cs["raw"] == 80.0 and cs["adjusted"] == 80.0
    assert {(a["rule"], a["auditor"]) for a in cs["adjustments"]} == {("R1", "passed"), ("R2", "failed")}
    cs2 = cis_score(summ, NS(results=[host.results[0]]), {"R1": "1"})
    assert cs2["adjusted"] == 90.0 and cs2["adjusted_passed"] == 9



def test_enrich_cis_orders_by_risk():
    from types import SimpleNamespace as NS
    from secaudit import wazuh
    wazuh._CAT = {"p": {"1": {"rule": "CISW-001", "severity": "low", "attack": [], "level1": True},
                        "2": {"rule": "CISW-002", "severity": "critical", "attack": ["T1110"], "level1": True},
                        "3": {"rule": "CISW-003", "severity": "medium", "attack": [], "level1": False}}}
    s = {"policies": [{"policy_id": "p"}], "failed": [{"id": "WZ-1"}, {"id": "WZ-2"}], "passed": [{"id": "WZ-3"}]}
    inv = NS(scales={"exposure": {"public": 3}, "criticality": {"critical": 4}})
    wazuh.enrich_cis(s, NS(asset=NS(exposure="public", criticality="critical")), inv)
    assert s["failed"][0]["rule"] == "CISW-002" and s["failed"][0]["risk"]["band"] == "critical"
    assert s["cis"]["level1"] == {"passed": 0, "failed": 2, "score": 0.0}
    wazuh._CAT = None
