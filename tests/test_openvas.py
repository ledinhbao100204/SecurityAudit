"""Nhập báo cáo OpenVAS (dữ liệu thật của lab, đã rút gọn) và dùng trong agent."""
import json
import shutil

import pytest

from secaudit import openvas, pipeline
from secaudit.agent.tools import READ_TOOLS, AgentContext
from secaudit.agent.verifier import verify_final, verify_host
from secaudit.cli import main
from secaudit.config import Settings, load_inventory
from secaudit.models import RunResult
from secaudit.rules import load_ruleset
from secaudit.transport import ReplayTransport


@pytest.fixture()
def xml(root):
    return root / "tests" / "data" / "openvas_lab.xml"


@pytest.fixture()
def run_dir(root, lab_samples_no_win, tmp_path):
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    _, rd = pipeline.run(pipeline.select_assets(inv, None, False), ReplayTransport(lab_samples_no_win), Settings(),
                         inv, sha, rs, tmp_path / "runs", True, lambda m: None)
    return rd


def test_parse_filters_and_ids(xml):
    d = openvas.parse_report(xml)
    assert d["skipped"] == {"low_qod": 1, "log": 1}
    db = d["hosts"]["10.10.10.31"]
    assert db["hostname"] == "db-01" and db["auth"] == {"ssh": "success"}
    assert d["hosts"]["10.10.10.22"]["auth"] == {"ssh": "failure"}           # golden-01 tắt đăng nhập mật khẩu
    assert d["hosts"]["10.10.10.51"]["auth"]["smb"] == "success"
    trust = next(x for x in db["results"] if "Trust Authentication" in x["name"])
    assert trust["id"] == "OV-1.0.145872" and trust["severity"] == 10.0 and trust["qod"] == 99
    usn = d["hosts"]["10.10.10.21"]["results"][0]
    assert usn["port"] == "package" and "CVE-2026-28387" in usn["cves"]      # CVE lấy từ phần insight
    assert openvas.parse_report(xml, min_qod=0, include_log=True)["skipped"] == {"low_qod": 0, "log": 0}


def test_anonymous_export_rejected(xml, tmp_path):
    p = tmp_path / "anon.xml"
    txt = xml.read_text(encoding="utf-8")
    for i, ip in enumerate(["10.10.10.21", "10.10.10.22", "10.10.10.31", "10.10.10.41", "10.10.10.51"], 1):
        txt = txt.replace(ip, f"127.0.0.{i}")
    p.write_text(txt, encoding="utf-8")
    with pytest.raises(openvas.OpenVASError, match="Anonymous"):
        openvas.parse_report(p)


def test_cli_import_attaches_and_survives_reassess(root, run_dir, xml, capsys):
    args = ["-i", str(root / "lab" / "assets.yaml"), "-r", f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired"]
    assert main(args + ["import-openvas", str(xml), str(run_dir)]) == 0
    out = capsys.readouterr().out
    assert "ws-01" in out and "Đã gắn vào" in out
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    hosts = {h.asset.id: h for h in res.hosts}
    assert hosts["ws-01"].sources["openvas"]["counts"]["medium"] == 2
    assert hosts["golden-01"].sources["openvas"]["authenticated"] is False
    html = (run_dir / "report.html").read_text(encoding="utf-8")
    assert "OpenVAS / Greenbone" in html and "OV-1.0.145872" in html
    # đánh giá lại bằng bộ rule hiện tại không được làm mất dữ liệu OpenVAS
    assert main(args + ["assess", str(run_dir)]) == 0
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    assert all("openvas" in h.sources for h in res.hosts)


def test_agent_uses_openvas(root, run_dir, xml):
    data = openvas.parse_report(xml)
    inv, _ = load_inventory(root / "lab" / "assets.yaml")
    res = RunResult.model_validate_json((run_dir / "results.json").read_text(encoding="utf-8"))
    openvas.attach(res, data, inv)
    openvas.save(data, run_dir)
    (run_dir / "results.json").write_text(res.model_dump_json(), encoding="utf-8")
    ctx = AgentContext.load(run_dir, root / "lab" / "assets.yaml", root / "lab" / "network_policy.yaml",
                            root / "rules" / "compliance.yaml")

    ov = READ_TOOLS["get_overview"](ctx, {})
    ws = next(h for h in ov["hosts"] if h["host"] == "ws-01")
    assert ws["collection"] == "failed" and ws["openvas"]["counts"]["medium"] == 2 and "note" in ws
    sr = READ_TOOLS["get_source_results"](ctx, {"host": "db-01", "source": "openvas"})
    assert any(x["id"] == "OV-1.0.145872" for x in sr["results"])
    full = READ_TOOLS["get_source_results"](ctx, {"host": "web-01", "source": "openvas",
                                                  "item_id": "OV-1.1.12.2026.8155.1"})
    assert "insight" in full and len(full["cves"]) >= 5
    assert "ws-01" in ctx.hosts_needing_assessment()

    # máy Windows: phải xét mọi kết quả OpenVAS từ Medium, mã phải có thật
    errs, _ = verify_host(ctx, {"host": "ws-01", "findings": [], "other_source_issues": [
        {"source": "openvas", "test_id": "OV-1.0.117274", "assessment": "TLS cũ trên RDP", "relevance": "medium"},
        {"source": "openvas", "test_id": "OV-9.9.9", "assessment": "bịa", "relevance": "low"}]})
    text = " | ".join(errs)
    assert "OV-9.9.9" in text and "OV-1.0.10736" in text
    ok = [{"source": "openvas", "test_id": i, "assessment": "x", "relevance": "low"}
          for i in ctx.must_cover_external("ws-01")]
    assert verify_host(ctx, {"host": "ws-01", "findings": [], "other_source_issues": ok})[0] == []

    # evidence_refs tới OpenVAS được kiểm chứng
    from test_agent import good_final, good_host
    gh = good_host(ctx, "db-01")
    gh["findings"][0]["evidence_refs"] = ["openvas:OV-1.0.145872"]
    assert verify_host(ctx, gh)[0] == []
    gh["findings"][0]["evidence_refs"] = ["openvas:OV-0.0.0"]
    assert any("OV-0.0.0" in e for e in verify_host(ctx, gh)[0])

    # chuỗi tấn công dùng được kết quả OpenVAS của ws-01 qua luồng F7 (ws-01 -> jump-01)
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    accepted["ws-01"] = {"host": "ws-01", "findings": [], "other_source_issues": ok}
    fin = good_final(ctx)
    fin["chains"].append({"id": "C2", "name": "Máy trạm tới bastion", "entry_point": "ws-01", "target": "jump-01",
                          "steps": [{"host": "ws-01", "finding_ids": ["ws-01:OV-1.0.117274"], "technique": "T1021.001",
                                     "explanation": "RDP"},
                                    {"host": "jump-01", "finding_ids": [], "technique": "T1021.004", "via_flow": "F7",
                                     "explanation": "SSH tới bastion"}],
                          "likelihood": 3, "impact": 4, "band": "high", "narrative": "…",
                          "break_points": ["ws-01:OV-1.0.117274"]})
    assert verify_final(ctx, fin, accepted)[0] == []
    fin["chains"][1]["steps"][1]["via_flow"] = "F6"                    # F6 là ws-01 -> web-01
    assert any("không cho phép" in e for e in verify_final(ctx, fin, accepted)[0])
