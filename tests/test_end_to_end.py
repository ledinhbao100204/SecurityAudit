"""Chạy trọn chu trình trên dữ liệu lab và đối chiếu với ground truth."""
import os
import socket
import subprocess
import threading

import pytest

from secaudit import pipeline
from secaudit.config import Settings, load_inventory
from secaudit.evaluate import evaluate
from secaudit.report import render_csv, render_html
from secaudit.rules import load_ruleset
from secaudit.scanner import scan_tcp
from secaudit.transport import ReplayTransport, packaged_helper


@pytest.fixture(scope="module")
def lab_run(root, lab_samples, tmp_path_factory):
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    assets = pipeline.select_assets(inv, None, False)
    result, run_dir = pipeline.run(assets, ReplayTransport(lab_samples), Settings(), inv, sha, rs,
                                   tmp_path_factory.mktemp("runs"), True, lambda m: None)
    return result, run_dir


def test_scope_excludes_auditor_and_optional(lab_run):
    result, _ = lab_run
    assert {h.asset.id for h in result.hosts} == {"web-01", "golden-01", "db-01", "jump-01", "ws-01"}
    ws = next(h for h in result.hosts if h.asset.id == "ws-01")
    assert ws.collection.status == "ok"                               # Windows: collect.ps1
    assert {r.rule_id for r in ws.findings} >= {"WIN-001", "WIN-003", "WIN-004", "WIN-005"}


def test_ground_truth_perfect_detection(lab_run, root):
    result, _ = lab_run
    ev = evaluate(result, root / "lab" / "ground_truth.csv", root / "lab" / "expected_chains.yaml")
    d = ev["detection"]
    assert d["FN"] == 0 and d["FP"] == 0 and d["MISS"] == 0
    assert d["precision"] == 1.0 and d["recall"] == 1.0
    assert d["golden_false_positives"] == []
    assert ev["priority"]["kendall_tau"] is not None


def test_golden_is_fully_compliant(lab_run):
    result, _ = lab_run
    golden = next(h for h in result.hosts if h.asset.id == "golden-01")
    assert golden.score.compliance == 100.0 and golden.score.coverage == 100.0


def test_db_trust_is_top_risk(lab_run):
    result, _ = lab_run
    from secaudit.scoring import sort_findings
    host, top = sort_findings([(h, r) for h in result.hosts for r in h.findings])[0]
    assert (host.asset.id, top.rule_id, top.risk.band) == ("db-01", "DB-001", "critical")


def test_telnet_blocked_externally_but_still_flagged(lab_run):
    result, _ = lab_run
    db = {r.rule_id: r for r in next(h for h in result.hosts if h.asset.id == "db-01").results}
    assert db["SVC-001"].status == "FAIL"      # thấy từ bên trong (ss + dpkg)
    assert db["NET-002"].status == "PASS"      # bên ngoài không thấy vì ufw chặn


def test_reports_render(lab_run):
    result, run_dir = lab_run
    html = render_html(result)
    assert "DB-001" in html and "Lộ trình ưu tiên và cách khắc phục" in html and "Ma trận nhóm kiểm tra" in html \
        and "Ngữ cảnh tài sản" in html and "<script" not in html
    csv_text = render_csv(result)
    assert csv_text.count("\n") == 1 + sum(len(h.results) for h in result.hosts)
    assert (run_dir / "results.json").exists() and (run_dir / "facts" / "db-01.json").exists()


def test_reassess_is_deterministic(lab_run, root):
    result, run_dir = lab_run
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    again = pipeline.assess([h.asset for h in result.hosts], run_dir, Settings(), inv, sha, rs,
                            result.run_id, result.started_at)
    key = lambda r: [(h.asset.id, c.rule_id, c.status, c.risk.score if c.risk else None)
                     for h in r.hosts for c in h.results]
    assert key(again) == key(result)


def test_helper_syntax_and_minimization():
    helper = packaged_helper()
    subprocess.run(["bash", "-n", str(helper)], check=True)
    if os.geteuid() != 0:
        pytest.skip("cần root để chạy helper đầy đủ")
    out = subprocess.run(["bash", str(helper)], capture_output=True, text=True, timeout=120).stdout
    assert out.rstrip().endswith("@@SECAUDIT-DONE@@")
    import re
    assert not re.search(r"\$(y|6|5|1|2[aby]|gy)\$", out), "helper không được xuất hash mật khẩu"


def test_scanner_finds_listening_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: srv.accept(), daemon=True).start()
    try:
        assert scan_tcp("127.0.0.1", [port, 1], timeout=0.5) == [port]
    finally:
        srv.close()


def test_lynis_source_in_results_and_report(lab_run):
    result, _ = lab_run
    hosts = {h.asset.id: h for h in result.hosts}
    lyn = hosts["web-01"].sources["lynis"]
    assert lyn["present"] and lyn["hardening_index"] == 58 and len(lyn["warnings"]) == 2
    # dữ liệu mẫu ghi bằng helper 1.2.0; từ 1.3.0 lỗi duy nhất được phép là cảnh báo phiên bản helper cũ
    assert all(h.collection.status == "ok" or all("Phiên bản helper" in e for e in h.collection.errors)
               for h in result.hosts if h.asset.os_family == "linux")
    html = render_html(result)
    assert "Lynis: chỉ số gia cố" in html and "FIRE-4590" in html and "giờ VN" in html
