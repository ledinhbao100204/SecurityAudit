"""Kiểm thử vòng lặp agent bằng LLM giả: không cần mạng, không tốn tiền."""
import json

import pytest

from secaudit import pipeline
from secaudit.agent.llm import FakeLLM, Usage
from secaudit.agent.runner import run_agent
from secaudit.agent.tools import AgentContext, READ_TOOLS, band_of
from secaudit.agent.verifier import verify_final, verify_host
from secaudit.config import Settings, load_inventory
from secaudit.rules import load_ruleset
from secaudit.transport import ReplayTransport


@pytest.fixture(scope="module")
def ctx(root, lab_samples, tmp_path_factory):
    inv, sha = load_inventory(root / "lab" / "assets.yaml")
    rs = load_ruleset(f"{root}/rules/linux,{root}/rules/windows,{root}/rules/_retired")
    assets = pipeline.select_assets(inv, None, False)
    _, run_dir = pipeline.run(assets, ReplayTransport(lab_samples), Settings(), inv, sha, rs,
                              tmp_path_factory.mktemp("runs"), True, lambda m: None)
    return AgentContext.load(run_dir, root / "lab" / "assets.yaml", root / "lab" / "network_policy.yaml",
                             root / "rules" / "compliance.yaml")


def good_host(ctx, host):
    items = []
    for fid, f in ctx.findings.items():
        if f["host"] != host:
            continue
        r = f["res"].risk
        items.append({"finding_id": fid, "likelihood": r.likelihood, "impact": r.impact, "band": r.band,
                      "adjustment": "keep", "justification": "Giữ nguyên theo ngữ cảnh.", "explanation": "Giải thích.",
                      "attack_techniques": list(f["res"].references.attack[:1]), "affected_assets": [host],
                      "recommendation": "Khuyến nghị.", "source_agreement": "single_source",
                      "compliance": ctx.compliance_map.get(f["res"].rule_id, ["ISO27001:A.8.9"])[:2]})
    return {"host": host, "findings": items}


def good_final(ctx):
    return {"chains": [{
        "id": "C1", "name": "Web tới CSDL", "entry_point": "internet", "target": "db-01",
        "steps": [{"host": "web-01", "finding_ids": ["web-01:WEB-001"], "technique": "T1190",
                   "via_flow": "F1", "explanation": "Khai thác dịch vụ web lộ phiên bản"},
                  {"host": "db-01", "finding_ids": ["db-01:DB-001"], "technique": "T1078",
                   "via_flow": "F2", "explanation": "pg_hba trust"}],
        "likelihood": 4, "impact": 5, "band": "critical", "narrative": "…", "break_points": ["db-01:DB-001"]}],
        "top_priorities": sorted(ctx.findings, key=lambda k: -ctx.findings[k]["res"].risk.score),
        "roadmap": [{"phase": "immediate", "title": "Cắt chuỗi tấn công", "rationale": "Mức cao nhất.",
                     "actions": ["Sửa pg_hba.conf"],
                     "finding_ids": sorted(ctx.findings, key=lambda k: -ctx.findings[k]["res"].risk.score)}],
        "summary": "Tóm tắt."}


def test_read_tools_return_compact_data(ctx):
    ov = READ_TOOLS["get_overview"](ctx, {})
    assert {h["host"] for h in ov["hosts"]} == {"web-01", "golden-01", "db-01", "jump-01", "ws-01"}
    fl = READ_TOOLS["list_findings"](ctx, {"host": "db-01", "min_band": "high"})
    assert all(x["finding_id"].startswith("db-01:") for x in fl["findings"]) and fl["count"] >= 1
    assert "error" in READ_TOOLS["get_finding"](ctx, {"finding_id": "web-01:KHONG-CO"})
    a = READ_TOOLS["get_asset"](ctx, {"host": "db-01"})
    assert any(f["id"] == "F2" for f in a["flows_in"])
    lyn = READ_TOOLS["get_source_results"](ctx, {"host": "web-01", "source": "lynis"})
    assert lyn["available"] and lyn["hardening_index"] == 58
    at = READ_TOOLS["lookup_attack"](ctx, {"technique_ids": ["T1078", "T9999", "x"]})
    assert "name" in at["T1078"] and "error" in at["T9999"] and "error" in at["x"]


def test_verifier_accepts_good_and_rejects_hallucinations(ctx):
    assert verify_host(ctx, good_host(ctx, "web-01"))[0] == []
    bad = good_host(ctx, "web-01")
    bad["findings"][0]["band"] = "low" if bad["findings"][0]["band"] != "low" else "high"   # sai L×I
    bad["findings"][1]["finding_id"] = "web-01:BIA-001"                                       # phát hiện bịa
    bad["findings"][2]["affected_assets"] = ["mail-01"]                                       # máy bịa
    bad["findings"][3]["evidence_refs"] = ["lynis:NOPE-0000"]                                 # Lynis bịa
    errs, warns = verify_host(ctx, bad)
    text = " | ".join(errs)
    assert "BIA-001" in text and "mail-01" in text and "NOPE-0000" in text and "Thiếu đánh giá" in text
    # band suy ra được từ L×I: tự chuẩn hoá, chỉ cảnh báo, không bắt nộp lại
    assert "L×I" not in text and any("đã chuẩn hoá" in w for w in warns)
    assert bad["findings"][0]["band"] == band_of(bad["findings"][0]["likelihood"] * bad["findings"][0]["impact"])
    adj = good_host(ctx, "web-01")
    adj["findings"][0]["adjustment"] = "raise"
    errs, warns = verify_host(ctx, adj)
    assert errs == [] and adj["findings"][0]["adjustment"] == "keep" and warns


def test_verifier_checks_chain_against_network_policy(ctx):
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    assert verify_final(ctx, good_final(ctx), accepted)[0] == []
    fin = good_final(ctx)
    fin["chains"][0]["steps"][1]["via_flow"] = "F3"          # F3 là jump-01 -> ..., không phải web-01 -> db-01
    errs, _ = verify_final(ctx, fin, accepted)
    assert any("không cho phép" in e for e in errs)
    fin = good_final(ctx)
    fin["top_priorities"] = fin["top_priorities"][3:]
    assert any("thiếu các phát hiện mức cao" in e for e in verify_final(ctx, fin, accepted)[0])


def test_agent_loop_with_repair(ctx, tmp_path):
    hosts = sorted({f["host"] for f in ctx.findings.values()})

    def script(messages):
        n = sum(1 for m in messages if m["role"] == "assistant")
        def call(name, inp, i=0):
            return {"type": "tool_use", "id": f"t{n}_{i}", "name": name, "input": inp}
        usage = {"input_tokens": 1000, "output_tokens": 200}
        if n == 0:
            return {"content": [{"type": "text", "text": "Xem tổng quan."}, call("get_overview", {})], "usage": usage}
        if n == 1:   # nộp sai một lần để kiểm tra vòng sửa lỗi
            bad = good_host(ctx, hosts[0]); bad["findings"] = bad["findings"][1:]
            return {"content": [call("submit_host_assessment", bad)], "usage": usage}
        if n <= len(hosts) + 1:
            return {"content": [call("submit_host_assessment", good_host(ctx, hosts[n - 2]))], "usage": usage}
        return {"content": [call("submit_chains_and_summary", good_final(ctx))], "usage": usage}

    llm = FakeLLM(script=script)
    out = run_agent(ctx, llm, tmp_path / "agent", log=lambda m: None)
    assert out["status"] == "completed", out["error"]
    assert out["repairs"] == 1 and set(out["hosts"]) == set(hosts) and len(out["chains"]) == 1
    lines = (tmp_path / "agent" / "transcript.jsonl").read_text(encoding="utf-8").splitlines()
    assert any(json.loads(l)["kind"] == "tool_result" and json.loads(l)["is_error"] for l in lines)
    # lỗi kiểm chứng phải được gửi lại cho LLM dưới dạng tool_result is_error
    second = llm.calls[2][-1]["content"][0]
    assert second["is_error"] and "Thiếu đánh giá" in second["content"]


def test_usage_cost():
    u = Usage()
    u.add({"input_tokens": 50_000, "output_tokens": 10_000, "cache_read_input_tokens": 40_000})
    assert u.cost("claude-haiku-5-5") == round((50_000 * 0.10 + 10_000 * 0.50 + 40_000 * 0.01) / 1e6, 4)
    u.add({"input_tokens": 20_000, "output_tokens": 1_000, "cache_read_input_tokens": 90_000})   # > 100K: bậc cao
    assert u.cost("claude-haiku-5-5") == round((50_000 * 0.10 + 10_000 * 0.50 + 40_000 * 0.01
                                                 + 20_000 * 0.50 + 1_000 * 2.50 + 90_000 * 0.05) / 1e6, 4)
    assert u.max_prompt == 110_000 and u.cost("khong-ro") is None
    assert Usage().cost("claude-sonnet-5-5") == 0.0
    assert band_of(15) == "critical" and band_of(9) == "medium"


def test_compliance_and_roadmap_checked(ctx):
    gf = READ_TOOLS["get_finding"](ctx, {"finding_id": "db-01:DB-001"})
    assert {"ISO27001:A.8.5", "PCIDSS:8.3.1"} <= {c["id"] for c in gf["compliance_suggested"]}
    assert READ_TOOLS["get_compliance_catalog"](ctx, {})["available"]
    bad = good_host(ctx, "db-01")
    bad["findings"][0]["compliance"] = []
    bad["findings"][1]["compliance"] = ["PCIDSS:99.9"]                       # điều khoản bịa
    text = " | ".join(verify_host(ctx, bad)[0])
    assert "thiếu liên kết tuân thủ" in text and "PCIDSS:99.9" in text
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    fin = good_final(ctx)
    fin["roadmap"][0]["finding_ids"] = fin["roadmap"][0]["finding_ids"][3:]
    fin["roadmap"].append({"phase": "someday", "title": "x", "finding_ids": ["db-01:KHONG-CO"], "actions": [],
                           "rationale": "x"})
    text = " | ".join(verify_final(ctx, fin, accepted)[0])
    assert "roadmap thiếu" in text and "someday" in text and "KHONG-CO" in text and "thiếu actions" in text
    fin = good_final(ctx)
    fin["summary"] = ", ".join(fin["top_priorities"][:8])
    assert any("đoạn văn" in e for e in verify_final(ctx, fin, accepted)[0])


def test_verifier_survives_malformed_shapes(ctx):
    """Haiku nộp roadmap là chuỗi JSON hỏng (thiếu dấu phẩy) -> bộ kiểm chứng
    từng sập vì AttributeError. Bộ kiểm chứng phải trả lỗi để agent nộp lại, không được ném ngoại lệ."""
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    fin = good_final(ctx)
    fin["roadmap"] = json.dumps(fin["roadmap"], ensure_ascii=True).replace('"immediate", ', '"immediate" ', 1)
    errs, _ = verify_final(ctx, fin, accepted)
    assert any(e.startswith("roadmap: phải là mảng") and "không phải JSON hợp lệ" in e for e in errs)
    fin = good_final(ctx)                                     # chuỗi JSON hợp lệ: tự giải mã, vẫn chấp nhận
    fin["roadmap"] = json.dumps(fin["roadmap"])
    fin["event_assessment"] = None
    errs, warns = verify_final(ctx, fin, accepted)
    assert errs == [] and any("roadmap được gửi dưới dạng chuỗi JSON" in w for w in warns)
    fin = good_final(ctx)
    fin["roadmap"] = ["immediate: sửa trust"] + fin["roadmap"]
    fin["chains"][0]["steps"] = "web-01 -> db-01"
    fin["top_priorities"] = {"x": 1}
    errs, _ = verify_final(ctx, fin, accepted)
    assert any("roadmap[0]" in e for e in errs) and any("top_priorities: phải là mảng" in e for e in errs)
    fin = good_final(ctx)
    fin["chains"][0]["steps"] = "web-01 -> db-01"
    assert any("steps phải là mảng" in e for e in verify_final(ctx, fin, accepted)[0])
    bad = good_host(ctx, "web-01")
    bad["findings"] = "[{không phải json"
    errs, _ = verify_host(ctx, bad)
    assert len(errs) == 1 and errs[0].startswith("findings: phải là mảng")


def test_runner_safe_verify_turns_crash_into_repair():
    from secaudit.agent.runner import _safe_verify

    def boom(*_):
        raise AttributeError("'str' object has no attribute 'get'")
    errs, warns = _safe_verify(boom, None, {})
    assert len(errs) == 1 and "AttributeError" in errs[0] and warns == []


def test_rolling_cache_and_compaction(ctx, tmp_path):
    from secaudit.agent.llm import with_rolling_cache
    msgs = [{"role": "user", "content": "a"}, {"role": "assistant", "content": [{"type": "text", "text": "b"}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "x", "content": "c"}]}]
    out = with_rolling_cache(msgs)
    assert out[-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in msgs[-1]["content"][-1]                 # không sửa lịch sử gốc

    # lịch sử hội thoại chỉ được nối thêm, không sửa phần cũ (chữ ký khối thinking và cache phụ thuộc
    # vào tiền tố không đổi), kể cả khi bộ kiểm chứng chuẩn hoá band/adjustment
    hosts = sorted({f["host"] for f in ctx.findings.values()})
    seen = []

    def script(messages):
        seen.append(json.dumps(messages, ensure_ascii=False, sort_keys=True))
        n = sum(1 for m in messages if m["role"] == "assistant")
        def call(name, inp):
            return {"type": "tool_use", "id": f"t{n}", "name": name, "input": inp}
        thinking = {"type": "thinking", "thinking": "…", "signature": f"sig{n}"}
        if n == 0:
            bad = good_host(ctx, hosts[0]); bad["findings"] = bad["findings"][1:]
            return {"content": [thinking, call("submit_host_assessment", bad)]}
        if n <= len(hosts):
            gh = good_host(ctx, hosts[n - 1])
            gh["findings"][0]["band"] = "low" if gh["findings"][0]["band"] != "low" else "high"   # sẽ được chuẩn hoá
            return {"content": [thinking, call("submit_host_assessment", gh)]}
        return {"content": [thinking, call("submit_chains_and_summary", good_final(ctx))]}
    out = run_agent(ctx, FakeLLM(script=script), tmp_path / "c", log=lambda m: None)
    assert out["status"] == "completed", out["error"]
    for prev, cur in zip(seen, seen[1:]):
        p, c = json.loads(prev), json.loads(cur)
        assert c[:len(p)] == p                                                  # chỉ nối thêm
    # bản lưu là bản đã chuẩn hoá, còn lịch sử giữ nguyên input gốc
    f0 = out["hosts"][hosts[0]]["findings"][0]
    assert f0["band"] == band_of(f0["likelihood"] * f0["impact"])


def test_truncated_response_is_retried(ctx, tmp_path):
    class Big(FakeLLM):
        max_tokens = 1000
    calls = []

    def script(messages):
        calls.append(1)
        if len(calls) == 1:
            return {"content": [{"type": "tool_use", "id": "a", "name": "submit_host_assessment",
                                 "input": {"host": "web-01"}}], "stop_reason": "max_tokens"}
        return {"content": [{"type": "tool_use", "id": "b", "name": "get_overview", "input": {}}]}
    llm = Big(script=script)
    out = run_agent(ctx, llm, tmp_path / "t", max_steps=1, log=lambda m: None)
    assert llm.max_tokens == 2000 and len(calls) == 2 and out["repairs"] == 0


def test_evaluate_and_render(ctx, tmp_path, root):
    from secaudit.agent.evaluate import evaluate_agent
    from secaudit.agent.report import render_agent_html
    hosts = sorted({f["host"] for f in ctx.findings.values()})
    seq = [{"content": [{"type": "tool_use", "id": "a", "name": "get_overview", "input": {}}]}]
    seq += [{"content": [{"type": "tool_use", "id": f"h{i}", "name": "submit_host_assessment",
                          "input": good_host(ctx, h)}]} for i, h in enumerate(hosts)]
    seq += [{"content": [{"type": "tool_use", "id": "f", "name": "submit_chains_and_summary", "input": good_final(ctx)}]}]
    it = iter(seq)
    out = run_agent(ctx, FakeLLM(script=lambda m: next(it)), tmp_path / "ag", log=lambda m: None)
    ev = evaluate_agent(out, root / "lab" / "ground_truth.csv", root / "lab" / "expected_chains.yaml")
    assert ev["assessed_ground_truth"] == 1.0 and ev["chains_expected"] == 2
    assert next(c for c in ev["chains"] if c["id"] == "CH-01")["match"] > 0
    html = render_agent_html(out, ctx, tmp_path / "ag" / "transcript.jsonl", ev)
    assert "Chuỗi tấn công xuyên máy" in html and "db-01:DB-001" in html and "Kendall" in html
    assert out["roadmap"] and "Ngay (24-72 giờ)" in html and "ISO27001:A.8.5" in html


def test_llm_thinking_and_effort_params():
    from secaudit.agent.llm import AnthropicLLM, LLMError
    sent = []

    def fake_post(body):
        sent.append(body)
        if len(sent) == 1 and "thinking" in body and body["model"] == "claude-x":
            raise LLMError('Anthropic API lỗi 400: {"message":"thinking type not supported"}')
        return {"content": [], "usage": {}}
    h = AnthropicLLM("claude-haiku-5-5", api_key="k", effort="medium", thinking="off")
    h._post = fake_post
    h.complete("s", [], [{"role": "user", "content": "x"}])
    assert sent[-1]["thinking"] == {"type": "disabled"} and sent[-1]["output_config"] == {"effort": "medium"}
    assert AnthropicLLM("claude-sonnet-5-5", api_key="k", thinking="off").thinking_param() == {"type": "between_tools"}
    assert AnthropicLLM("claude-opus-5-5", api_key="k", thinking="off").thinking_param() is None
    assert AnthropicLLM("claude-opus-5-5", api_key="k").thinking_param()["type"] == "adaptive"
    sent.clear()
    x = AnthropicLLM("claude-x", api_key="k", effort="low")             # API từ chối -> bỏ tham số, thử lại
    x._post = fake_post
    x.complete("s", [], [{"role": "user", "content": "x"}])
    assert len(sent) == 2 and "thinking" not in sent[1] and "output_config" not in sent[1] and x.notes


def test_clean_text_fields_fixes_escaped_summary():
    from secaudit.agent.verifier import clean_text_fields
    p = {"summary": "L\\u1ea7n audit \\u0111\\u00e1nh gi\\u00e1 4 m\\u00e1y.\\\"}]", "x": ["ok"]}
    w = clean_text_fields(p)
    assert p["summary"] == "Lần audit đánh giá 4 máy." and w
    q = {"summary": "Bình thường, không sửa."}
    assert clean_text_fields(q) == [] and q["summary"] == "Bình thường, không sửa."


def test_full_report_merges_tiers(ctx, tmp_path):
    from secaudit.agent.fullreport import full_report_data, render_full_html
    hosts = sorted({f["host"] for f in ctx.findings.values()})
    gh = {h: good_host(ctx, h) for h in hosts}
    it0 = gh["db-01"]["findings"][0]
    it0.update(likelihood=5, impact=5, band="critical", adjustment="raise")
    seq = [{"content": [{"type": "tool_use", "id": f"h{i}", "name": "submit_host_assessment", "input": gh[h]}]}
           for i, h in enumerate(hosts)]
    seq += [{"content": [{"type": "tool_use", "id": "f", "name": "submit_chains_and_summary", "input": good_final(ctx)}]}]
    it = iter(seq)
    out = run_agent(ctx, FakeLLM(script=lambda m: next(it)), tmp_path / "ag", log=lambda m: None)
    d = full_report_data(ctx.result, out, ctx)
    assert d["adjust"]["raise"] == 1 and d["hosts"][0]["h"].asset.id == "db-01"      # máy rủi ro cao nhất lên đầu
    assert sum(c["total"] for c in d["compare"]) == 2 * len(ctx.findings)
    html = render_full_html(ctx.result, out, ctx, tmp_path / "ag" / "transcript.jsonl")
    fid = it0["finding_id"]
    assert f'id="f-{fid.replace(":", "-")}"' in html and "Cách khắc phục" in html and "Sau phân tích của AI agent" in html
    assert "Điểm tuân thủ" in html and "Chuỗi tấn công do AI agent dựng" in html and "ISO27001" in html


def test_chain_match_counts_entry_point_host(root, tmp_path):
    from secaudit.agent.evaluate import evaluate_agent
    a = {"hosts": {}, "top_priorities": [], "chains": [{
        "entry_point": "ws-01", "steps": [
            {"host": "jump-01", "finding_ids": ["jump-01:ACC-001", "jump-01:PRIV-001"]},
            {"host": "web-01", "finding_ids": ["web-01:SSH-001", "web-01:SSH-002"]}]}]}
    ev = evaluate_agent(a, root / "lab" / "ground_truth.csv", root / "lab" / "scenarios" / "b" / "expected_chains.yaml")
    assert next(c for c in ev["chains"] if c["id"] == "CHB-02")["match"] == 1.0


def test_api_url_configurable(monkeypatch, tmp_path):
    """Địa chỉ API: mặc định Anthropic; biến ANTHROPIC_BASE_URL ưu tiên hơn file api_base; bắt buộc https."""
    import pytest
    from secaudit.agent.llm import API_URL, LLMError, api_url
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    assert api_url() == API_URL
    (tmp_path / ".config" / "secaudit").mkdir(parents=True)
    (tmp_path / ".config" / "secaudit" / "api_base").write_text("https://gw.example.com/\n")
    assert api_url() == "https://gw.example.com/v1/messages"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://env.example.com/v1")
    assert api_url() == "https://env.example.com/v1/messages"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://insecure.example.com")
    with pytest.raises(LLMError):
        api_url()


def test_strategy_noverify_records_but_accepts(ctx, tmp_path):
    """react_noverify: lỗi verifier được ghi lại nhưng không bắt sửa (thí nghiệm so sánh cách suy luận)."""
    hosts = sorted({f["host"] for f in ctx.findings.values()})

    def script(messages):
        n = sum(1 for m in messages if m["role"] == "assistant")
        call = lambda name, inp: {"type": "tool_use", "id": f"t{n}", "name": name, "input": inp}
        if n == 0:
            bad = good_host(ctx, hosts[0]); bad["findings"] = bad["findings"][1:]      # thiếu một phát hiện
            return {"content": [call("submit_host_assessment", bad)], "usage": {}}
        if n < len(hosts):
            return {"content": [call("submit_host_assessment", good_host(ctx, hosts[n]))], "usage": {}}
        return {"content": [call("submit_chains_and_summary", good_final(ctx))], "usage": {}}

    out = run_agent(ctx, FakeLLM(script=script), tmp_path / "nv", log=lambda m: None, strategy="react_noverify")
    assert out["status"] == "completed" and out["repairs"] == 0 and out["strategy"] == "react_noverify"
    assert out["verifier_errors_ignored"]["count"] >= 1
    assert out["verifier_errors_ignored"]["items"][0]["host"] == hosts[0]


def test_strategy_single_shot(ctx, tmp_path):
    """single_shot: một lần gọi, chỉ có tool nộp, dữ liệu nằm sẵn trong prompt; verifier đếm lỗi nhưng không sửa."""
    hosts = sorted(ctx.hosts_needing_assessment())
    seen = {}

    class Once(FakeLLM):
        def complete(self, system, tools, messages):
            seen["tools"] = [t["name"] for t in tools]
            seen["prompt"] = messages[0]["content"]
            return super().complete(system, tools, messages)

    def script(messages):
        calls = [{"type": "tool_use", "id": f"h{i}", "name": "submit_host_assessment", "input": good_host(ctx, h)}
                 for i, h in enumerate(hosts)]
        calls.append({"type": "tool_use", "id": "f", "name": "submit_chains_and_summary", "input": good_final(ctx)})
        return {"content": calls, "usage": {"input_tokens": 10, "output_tokens": 10}}

    out = run_agent(ctx, Once(script=script), tmp_path / "ss", log=lambda m: None, strategy="single_shot")
    assert out["status"] == "completed" and out["steps"] == 1 and out["strategy"] == "single_shot"
    assert set(out["hosts"]) == set(hosts) and out["verifier_errors_ignored"]["count"] == 0
    assert seen["tools"] == ["submit_host_assessment", "submit_chains_and_summary"]
    assert all(h in seen["prompt"] for h in hosts) and "network_policy" in seen["prompt"]


def test_verifier_flags_service_port_outside_flow(ctx):
    """Sau thử nghiệm mù 06/12: agent ghi "SSH vào golden-01 qua F1" dù F1 chỉ mở 80/443."""
    accepted = {h: good_host(ctx, h) for h in {f["host"] for f in ctx.findings.values()}}
    fin = good_final(ctx)
    fin["chains"][0]["steps"][0]["finding_ids"] = ["web-01:SSH-001"]
    errs = verify_final(ctx, fin, accepted)[0]
    assert any("F1 chỉ cho phép cổng [80, 443]" in e and "web-01:SSH-001" in e for e in errs)
