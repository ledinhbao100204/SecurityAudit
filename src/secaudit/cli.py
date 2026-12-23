"""Giao diện dòng lệnh.

    secaudit run                       thu thập qua SSH + đánh giá + báo cáo
    secaudit run --replay samples/lab  chạy trên dữ liệu đã lưu (demo, không cần VM)
    secaudit run --local --as web-01   tự kiểm tra máy đang đứng
    secaudit assess runs/<id>          đánh giá lại dữ liệu cũ bằng bộ rule hiện tại
    secaudit report runs/<id>          sinh lại báo cáo
    secaudit evaluate runs/<id>        đối chiếu với ground truth của lab
    secaudit rules list|lint|show ID   quản lý bộ rule
    secaudit agent [runs/<id>]         AI agent phân tích theo ngữ cảnh + chuỗi tấn công (cần API key)
    secaudit schema                    JSON Schema của results.json (hợp đồng cho AI agent)
    secaudit helper-path               đường dẫn script helper để cài lên máy đích
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

from . import __version__, pipeline
from .config import load_inventory, load_settings
from .evaluate import evaluate, to_markdown, write_evaluation
from .models import Asset, Inventory, RunResult
from .report import BAND_LABELS, write_reports
from .rules import RuleLoadError, load_ruleset
from .transport import LocalTransport, ReplayTransport, SSHTransport, packaged_helper


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _print_summary(result: RunResult, paths: dict[str, Path]) -> None:
    print()
    print(f"{'Máy':<12} {'Điểm':>6} {'Phủ':>5} {'Đạt':>4} {'K.đạt':>6} {'Lỗi':>4}   Rủi ro (NT/C/TB/T)   Thu thập")
    print("-" * 82)
    for h in result.hosts:
        if h.score:
            s = h.score
            comp = f"{s.compliance:.1f}" if s.compliance is not None else "—"
            b = s.band_counts
            print(f"{h.asset.id:<12} {comp:>6} {s.coverage:>4.0f}% {s.status_counts['PASS']:>4} "
                  f"{s.status_counts['FAIL']:>6} {s.status_counts['ERROR']:>4}   "
                  f"{b['critical']:>2} / {b['high']:>2} / {b['medium']:>2} / {b['low']:>2}      {h.collection.status}")
        else:
            print(f"{h.asset.id:<12} {'—':>6} {'—':>5}   {h.collection.status}: "
                  f"{(h.collection.errors or [''])[0][:60]}")
    print("-" * 82)
    sm = result.summary
    comp = f"{sm.compliance:.1f}/100" if sm.compliance is not None else "—"
    bands = ", ".join(f"{sm.band_counts[k]} {BAND_LABELS[k].lower()}" for k in ("critical", "high", "medium", "low"))
    print(f"Luật bổ sung ngoài CIS (26 luật): {comp}  ·  {sm.findings_total} phát hiện ({bands})")
    cis_rows = [(h.asset.id, h.sources["wazuh"]["cis"]) for h in result.hosts
                if isinstance(h.sources.get("wazuh"), dict) and h.sources["wazuh"].get("cis")]
    if cis_rows:
        print("Điểm tuân thủ CIS (chuẩn chính thức, Wazuh SCA). Có trọng số = cùng thang 1/2/4/8 với luật bổ sung:")
        print(f"  {'Máy':<12} {'Wazuh':>7} {'Hiệu chỉnh':>15} {'Trọng số':>9} {'L1':>7} {'L1 trọng số':>12}   lỗi theo rủi ro NT/C/TB/T")
        for hid, cs in cis_rows:
            l1 = (cs.get('level1') or {}).get('score'); fb = cs.get('failed_by_band') or {}; wt = cs.get('weighted') or {}
            adj = f"{cs.get('adjusted')}% ({len(cs.get('adjustments') or [])} mục)"
            print(f"  {hid:<12} {cs.get('raw')!s:>6}% {adj:>15} {wt.get('score')!s:>8}% {l1!s:>6}% {wt.get('level1')!s:>11}%   "
                  f"{fb.get('critical',0)}/{fb.get('high',0)}/{fb.get('medium',0)}/{fb.get('low',0)}")
        print("  (L1, trọng số và xếp hạng dùng kết quả đã hiệu chỉnh bằng bằng chứng của bộ thu thập)")
        for h in result.hosts:
            wz = h.sources.get("wazuh") if isinstance(h.sources.get("wazuh"), dict) else None
            if wz and (wz.get("scan_age_hours") or 0) > 12:
                print(f"  CHÚ Ý: kết quả Wazuh SCA của {h.asset.id} quét lúc {wz.get('scan_end')}, cũ {wz['scan_age_hours']} giờ "
                      f"so với lần thu thập (khởi động lại wazuh-agent để quét lại)")
    bl_rows = [(h.asset.id, h.sources["baseline"]) for h in result.hosts if isinstance(h.sources.get("baseline"), dict)]
    if bl_rows:
        ref = bl_rows[0][1].get("reference")
        print(f"So với máy chuẩn {ref} (đã hardening = 100 điểm; trọng số 1/2/4/8):")
        print(f"  {'Máy':<12} {'Điểm':>6} {'CIS':>7} {'Luật':>7} {'Lệch':>5}   lệch nặng nhất")
        for hid, b in bl_rows:
            top = ", ".join(f"{g.get('cis') or g['id']}" for g in b.get("gaps", [])[:4])
            print(f"  {hid:<12} {b.get('score')!s:>6} {b.get('cis_score')!s:>7} {b.get('rules_score')!s:>7} {b.get('gap_count'):>5}   {top}")
    for k, p in paths.items():
        print(f"  {k:<5} {p}")


def cmd_baseline(args) -> int:
    from . import baseline as _bl
    run_dir = Path(args.run_dir)
    result = _load_run(run_dir)
    try:
        base = _bl.build(result, args.host)
    except KeyError as e:
        print(f"LỖI: {e}")
        return 2
    p = _bl.save(base)
    print(f"Đã lưu chuẩn {args.host} từ {result.run_id}: {len(base['rules_passed'])} luật đạt, "
          f"{len(base['cis_passed'])} check CIS đạt ({base['cis_policy']}) -> {p}")
    return 0


def _load_common(args):
    settings = load_settings(Path(args.config))
    inv, inv_sha = load_inventory(Path(args.inventory))
    try:
        ruleset = load_ruleset(args.rules)
    except RuleLoadError as e:
        _log(f"Bộ rule không hợp lệ:\n{e}")
        sys.exit(2)
    return settings, inv, inv_sha, ruleset


def cmd_run(args) -> int:
    settings, inv, inv_sha, ruleset = _load_common(args)
    if args.accept_new_hostkeys:
        settings.ssh.strict_host_key_checking = "accept-new"
    if args.local:
        if args.as_asset:
            assets = [inv.get(args.as_asset)]
        else:
            name = socket.gethostname()
            assets = [Asset(id=name, role="unknown", exposure="internal", criticality="medium")]
            inv = Inventory(assets=inv.assets + assets, scales=inv.scales)
        transport = LocalTransport()
        do_scan = False
    else:
        hosts = [h.strip() for h in args.hosts.split(",")] if args.hosts else None
        assets = pipeline.select_assets(inv, hosts, args.include_optional)
        transport = ReplayTransport(Path(args.replay)) if args.replay else SSHTransport(settings.ssh)
        do_scan = settings.scan.enabled and not args.no_scan
    if not assets:
        _log("Không có máy nào trong phạm vi.")
        return 2
    result, run_dir = pipeline.run(assets, transport, settings, inv, inv_sha, ruleset,
                                   Path(args.runs_dir or settings.runs_dir), do_scan, _log)
    paths = write_reports(result, run_dir)
    # Luồng chính (06/12/2026): lấy luôn kết quả Wazuh SCA (CIS) và gắn nhãn theo danh mục 703 luật
    if settings.bot.wazuh_api and not (args.no_wazuh or args.local or args.replay):
        import argparse as _ap
        rc = cmd_import_wazuh(_ap.Namespace(config=args.config, inventory=args.inventory, run_dir=str(run_dir),
                                            from_file=None, api=settings.bot.wazuh_api, user=settings.bot.wazuh_user,
                                            password_file=settings.bot.wazuh_password_file, verify_tls=False))
        if rc == 0:
            result = _load_run(run_dir)
        else:
            _log("CHÚ Ý: không lấy được Wazuh SCA; kết quả chỉ gồm luật bổ sung ngoài CIS (chạy lại: secaudit import-wazuh)")
    if "baseline" not in next(iter(h.sources for h in result.hosts), {}):
        from . import baseline as _bl
        if _bl.attach(result):
            (run_dir / "results.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
            paths = write_reports(result, run_dir)
    if args.ground_truth:
        ev = evaluate(result, Path(args.ground_truth), Path(args.chains) if args.chains else None)
        j, m = write_evaluation(ev, run_dir)
        paths["eval"] = m
    _print_summary(result, paths)
    failed = [h for h in result.hosts if h.collection.status == "failed"]
    return 1 if failed and len(failed) == len(result.hosts) else 0


def _load_run(run_dir: Path) -> RunResult:
    p = run_dir / "results.json"
    if not p.exists():
        _log(f"Không thấy {p}")
        sys.exit(2)
    return RunResult.model_validate_json(p.read_text(encoding="utf-8"))


def cmd_assess(args) -> int:
    settings, inv, inv_sha, ruleset = _load_common(args)
    run_dir = Path(args.run_dir)
    old = _load_run(run_dir)
    assets = []
    for h in old.hosts:
        try:
            assets.append(inv.get(h.asset.id))
        except KeyError:
            assets.append(h.asset)
    result = pipeline.assess(assets, run_dir, settings, inv, inv_sha, ruleset, old.run_id, old.started_at)
    paths = write_reports(result, run_dir)
    _log(f"Đã đánh giá lại {run_dir} với {ruleset.name} v{ruleset.version} (sha256 {ruleset.sha256[:12]})")
    _print_summary(result, paths)
    return 0


def cmd_report(args) -> int:
    result = _load_run(Path(args.run_dir))
    _print_summary(result, write_reports(result, Path(args.run_dir)))
    return 0


def cmd_evaluate(args) -> int:
    run_dir = Path(args.run_dir)
    ev = evaluate(_load_run(run_dir), Path(args.ground_truth), Path(args.chains) if args.chains else None)
    write_evaluation(ev, run_dir)
    print(to_markdown(ev))
    return 0


def cmd_rules(args) -> int:
    try:
        rs = load_ruleset(args.rules)
    except RuleLoadError as e:
        print(f"KHÔNG HỢP LỆ:\n{e}")
        return 2
    if args.action == "lint":
        print(f"OK: {rs.name} v{rs.version} — {len(rs.rules)} rule hợp lệ (sha256 {rs.sha256[:12]})")
        from .agent.tools import load_attack_db
        db, full = load_attack_db()
        missing = {}
        for r in rs.rules:
            for t in (r.references.attack if r.references else []) or []:
                if t not in db:
                    missing.setdefault(t, []).append(r.id)
        label = "ATT&CK đầy đủ" if full else "tập con ATT&CK đóng gói"
        if missing:
            print(f"CẢNH BÁO: {len(missing)} kỹ thuật không có trong {label} ({len(db)} kỹ thuật):")
            for t, ids in sorted(missing.items()):
                print(f"  {t:<10} dùng ở {', '.join(ids)}")
        else:
            print(f"Mọi kỹ thuật ATT&CK trong rule đều có trong {label} ({len(db)} kỹ thuật)")
    elif args.action == "list":
        for r in rs.rules:
            print(f"{r.id:<9} {r.severity:<9} {r.category:<17} {r.title}")
    elif args.action == "show":
        r = next((x for x in rs.rules if x.id == args.rule_id), None)
        if not r:
            print(f"Không có rule {args.rule_id}")
            return 2
        print(json.dumps(r.model_dump(by_alias=True, exclude_none=True), ensure_ascii=False, indent=2))
    return 0


def _latest_run(runs_dir: Path) -> Path | None:
    runs = sorted(p for p in runs_dir.glob("*") if (p / "results.json").exists())
    return runs[-1] if runs else None


def cmd_agent(args) -> int:
    from .agent.evaluate import evaluate_agent
    from .agent.llm import AnthropicLLM, LLMError
    from .agent.fullreport import render_full_html
    from .agent.report import render_agent_html
    from .agent.runner import run_agent
    from .agent.tools import AgentContext

    settings = load_settings(Path(args.config))
    run_dir = Path(args.run_dir) if args.run_dir else _latest_run(Path(settings.runs_dir))
    if not run_dir or not (run_dir / "results.json").exists():
        print("Không tìm thấy lần chạy (results.json). Chạy 'secaudit run' trước hoặc chỉ rõ runs/<id>.")
        return 2
    excl = [x.strip() for x in (args.exclude_sources or "").split(",") if x.strip()]
    bad = [x for x in excl if x not in ("lynis", "openvas", "wazuh")]
    if bad:
        print(f"LỖI: nguồn không hợp lệ {bad} (chọn trong lynis, openvas, wazuh)")
        return 2
    ctx = AgentContext.load(run_dir, Path(args.inventory), Path(args.policy),
                            Path(args.rules.split(",")[0]).parent / "compliance.yaml", exclude_sources=excl)
    if excl:
        _log(f"Ablation: bỏ nguồn {', '.join(excl)}")
    if args.event:
        ctx.event = json.loads(Path(args.event).read_text(encoding="utf-8"))
        _log(f"Sự kiện kích hoạt: {ctx.event.get('description', '')} trên {ctx.event.get('host', '?')}")
    args.model = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}.get(args.model, args.model)
    out_dir = run_dir / "agent" / (args.model + (f"-{args.tag}" if args.tag else ""))
    if args.render_only:
        assessment = json.loads((out_dir / "assessment.json").read_text(encoding="utf-8"))
    else:
        try:
            thinking = args.thinking or ("off" if "haiku" in args.model else "default")
            llm = AnthropicLLM(args.model, max_tokens=args.max_tokens, effort=args.effort, thinking=thinking)
            _log(f"Thiết lập: effort={args.effort or 'mặc định của model'}, thinking={thinking}")
        except LLMError as e:
            print(f"LỖI: {e}")
            return 2
        need = ctx.hosts_needing_assessment()
        _log(f"Agent {args.model} phân tích {run_dir.name}: {len(ctx.findings)} phát hiện của rule"
             f"{f', {len(ctx.ext_findings)} kết quả nguồn ngoài' if ctx.ext_findings else ''}; "
             f"cần đánh giá {len(need)} máy: {', '.join(sorted(need))} (tối đa {args.max_steps} bước)")
        if args.strategy != "react_verify":
            _log(f"Chiến lược thí nghiệm: {args.strategy}")
        assessment = run_agent(ctx, llm, out_dir, max_steps=args.max_steps, log=_log, strategy=args.strategy)
    ev = None
    gt = Path(args.ground_truth) if args.ground_truth else None
    if gt and gt.exists():
        ev = evaluate_agent(assessment, gt, Path(args.chains) if args.chains else None)
        (out_dir / "evaluation.json").write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
    html = out_dir / "agent.html"
    html.write_text(render_agent_html(assessment, ctx, out_dir / "transcript.jsonl", ev), encoding="utf-8")
    full = out_dir / "bao_cao.html"
    full.write_text(render_full_html(ctx.result, assessment, ctx, out_dir / "transcript.jsonl", ev), encoding="utf-8")
    u = assessment["usage"]
    print()
    print(f"Trạng thái: {assessment['status']}  ·  {assessment['steps']} bước  ·  {assessment['repairs']} lần tự sửa  "
          f"·  {assessment['duration_s']}s  ·  chi phí ước tính {u.get('cost_usd')} USD")
    if u.get("requests"):
        hit = u.get("cache_read_tokens", 0) / max(1, u.get("cache_read_tokens", 0) + u.get("input_tokens", 0))
        print(f"Token: {u.get('requests')} lượt gọi · prompt lớn nhất {u.get('max_prompt_tokens')} · "
              f"đầu ra {u.get('output_tokens')} · tỉ lệ đọc từ cache {hit:.0%}")
    print(f"Chuỗi tấn công: {len(assessment['chains'])}  ·  máy đã đánh giá: {', '.join(assessment['hosts'])}")
    if ev:
        print(f"Đối chiếu đáp án: ATT&CK Jaccard {ev['attack_mean_jaccard']}  ·  Kendall tau "
              f"{ev.get('priority_kendall_tau')}  ·  chuỗi tìm ra {ev.get('chains_found')}/{ev.get('chains_expected')}")
    if assessment.get("error"):
        print(f"Ghi chú: {assessment['error']}")
    print(f"  báo cáo tổng hợp  {full}")
    print(f"  html  {html}")
    print(f"  json  {out_dir / 'assessment.json'}")
    return 0 if assessment["status"] == "completed" else 1


def cmd_import_openvas(args) -> int:
    from . import openvas
    settings = load_settings(Path(args.config))
    run_dir = Path(args.run_dir) if args.run_dir else _latest_run(Path(settings.runs_dir))
    if not run_dir or not (run_dir / "results.json").exists():
        print("Không tìm thấy lần chạy (results.json). Chạy 'secaudit run' trước hoặc chỉ rõ runs/<id>.")
        return 2
    try:
        data = openvas.parse_report(Path(args.xml), min_qod=args.min_qod, include_log=args.include_log)
    except openvas.OpenVASError as e:
        print(f"LỖI: {e}")
        return 2
    except FileNotFoundError:
        print(f"LỖI: không có file {args.xml}")
        return 2
    inv, _ = load_inventory(Path(args.inventory))
    result = _load_run(run_dir)
    stats = openvas.attach(result, data, inv)
    saved = openvas.save(data, run_dir)
    (run_dir / "results.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    paths = write_reports(result, run_dir)
    total = sum(len(h["results"]) for h in data["hosts"].values())
    _log(f"OpenVAS {data.get('report_id')}: {total} kết quả (QoD ≥ {args.min_qod}"
         f"{', gồm Log' if args.include_log else ', bỏ mức Log'}; đã lọc {data['skipped']['low_qod']} QoD thấp, "
         f"{data['skipped']['log']} Log)")
    by_ip = {ip: aid for ip, aid in openvas.map_hosts(data, inv)[0].items()}
    for ip, h in sorted(data["hosts"].items()):
        c = {t: sum(1 for x in h["results"] if x["threat"] == t) for t in openvas.THREATS}
        auth = ", ".join(f"{k}:{v}" for k, v in sorted(h["auth"].items())) or "không xác thực"
        print(f"  {by_ip.get(ip, '?'):<10} {ip:<14} NT/C/TB/T = {c['Critical']}/{c['High']}/{c['Medium']}/{c['Low']}"
              f"   {h.get('os') or '?'} · {auth}")
    print(f"Đã gắn vào: {', '.join(stats['attached']) or '(không máy nào)'}")
    if stats["not_in_run"]:
        print(f"CHÚ Ý: {', '.join(stats['not_in_run'])} có trong inventory nhưng không có trong lần audit này "
              f"(chạy lại 'secaudit run' sau khi cập nhật assets.yaml rồi nhập lại).")
    if stats["unmatched"]:
        print(f"CHÚ Ý: IP không có trong inventory, bỏ qua: {', '.join(stats['unmatched'])}")
    print(f"  data  {saved}")
    print(f"  html  {paths['html']}")
    return 0


def cmd_import_wazuh(args) -> int:
    from . import wazuh
    settings = load_settings(Path(args.config))
    run_dir = Path(args.run_dir) if args.run_dir else _latest_run(Path(settings.runs_dir))
    if not run_dir or not (run_dir / "results.json").exists():
        print("Không tìm thấy lần chạy (results.json). Chạy 'secaudit run' trước hoặc chỉ rõ runs/<id>.")
        return 2
    try:
        if args.from_file:
            raw = json.loads(Path(args.from_file).read_text(encoding="utf-8"))
        else:
            pw_file = Path(args.password_file).expanduser()
            if not pw_file.exists():
                print(f"LỖI: chưa có file mật khẩu {pw_file}. Tạo bằng:\n  read -rsp 'Mật khẩu Wazuh API: ' P; "
                      f"echo \"$P\" > {args.password_file}; unset P; chmod 600 {args.password_file}")
                return 2
            api = wazuh.WazuhAPI(args.api, args.user, pw_file.read_text(encoding="utf-8").strip(),
                                 verify_tls=args.verify_tls)
            _log(f"Lấy kết quả SCA từ {args.api} ...")
            raw = wazuh.fetch(api, log=print)
        data = wazuh.parse_raw(raw)
    except (wazuh.WazuhError, OSError, json.JSONDecodeError) as e:
        print(f"LỖI: {e}")
        return 2
    inv, _ = load_inventory(Path(args.inventory))
    result = _load_run(run_dir)
    stats = wazuh.attach(result, data, inv)
    from . import baseline as _bl
    _bl.attach(result)
    saved = wazuh.save(raw, data, run_dir)
    (run_dir / "results.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    paths = write_reports(result, run_dir)
    mapping = wazuh.map_hosts(data, inv)[0]
    for aid, a in sorted(data["agents"].items()):
        pols = ", ".join(f"{p['policy_id']} {p['score']}% ({p['pass']} đạt/{p['fail']} lỗi)" for p in a["policies"]) \
            or "CHƯA CÓ POLICY NÀO (SCA chưa chạy xong, hoặc không có policy cho hệ điều hành này)"
        print(f"  {mapping.get(aid, '?'):<10} agent {aid} {a.get('name') or '':<10} {a.get('status') or '':<8} {pols}")
    print(f"Đã gắn vào: {', '.join(stats['attached']) or '(không máy nào)'}")
    if stats["not_in_run"]:
        print(f"CHÚ Ý: {', '.join(stats['not_in_run'])} có trong inventory nhưng không có trong lần audit này.")
    if stats["unmatched"]:
        print(f"CHÚ Ý: agent không khớp máy nào trong inventory (theo IP/tên), bỏ qua: {', '.join(stats['unmatched'])}")
    print(f"  data  {saved}")
    print(f"  html  {paths['html']}")
    return 0


def _read_secret(path: str) -> Optional[str]:
    p = Path(path).expanduser()
    return (p.read_text(encoding="utf-8").strip() or None) if p.exists() else None


def cmd_bot(args) -> int:
    import threading

    from .service.hook import make_server
    from .service.jobs import Service, subprocess_runner
    from .service.telegram import Bot, TelegramAPI

    settings = load_settings(Path(args.config))
    cfg = settings.bot
    tok_file = Path(cfg.token_file).expanduser()
    if not tok_file.exists():
        print(f"LỖI: chưa có token bot ở {cfg.token_file}. Xem docs/BOT.md (lưu bằng read -rsp, chmod 600).")
        return 2
    api = TelegramAPI(tok_file.read_text(encoding="utf-8").strip())
    try:
        me = api.call("getMe")
    except Exception as e:                       # noqa: BLE001
        print(f"LỖI: không gọi được Telegram ({e}). Kiểm tra token và kết nối Internet của auditor-01.")
        return 2
    inv, _ = load_inventory(Path(args.inventory))
    hosts = [a.id for a in inv.assets if a.in_scope is not False]
    addr = {a.address: a.id for a in inv.assets if a.address}
    base = ["-c", args.config, "-i", args.inventory, "-r", args.rules]
    holder: dict = {}
    svc = Service(cfg, Path(settings.runs_dir), subprocess_runner(base), lambda j, st: holder["bot"].notify(j, st), hosts)
    svc.inventory_file = Path(args.inventory)                     # cho /kehoach (kế hoạch khắc phục cần inventory + policy)
    bot = Bot(api, svc, cfg.owner_chat_id, log=_log)
    holder["bot"] = bot
    _log(f"Bot @{me.get('username')} sẵn sàng; chủ sở hữu: {cfg.owner_chat_id or 'CHƯA CẤU HÌNH'}; "
         f"trần chi phí {cfg.daily_budget_usd} USD/ngày, đã dùng hôm nay {svc.spent_today()} USD")
    if not cfg.owner_chat_id:
        _log("Chưa có bot.owner_chat_id: nhắn /start cho bot, bot sẽ trả lời chat id của bạn; điền vào config rồi chạy lại.")
    if args.check:
        bot.say(f"🟢 Kết nối thành công tới Auditor trên {socket.gethostname()}.")
        return 0
    stop = threading.Event()
    threading.Thread(target=svc.worker, args=(stop,), daemon=True).start()
    srv = None
    if cfg.hook_bind:
        sec_file = Path(cfg.hook_secret_file).expanduser()
        if not sec_file.exists():
            print(f"LỖI: bật hook_bind nhưng chưa có khoá bí mật {cfg.hook_secret_file} (xem docs/BOT.md).")
            return 2
        srv = make_server(cfg.hook_bind, sec_file.read_text(encoding="utf-8").strip(), cfg.hook_allow_from,
                          svc.on_alert, addr, set(hosts), log=_log)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _log(f"Nhận cảnh báo Wazuh tại http://{cfg.hook_bind}/wazuh (chỉ từ {', '.join(cfg.hook_allow_from)})")
    web = None
    if cfg.web_bind:
        from .web.app import WebApp, ensure_password, make_web_server
        pw, created = ensure_password(Path(cfg.web_password_file))
        web = make_web_server(cfg.web_bind, WebApp(svc, Path(settings.runs_dir), Path(args.inventory).parent /
                                                   "network_policy.yaml", pw, cfg.daily_budget_usd, log=_log,
                                                   viewer_password=_read_secret(cfg.web_viewer_password_file),
                                                   rules_dirs=args.rules))
        threading.Thread(target=web.serve_forever, daemon=True).start()
        _log(f"Giao diện web: http://{cfg.web_bind}/ (mật khẩu trong {cfg.web_password_file}"
             + (", vừa tạo mới" if created else "") + ")")
    bot.say("🟢 Auditor đã sẵn sàng." + (" Đang nhận cảnh báo từ Wazuh." if srv else "")
            + (f" Giao diện web: http://{cfg.web_bind}/" if web else "") + " Gõ /help.")
    try:
        bot.poll_forever(stop)
    except KeyboardInterrupt:
        _log("Dừng bot.")
    finally:
        stop.set()
        if srv:
            srv.shutdown()
        if web:
            web.shutdown()
    return 0


def cmd_agent_compare(args) -> int:
    from .agent.compare import compare, to_markdown
    da, db = Path(args.dir_a), Path(args.dir_b)
    for d in (da, db):
        if not (d / "assessment.json").exists():
            print(f"LỖI: không có {d / 'assessment.json'}")
            return 2
    c = compare(da, db, Path(args.expect) if args.expect else None)
    md = to_markdown(c)
    (db / "compare.json").write_text(json.dumps(c, ensure_ascii=False, indent=2), encoding="utf-8")
    (db / "compare.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"  md    {db / 'compare.md'}")
    return 0


def cmd_plan(args) -> int:
    from .plan import write_plan
    settings = load_settings(Path(args.config))
    run_dir = Path(args.run_dir) if args.run_dir else _latest_run(Path(settings.runs_dir))
    if not run_dir or not (run_dir / "results.json").exists():
        print("Không tìm thấy lần chạy (results.json).")
        return 2
    out = write_plan(run_dir, Path(args.inventory), Path(args.policy), args.agent)
    print(f"Kế hoạch khắc phục: {out}")
    for f in sorted(out.iterdir()):
        print(f"  {f.name}")
    print("Script mặc định chỉ in các bước (chạy thử); thêm --apply / -Apply để áp dụng, có hỏi từng bước.")
    return 0


def cmd_schema(args) -> int:
    print(json.dumps(RunResult.model_json_schema(), ensure_ascii=False, indent=2))
    return 0


def cmd_helper_path(args) -> int:
    print(packaged_helper())
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secaudit", description="Kiểm tra tuân thủ an toàn thông tin cho máy chủ Linux")
    p.add_argument("--version", action="version", version=f"secaudit {__version__}")
    p.add_argument("-c", "--config", default="config/secaudit.yaml", help="file cấu hình (mặc định: %(default)s)")
    p.add_argument("-i", "--inventory", default="lab/assets.yaml", help="inventory tài sản (mặc định: %(default)s)")
    p.add_argument("-r", "--rules", default="rules/linux,rules/windows",
                   help="thư mục rule, nhiều thư mục phân tách bằng dấu phẩy (mặc định: %(default)s)")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="thu thập + đánh giá + báo cáo")
    r.add_argument("--hosts", help="chỉ chạy các máy này, phân tách bằng dấu phẩy")
    r.add_argument("--include-optional", action="store_true", help="gồm cả máy in_scope: optional")
    src = r.add_mutually_exclusive_group()
    src.add_argument("--replay", metavar="DIR", help="dùng output đã lưu thay vì SSH")
    src.add_argument("--local", action="store_true", help="kiểm tra chính máy đang chạy lệnh")
    r.add_argument("--as", dest="as_asset", metavar="ASSET_ID", help="với --local: dùng ngữ cảnh của tài sản này")
    r.add_argument("--no-scan", action="store_true", help="không quét cổng từ auditor")
    r.add_argument("--no-wazuh", action="store_true", help="không tự lấy kết quả Wazuh SCA sau khi quét")
    r.add_argument("--accept-new-hostkeys", action="store_true",
                   help="tin host key ở lần kết nối đầu (TOFU) - chỉ dùng khi đăng ký máy mới")
    r.add_argument("--runs-dir", help="thư mục lưu kết quả (mặc định theo cấu hình)")
    r.add_argument("--ground-truth", metavar="CSV", help="đánh giá luôn với ground truth sau khi chạy")
    r.add_argument("--chains", metavar="YAML", help="expected_chains.yaml cho đánh giá thứ tự ưu tiên")
    r.set_defaults(func=cmd_run)

    a = sub.add_parser("assess", help="đánh giá lại một lần chạy bằng bộ rule hiện tại")
    a.add_argument("run_dir")
    a.set_defaults(func=cmd_assess)

    rp = sub.add_parser("report", help="sinh lại báo cáo từ results.json")
    rp.add_argument("run_dir")
    rp.set_defaults(func=cmd_report)

    e = sub.add_parser("evaluate", help="đối chiếu với ground truth của lab")
    e.add_argument("run_dir")
    e.add_argument("--ground-truth", default="lab/ground_truth.csv")
    e.add_argument("--chains", default="lab/expected_chains.yaml")
    e.set_defaults(func=cmd_evaluate)

    ru = sub.add_parser("rules", help="liệt kê / kiểm tra bộ rule")
    ru.add_argument("action", choices=["list", "lint", "show"])
    ru.add_argument("rule_id", nargs="?")
    ru.set_defaults(func=cmd_rules)

    ag = sub.add_parser("agent", help="AI agent: rủi ro theo ngữ cảnh, ATT&CK, chuỗi tấn công xuyên máy")
    ag.add_argument("run_dir", nargs="?", help="thư mục lần chạy (mặc định: lần mới nhất)")
    ag.add_argument("--model", default="claude-haiku-5-5", help="mô hình (mặc định: %(default)s; demo: claude-sonnet-5-5)")
    ag.add_argument("--max-steps", type=int, default=40)
    ag.add_argument("--max-tokens", type=int, default=16000,
                    help="token đầu ra tối đa mỗi lượt; bị cắt thì tự nâng gấp đôi tới 32000")
    ag.add_argument("--policy", default="lab/network_policy.yaml")
    ag.add_argument("--ground-truth", default="lab/ground_truth.csv")
    ag.add_argument("--chains", default="lab/expected_chains.yaml")
    ag.add_argument("--render-only", action="store_true", help="chỉ sinh lại agent.html và bao_cao.html từ assessment.json đã có (không gọi LLM)")
    ag.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"],
                    help="mức nỗ lực của model (ảnh hưởng độ dài suy nghĩ và chi phí; mặc định: của model)")
    ag.add_argument("--thinking", choices=["default", "off"],
                    help="default = suy nghĩ thích ứng; off = tắt (Haiku) / chỉ giữa các tool (Sonnet). "
                         "Mặc định: off với Haiku để prompt dưới 100K token, default với model khác")
    ag.add_argument("--tag", help="hậu tố thư mục kết quả để chạy lặp không ghi đè, vd r1, r2")
    ag.add_argument("--strategy", choices=["react_verify", "react_noverify", "single_shot"], default="react_verify",
                    help="thí nghiệm cách suy luận: react_verify (mặc định), react_noverify (verifier chỉ ghi lỗi), "
                         "single_shot (một lần gọi, không tool)")
    ag.add_argument("--event", help="file JSON mô tả sự kiện kích hoạt (vd cảnh báo Wazuh) để agent liên hệ với cấu hình")
    ag.add_argument("--exclude-sources", default="",
                    help="bỏ các nguồn độc lập khi phân tích (ablation), vd 'wazuh' hoặc 'lynis,openvas,wazuh'")
    ag.set_defaults(func=cmd_agent)

    ov = sub.add_parser("import-openvas", help="nhập báo cáo XML của OpenVAS làm nguồn đối chiếu")
    ov.add_argument("xml", help="file báo cáo OpenVAS (Report Format = XML)")
    ov.add_argument("run_dir", nargs="?", help="thư mục lần chạy (mặc định: lần mới nhất)")
    ov.add_argument("--min-qod", type=int, default=70, help="bỏ kết quả có QoD thấp hơn (mặc định: %(default)s)")
    ov.add_argument("--include-log", action="store_true", help="giữ cả kết quả mức Log")
    ov.set_defaults(func=cmd_import_openvas)

    bl = sub.add_parser("baseline", help="lấy một lần chạy của máy đã hardening làm chuẩn 100 điểm để so sánh các máy khác")
    bl.add_argument("run_dir")
    bl.add_argument("--host", default="golden-01")
    bl.set_defaults(func=cmd_baseline)
    wz = sub.add_parser("import-wazuh", help="nhập kết quả Wazuh SCA (qua API hoặc từ file đã xuất) làm nguồn đối chiếu")
    wz.add_argument("run_dir", nargs="?", help="thư mục lần chạy (mặc định: lần mới nhất)")
    wz.add_argument("--api", default="https://10.10.10.50:55000", help="địa chỉ Wazuh server API (mặc định: %(default)s)")
    wz.add_argument("--user", default="wazuh", help="tài khoản API (mặc định: %(default)s)")
    wz.add_argument("--password-file", default="~/.config/secaudit/wazuh_api",
                    help="file chứa mật khẩu API, quyền 600 (mặc định: %(default)s)")
    wz.add_argument("--from-file", help="dùng bản xuất đã có (sources/wazuh_raw.json) thay vì gọi API")
    wz.add_argument("--verify-tls", action="store_true", help="kiểm tra chứng chỉ TLS (lab dùng chứng chỉ tự ký nên mặc định tắt)")
    wz.set_defaults(func=cmd_import_wazuh)

    bt = sub.add_parser("bot", help="dịch vụ nền: bot Telegram + nhận cảnh báo Wazuh + hàng đợi kiểm toán")
    bt.add_argument("--check", action="store_true", help="chỉ kiểm tra token và gửi một tin thử rồi thoát")
    bt.set_defaults(func=cmd_bot)

    cp = sub.add_parser("agent-compare", help="so sánh hai lần chạy agent (cùng dữ liệu, khác ngữ cảnh)")
    cp.add_argument("dir_a", help="thư mục kết quả agent ở kịch bản A (chứa assessment.json)")
    cp.add_argument("dir_b", help="thư mục kết quả agent ở kịch bản B")
    cp.add_argument("--expect", default="lab/scenarios/b/expected_shift.yaml", help="hướng thay đổi kỳ vọng")
    cp.set_defaults(func=cmd_agent_compare)

    pl = sub.add_parser("plan", help="xuất kế hoạch khắc phục thành script cho từng máy (không tự chạy)")
    pl.add_argument("run_dir", nargs="?", help="thư mục lần chạy (mặc định: lần mới nhất)")
    pl.add_argument("--agent", help="thư mục phân tích AI trong runs/<id>/agent (mặc định: lần hoàn tất mới nhất)")
    pl.add_argument("--policy", default="lab/network_policy.yaml", help="chính sách luồng mạng (mặc định: %(default)s)")
    pl.set_defaults(func=cmd_plan)

    s = sub.add_parser("schema", help="in JSON Schema của results.json")
    s.set_defaults(func=cmd_schema)
    hp = sub.add_parser("helper-path", help="in đường dẫn script helper")
    hp.set_defaults(func=cmd_helper_path)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
