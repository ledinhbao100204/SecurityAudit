"""So sánh một lần quét với lần quét trước đó: lỗi mới, lỗi đã hết, điểm thay đổi.

Dùng cho kịch bản "cấu hình bị đổi" (Wazuh FIM báo một file cấu hình bảo mật vừa thay đổi -> Auditor quét lại):
người vận hành và agent cần biết chính xác lần quét này khác lần trước ở đâu. Chỉ đọc results.json của hai lần quét.
Máy không thu thập được ở một trong hai lần (máy tắt, mất kết nối) bị bỏ ra khỏi phép so sánh, để không báo nhầm
"lỗi đã hết" chỉ vì thiếu dữ liệu.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from .models import RunResult

MAX_ITEMS = 20


def _load(run: Path) -> RunResult:
    return RunResult.model_validate_json((run / "results.json").read_text(encoding="utf-8"))


def previous_run(run: Path) -> Optional[Path]:
    """Lần quét liền trước trong cùng thư mục runs/ (cùng kịch bản: thư mục kết thúc '-B' chỉ so với nhau)."""
    run = Path(run)
    is_b = run.name.endswith("-B")
    cands = sorted(p for p in run.parent.iterdir()
                   if p.is_dir() and not p.name.startswith(("_", ".")) and p.name < run.name
                   and p.name.endswith("-B") == is_b and (p / "results.json").exists())
    return cands[-1] if cands else None


def compare(prev: Path, cur: Path) -> dict[str, Any]:
    a, b = _load(prev), _load(cur)
    ha = {h.asset.id: h for h in a.hosts}
    hb = {h.asset.id: h for h in b.hosts}
    ok = lambda h: h is not None and h.collection.status in ("ok", "partial") and bool(h.results)   # noqa: E731
    common = [hid for hid in hb if ok(hb.get(hid)) and ok(ha.get(hid))]
    skipped = sorted((set(ha) | set(hb)) - set(common))

    def fails(h: Any) -> dict[str, Any]:
        return {f"{h.asset.id}:{f.rule_id}": f for f in h.findings}

    new, resolved, hosts = [], [], {}
    for hid in common:
        fa, fb = fails(ha[hid]), fails(hb[hid])
        new += [{"id": k, "title": f.title, "band": f.risk.band if f.risk else None, "score": f.risk.score if f.risk else None}
                for k, f in fb.items() if k not in fa]
        resolved += [{"id": k, "title": f.title} for k, f in fa.items() if k not in fb]
        sa = ha[hid].score.compliance if ha[hid].score else None
        sb = hb[hid].score.compliance if hb[hid].score else None
        if sa != sb:
            hosts[hid] = [sa, sb]
    new.sort(key=lambda x: -(x["score"] or 0))
    return {"previous": prev.name, "current": cur.name,
            "compliance": [a.summary.compliance, b.summary.compliance],
            "new": new[:MAX_ITEMS], "resolved": resolved[:MAX_ITEMS],
            "new_total": len(new), "resolved_total": len(resolved),
            "hosts": hosts, "not_compared": sorted(skipped)}


def changes_since_previous(cur: Path) -> Optional[dict[str, Any]]:
    """compare() với lần quét liền trước, hoặc None nếu đây là lần đầu / không đọc được."""
    try:
        prev = previous_run(cur)
        return compare(prev, Path(cur)) if prev else None
    except Exception:                       # noqa: BLE001 - so sánh chỉ là thông tin thêm, không được làm hỏng lần chạy
        return None
