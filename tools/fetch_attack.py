"""Tải MITRE ATT&CK Enterprise (bản STIX chính thức trên GitHub mitre/cti) và rút gọn thành
~/.config/secaudit/attack.json để agent tra cứu và kiểm chứng mã kỹ thuật ngoại tuyến.

    python tools/fetch_attack.py              # chạy trên auditor-01 (cần Internet)
    python tools/fetch_attack.py --file enterprise-attack.json   # dùng file đã tải sẵn
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path("~/.config/secaudit/attack.json").expanduser()


def compact(bundle: dict) -> dict:
    techs = {}
    version = None
    for o in bundle.get("objects", []):
        if o.get("type") == "x-mitre-collection":
            version = "v" + str(o.get("x_mitre_version")) if o.get("x_mitre_version") else None
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or not ext.get("external_id", "").startswith("T"):
            continue
        techs[ext["external_id"]] = {
            "name": o.get("name"),
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
        }
    # Tên kỹ thuật con dạng "Kỹ thuật cha: kỹ thuật con" cho dễ đọc
    for tid, t in techs.items():
        if "." in tid and tid.split(".")[0] in techs and ":" not in t["name"]:
            t["name"] = f"{techs[tid.split('.')[0]]['name']}: {t['name']}"
    if not version:   # một số bản phát hành không kèm đối tượng collection: dùng ngày sửa đổi mới nhất
        latest = max((o.get("modified", "") for o in bundle.get("objects", [])), default="")
        version = f"(cập nhật {latest[:10]})" if latest else "?"
    return {"source": URL, "attack_version": version, "techniques": dict(sorted(techs.items()))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", help="file enterprise-attack.json đã tải sẵn")
    a = ap.parse_args()
    if a.file:
        bundle = json.loads(Path(a.file).read_text(encoding="utf-8"))
    else:
        print(f"Đang tải {URL} (khoảng 40 MB)...")
        with urllib.request.urlopen(URL, timeout=300) as r:
            bundle = json.loads(r.read().decode("utf-8"))
    data = compact(bundle)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    print(f"Đã lưu {len(data['techniques'])} kỹ thuật (ATT&CK {data['attack_version']}) vào {OUT}")


if __name__ == "__main__":
    main()
