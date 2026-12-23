# Kiểm tra lại dòng Auditor ở bảng tỷ lệ phát hiện: mỗi trường hợp đáp án lấy trạng thái từ luật bổ sung (nếu luật còn chạy)
# hoặc từ mục CIS tương ứng của Wazuh SCA (sau hiệu chỉnh). Chỉ đọc results.json.
import csv, json, sys
from pathlib import Path
import yaml

run = Path(sys.argv[1])
res = json.loads((run / "results.json").read_text(encoding="utf-8"))
gt = list(csv.DictReader(open("lab/ground_truth.csv", encoding="utf-8")))
tmap = yaml.safe_load(open("lab/gt_tool_map.yaml", encoding="utf-8"))["rules"]
H = {h["asset"]["id"]: h for h in res["hosts"]}
tp = fn = fp = tn = 0
rows = []
for g in gt:
    h = H[g["host"]]
    rule = {r["rule_id"]: r["status"] for r in h["results"]}
    w = (h.get("sources") or {}).get("wazuh") or {}
    wf = {c["id"] for c in w.get("failed") or []}
    wp = {c["id"] for c in w.get("passed") or []}
    sc = str((tmap.get(g["rule_id"]) or {}).get("sca_check") or "")
    st, src = None, None
    if g["rule_id"] in rule and rule[g["rule_id"]] in ("PASS", "FAIL"):
        st, src = rule[g["rule_id"]], "luật"
    elif sc and f"WZ-{sc}" in wf:
        st, src = "FAIL", f"WZ-{sc}"
    elif sc and f"WZ-{sc}" in wp:
        st, src = "PASS", f"WZ-{sc}"
    exp = g["expected_status"]
    if st == "FAIL" and exp == "FAIL": tp += 1; k = "TP"
    elif st != "FAIL" and exp == "FAIL": fn += 1; k = "FN"
    elif st == "FAIL" and exp == "PASS": fp += 1; k = "FP"
    else: tn += 1; k = "TN"
    rows.append((g["case_id"], g["host"], g["rule_id"], exp, st, src, k))
for r in rows:
    print(*r)
print("TP", tp, "FN", fn, "FP", fp, "TN", tn)
