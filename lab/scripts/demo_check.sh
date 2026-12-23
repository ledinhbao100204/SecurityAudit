#!/usr/bin/env bash
# Kiểm tra lab trước khi demo / chạy thực nghiệm. Chạy trên auditor-01:
#   bash ~/secaudit/lab/scripts/demo_check.sh             (khoảng 1-2 phút, không tốn tiền API)
#   bash ~/secaudit/lab/scripts/demo_check.sh --baseline  (như trên, nhưng lưu lần quét vào runs/ để làm LẦN QUÉT GỐC:
#                                                          kịch bản "cấu hình bị đổi" so với lần quét mới nhất này)
# Kiểm tra: máy đích sống, lỗi gài còn nguyên (đối chiếu ground truth), golden-01 sạch,
# Wazuh agent + rule FIM 100210 hoạt động, dịch vụ bot/web/hook chạy, ngân sách API còn đủ,
# trạng thái các kịch bản demo (golden-01 chưa bị đổi, đóng băng apt, thời gian chờ cảnh báo).
set -u
BASELINE=0; [ "${1:-}" = "--baseline" ] && BASELINE=1
cd "$(dirname "$0")/../.." || exit 1
S=.venv/bin/secaudit
PY=.venv/bin/python
ok=0; bad=0
pass() { printf '  \e[32m✓\e[0m %s\n' "$*"; ok=$((ok+1)); }
fail() { printf '  \e[31m✗\e[0m %s\n' "$*"; bad=$((bad+1)); }

echo "1. Máy đích"
for h in web-01:10.10.10.21 golden-01:10.10.10.22 db-01:10.10.10.31 jump-01:10.10.10.41 ws-01:10.10.10.51 tools-01:10.10.10.50; do
  n=${h%%:*}; ip=${h##*:}
  if timeout 3 bash -c "</dev/tcp/$ip/22" 2>/dev/null; then pass "$n ($ip) SSH mở"; else fail "$n ($ip) không tới được cổng 22"; fi
done

echo "2. Thu thập + đối chiếu đáp án"
if [ $BASELINE = 1 ]; then
  CHK=runs                                     # lần quét gốc: hiện trên web, kịch bản 1-2 so với lần này
  before=$(ls -d "$CHK"/2* 2>/dev/null | sort | tail -1)
  out=$($S run 2>&1); run=$(ls -d "$CHK"/2* 2>/dev/null | sort | tail -1); [ "$run" = "$before" ] && run=""
else
  CHK=/tmp/secaudit-check; rm -rf "$CHK"      # thư mục riêng: không lẫn vào danh sách lần quét trên web
  out=$($S run --runs-dir "$CHK" 2>&1); run=$(ls -d "$CHK"/2* 2>/dev/null | tail -1)
fi
if [ -z "$run" ]; then fail "secaudit run thất bại"; echo "$out" | tail -5; else
  echo "$out" | grep -E "^(web|golden|db|jump|ws)-01" | sed 's/^/     /'
  $S evaluate "$run" >/dev/null 2>&1
  $PY - "$run" <<'EOF'
import json, sys
e = json.load(open(sys.argv[1] + "/evaluation.json"))["detection"]
print(f"     TP {e['TP']} · FN {e['FN']} · TN {e['TN']} · FP {e['FP']} · MISS {e['MISS']}")
bad = [c for c in json.load(open(sys.argv[1] + "/evaluation.json")).get("cases", []) if c.get("outcome") in ("FN", "FP", "MISS")]
for c in bad:
    print(f"     -> {c.get('case_id')} {c.get('host')} {c.get('rule_id')}: mong đợi {c.get('expected')}, thực tế {c.get('actual')} ({c.get('outcome')})")
sys.exit(0 if e["FN"] == 0 and e["FP"] == 0 and e["MISS"] == 0 else 1)
EOF
  if [ $? -eq 0 ]; then pass "Lỗi gài còn nguyên, golden-01 sạch"; else fail "Lab lệch đáp án (xem dòng -> ở trên)"; fi
  [ $BASELINE = 1 ] && pass "Lần quét gốc đã lưu: $(basename "$run") (kịch bản 1-2 sẽ so với lần này)"
fi

echo "3. Wazuh"
$PY - <<'EOF'
import sys
from pathlib import Path
from secaudit.wazuh import WazuhAPI
pw = (Path.home() / ".config/secaudit/wazuh_api").read_text().strip()
try:
    api = WazuhAPI("https://10.10.10.50:55000", "wazuh", pw)
    ags = [a for a in api.items("/agents") if a.get("id") != "000"]
except Exception as e:
    print(f"     API lỗi: {e}"); sys.exit(1)
down = [a["name"] for a in ags if a.get("status") != "active"]
print(f"     {len(ags) - len(down)}/{len(ags)} agent active" + (f"; không active: {', '.join(down)}" if down else ""))
try:
    fim = api.items("/rules", rule_ids="100210")
except Exception:
    fim = []
print(f"     rule FIM 100210 (file cấu hình bảo mật bị đổi): {'có' if fim else 'KHÔNG THẤY'}")
sys.exit(1 if down or len(ags) < 5 or not fim else 0)
EOF
[ $? -eq 0 ] && pass "Wazuh manager + 5 agent + rule FIM" || fail "Wazuh chưa sẵn sàng"

echo "4. Dịch vụ"
systemctl --user is-active --quiet secaudit-bot && pass "secaudit-bot đang chạy" || fail "secaudit-bot không chạy (systemctl --user restart secaudit-bot)"
code=$($PY -c 'import urllib.request as u; print(u.urlopen("http://10.10.10.10:8080/login", timeout=5).status)' 2>/dev/null); [ "$code" = 200 ] && pass "Web :8080" || fail "Web :8080 trả $code"
ss -ltn | grep -q ':8787 ' && pass "Hook cảnh báo :8787" || fail "Hook :8787 không lắng nghe"
[ -s ~/.config/secaudit/anthropic_key ] && pass "Có khoá API Anthropic" || fail "Thiếu ~/.config/secaudit/anthropic_key"

echo "5. Ngân sách hôm nay"
$PY - <<'EOF'
import yaml
from pathlib import Path
from secaudit.config import load_settings
from secaudit.service.jobs import Service
s = load_settings(Path("config/secaudit.yaml"))
svc = Service(s.bot, Path(s.runs_dir), lambda a: (0, ""), lambda j, st: None)
left = s.bot.daily_budget_usd - svc.spent_today()
print(f"     đã dùng {svc.spent_today():.2f} / {s.bot.daily_budget_usd:.2f} USD, còn {left:.2f} "
      f"(~{int(left / 0.2)} lần Haiku, ~{int(left / 0.6)} lần Sonnet)")
EOF

echo "6. Kịch bản demo"
F=/etc/ssh/sshd_config.d/00-hardening.conf
g=$(ssh -o BatchMode=yes -o ConnectTimeout=8 vu@10.10.10.22 "grep -c '^PermitRootLogin no\$' $F; grep -c 'CHG-' $F; \
    test -f /var/backups/00-hardening.conf.auditor-demo && echo bak || echo nobak; test -e /tmp/.auditor-demo-revert && echo mark || echo nomark" 2>/dev/null | tr '\n' ' ')
case "$g" in
  "1 0 bak nomark "|"1 0 nobak nomark ") pass "golden-01 ở cấu hình chuẩn (sẵn sàng cho demo_drift.sh inject)" ;;
  *) fail "golden-01 chưa ở cấu hình chuẩn ($g): chạy bash lab/scripts/demo_drift.sh off" ;;
esac
nf=0
for ip in 22 31 41; do
  ssh -o BatchMode=yes -o ConnectTimeout=8 vu@10.10.10.$ip "test -f /etc/apt/apt.conf.d/99-auditor-lab-freeze" 2>/dev/null || nf=$((nf+1))
done
[ $nf -eq 0 ] && pass "Đóng băng chỉ mục apt trên golden/db/jump (PKG-001 không trôi)" \
             || fail "$nf máy thiếu /etc/apt/apt.conf.d/99-auditor-lab-freeze (PKG-001 có thể trôi)"
$PY - <<'EOF'
import sys, time
from pathlib import Path
from secaudit.config import load_settings
from secaudit.service.jobs import ALERT_KINDS, Service
s = load_settings(Path("config/secaudit.yaml"))
svc = Service(s.bot, Path(s.runs_dir), lambda a: (0, ""), lambda j, st: None)
cd = s.bot.alert_cooldown_min * 60
busy = []
for k, label in ALERT_KINDS.items():
    left = cd - (time.time() - svc.last_alert.get(k, 0))
    if left > 0:
        busy.append(f"{label}: còn {int(left // 60) + 1} phút")
print("     thời gian chờ cảnh báo: " + ("; ".join(busy) if busy else f"không ({s.bot.alert_cooldown_min} phút mỗi loại)"))
sys.exit(1 if busy else 0)
EOF
[ $? -eq 0 ] && pass "Cảnh báo mới sẽ kích hoạt kiểm toán ngay" || fail "Đang trong thời gian chờ: cảnh báo cùng loại sẽ bị bỏ qua (đợi hết giờ trước khi demo)"

echo
if [ $bad -eq 0 ]; then printf '\e[32mSẴN SÀNG\e[0m (%d mục đạt)\n' $ok; else printf '\e[31mCÒN %d MỤC CẦN XỬ LÝ\e[0m\n' $bad; fi
exit $bad
