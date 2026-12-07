#!/bin/bash
# Quét OpenVAS có xác thực 5 máy đích rồi xuất báo cáo XML cho secaudit import-openvas. Chạy trên tools-01:
#   bash ~/secaudit/lab/scripts/tools/openvas_scan.sh start      # tạo/bắt đầu quét (cần Greenbone đang chạy)
#   bash ~/secaudit/lab/scripts/tools/openvas_scan.sh status     # tiến độ
#   bash ~/secaudit/lab/scripts/tools/openvas_scan.sh export     # xuất ~/openvas-scan-<ngày>.xml khi xong
# Tài khoản GMP 'secaudit' (mật khẩu trong ~/.gmp_secaudit); mật khẩu lab đọc từ biến LABPW hoặc hỏi.
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
DC=(docker compose -p greenbone -f "$HOME/greenbone/compose.yaml")
GPW=$(cat ~/.gmp_secaudit)
cli() { "${DC[@]}" run --rm -T gvm-tools gvm-cli --gmp-username secaudit --gmp-password "$GPW" socket --xml "$1"; }
case "${1:-status}" in
  start)
    [ -n "${LABPW:-}" ] || read -rsp "Mật khẩu lab (vu): " LABPW; echo
    "${DC[@]}" run --rm -T -v "$DIR:/scripts:ro" gvm-tools gvm-script --gmp-username secaudit --gmp-password "$GPW" \
      socket /scripts/ov_scan.gmp.py "$LABPW" ;;
  status)
    cli '<get_tasks filter="name=secaudit-lab-5"/>' | python3 -c '
import sys, xml.etree.ElementTree as ET
t = ET.fromstring(sys.stdin.read()).find("task")
print(t.findtext("status"), t.findtext("progress") + "%", "last report:", t.find("last_report/report").get("id") if t.find("last_report/report") is not None else "-")' ;;
  export)
    rid=$(cli '<get_tasks filter="name=secaudit-lab-5"/>' | python3 -c '
import sys, xml.etree.ElementTree as ET
t = ET.fromstring(sys.stdin.read()).find("task"); print(t.find("last_report/report").get("id"))')
    out=~/openvas-scan-$(date +%Y%m%d).xml
    cli "<get_reports report_id=\"$rid\" details=\"1\" ignore_pagination=\"1\" filter=\"apply_overrides=0 levels=chmlg rows=-1 min_qod=70 first=1 sort-reverse=severity\"/>" > "$out"
    ls -la "$out" ;;
esac
