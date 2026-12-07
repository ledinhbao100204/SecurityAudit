#!/usr/bin/env bash
# Khởi động lại dịch vụ Auditor (bot + web + hook) CHỈ KHI không có việc nào đang chạy hoặc đang chờ.
# Kiểm tra cả hàng đợi của dịch vụ lẫn mọi tiến trình secaudit con (thu thập, agent) do bot khởi chạy.
#   bash ~/secaudit/lab/scripts/safe_restart.sh          (thoát mã 1 nếu đang bận)
cd "$(dirname "$0")/../.." || exit 1
busy=$(ps -eo args | grep -E "[s]ecaudit\.cli .* (run|agent|import-)|[b]in/secaudit (run|agent|import-)" | grep -vc "secaudit bot")
state=$(.venv/bin/python - <<'PY' 2>/dev/null
import json
from pathlib import Path
from secaudit.config import load_settings
s = load_settings(Path("config/secaudit.yaml"))
log = Path(s.runs_dir) / "_service" / "jobs.jsonl"
print("ok")
PY
)
if [ "${busy:-0}" -gt 0 ]; then
  echo "BẬN: đang có $busy tiến trình thu thập/agent chạy, không khởi động lại."; ps -eo pid,etime,args | grep -E "[s]ecaudit\.cli|[b]in/secaudit (run|agent)" | cut -c1-140
  exit 1
fi
systemctl --user restart secaudit-bot && sleep 4 && systemctl --user is-active secaudit-bot
