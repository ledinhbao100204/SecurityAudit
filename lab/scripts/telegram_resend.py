"""Gửi lại lên Telegram thông báo kết quả của một việc đã xong (vd tin bị Telegram từ chối trước khi sửa lỗi tách tin).

  cd ~/secaudit && .venv/bin/python lab/scripts/telegram_resend.py 17

Đọc việc từ runs/_service/jobs.jsonl, dựng đúng tin "xong" như bot (Bot.notify) và gửi kèm báo cáo. Token lấy từ file
cấu hình của bot, không in ra màn hình.
"""
from __future__ import annotations

import json
import sys
from dataclasses import fields
from pathlib import Path

from secaudit.config import load_settings
from secaudit.service.jobs import Job
from secaudit.service.telegram import Bot, TelegramAPI


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print(__doc__)
        return 2
    jid = int(sys.argv[1])
    settings = load_settings(Path("config/secaudit.yaml"))
    rows = [json.loads(x) for x in (Path(settings.runs_dir) / "_service" / "jobs.jsonl").read_text(encoding="utf-8").splitlines()]
    row = next((r for r in rows if r.get("id") == jid), None)
    if not row or row.get("status") != "done":
        print(f"Không có việc #{jid} đã xong trong jobs.jsonl")
        return 1
    job = Job(**{f.name: row.get(f.name) for f in fields(Job) if f.name in row})
    api = TelegramAPI(Path(settings.bot.token_file).expanduser().read_text(encoding="utf-8").strip())
    bot = Bot(api, None, settings.bot.owner_chat_id, log=print)    # type: ignore[arg-type] - tin "xong" không cần hàng đợi
    bot.say(f"↩️ Gửi lại kết quả việc #{jid} (tin trước bị Telegram từ chối vì quá dài).")
    bot.notify(job, "done")
    print(f"đã gửi lại kết quả việc #{jid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
