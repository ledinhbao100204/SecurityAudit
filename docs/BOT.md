# Bot Telegram và kiểm toán tự động khi có cảnh báo Wazuh

`secaudit bot` là dịch vụ nền chạy trên auditor-01, gồm ba phần dùng chung một hàng đợi:

- **Bot Telegram**: chủ bot ra lệnh từ điện thoại (`/quet`, `/phantich`, `/baocao`, `/may`, `/trangthai`).
- **Điểm nhận cảnh báo**: Wazuh manager gửi cảnh báo (vd brute-force SSH) tới `http://10.10.10.10:8787/wazuh`;
  secaudit tự thu thập lại, chạy agent kèm sự kiện đó và báo kết quả về Telegram.
- **Hàng đợi**: mỗi lúc chạy một việc; trần chi phí API mỗi ngày (`bot.daily_budget_usd`); mỗi máy chỉ bị cảnh báo kích
  hoạt một lần trong `bot.alert_cooldown_min` phút.

Bot dùng long polling (auditor gọi ra Telegram), không cần mở cổng vào. Chỉ điểm nhận cảnh báo mở cổng 8787, và chỉ nhận
từ tools-01 (10.10.10.50) kèm khoá bí mật.

---

## 1. Tạo bot và lưu token (5 phút)

1. Trên Telegram, nhắn **@BotFather**: `/newbot`, đặt tên (vd `secaudit lab`) và username (vd `secaudit_vu_bot`).
   BotFather trả về một token dạng `123456:ABC...`. **Không dán token vào chat với ai, kể cả Claude.**
2. Trên auditor-01, lưu token (không hiện ra màn hình):

```bash
read -rsp "Token bot Telegram: " T; echo "$T" > ~/.config/secaudit/telegram; unset T; chmod 600 ~/.config/secaudit/telegram
cd ~/secaudit && source .venv/bin/activate
secaudit bot --check
```

Ra dòng `Bot @... sẵn sàng; chủ sở hữu: CHƯA CẤU HÌNH` là token đúng.

## 2. Lấy chat id và khai báo chủ bot

```bash
secaudit bot          # chạy tạm
```

Mở bot trên Telegram, nhắn `/start`. Bot trả lời *"Bot này chỉ nhận lệnh từ chủ sở hữu. (chat id của bạn: 123456789)"*.
Bấm Ctrl+C dừng bot, rồi sửa `config/secaudit.yaml`:

```yaml
bot:
  owner_chat_id: 123456789                       # số vừa nhận
  daily_budget_usd: 1.0
  openvas_xml: /home/b22dcat316/openvas.xml      # XML OpenVAS đã xuất (gắn lại vào mỗi lần quét mới); để "" nếu không dùng
  wazuh_api: https://10.10.10.50:55000           # để "" nếu chưa có Wazuh
```

Chạy lại `secaudit bot --check`: điện thoại nhận được "🟢 Kết nối thành công".

## 3. Chạy bot lâu dài trong tmux

```bash
tmux new -d -s bot 'cd ~/secaudit && . .venv/bin/activate && mkdir -p runs/_service && secaudit bot 2>&1 | tee -a runs/_service/bot.log'
tmux attach -t bot      # xem log; thoát mà không dừng bot: Ctrl+B rồi D
```

Thử trên Telegram: `/help`, `/may`, `/quet`, rồi `/phantich` (Haiku, khoảng 0,05 USD).

## 4. Nhận cảnh báo từ Wazuh (sau khi đã cài Wazuh theo docs/WAZUH.md)

**Trên auditor-01**: tạo khoá bí mật dùng chung, bật điểm nhận:

```bash
openssl rand -hex 24 > ~/.config/secaudit/hook_secret && chmod 600 ~/.config/secaudit/hook_secret
cat ~/.config/secaudit/hook_secret      # chép chuỗi này sang bước tools-01 (gõ tay hoặc copy qua SSH, không dán vào chat)
sudo ufw status | grep -q active && sudo ufw allow from 10.10.10.50 to any port 8787 proto tcp
```

Thêm vào `config/secaudit.yaml` phần `bot`: `hook_bind: 10.10.10.10:8787`, rồi khởi động lại bot (tmux: Ctrl+C, chạy lại).

**Trên tools-01**: cài script integration và khai báo trong Wazuh:

```bash
# chép lab/scripts/wazuh/custom-secaudit từ auditor sang tools-01 trước (scp), rồi:
sudo install -o root -g wazuh -m 750 custom-secaudit /var/ossec/integrations/custom-secaudit
sudo nano /var/ossec/etc/ossec.conf
```

Thêm khối sau vào trong `<ossec_config>` (thay `KHOA_BI_MAT` bằng chuỗi ở trên):

```xml
<integration>
  <name>custom-secaudit</name>
  <hook_url>http://10.10.10.10:8787/wazuh</hook_url>
  <api_key>KHOA_BI_MAT</api_key>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```

```bash
sudo systemctl restart wazuh-manager
```

## 5. Thử trọn vòng: tấn công → cảnh báo → kiểm toán → báo cáo

Giả lập dò mật khẩu SSH vào web-01 (từ tools-01, chỉ trong lab):

```bash
sudo apt-get install -y sshpass
for i in $(seq 1 12); do sshpass -p 'sai-mat-khau' ssh -o StrictHostKeyChecking=no -o PubkeyAuthentication=no \
  root@10.10.10.21 true 2>/dev/null; done
```

Trong vòng 1–2 phút: Wazuh sinh cảnh báo brute-force SSH (rule 5763, mức 10) → điện thoại nhận "⚠️ Wazuh cảnh báo trên
web-01…" → khoảng 2–4 phút sau nhận kết quả: agent chỉ ra PermitRootLogin, PasswordAuthentication và firewall tắt trên
web-01 là các điểm yếu đang bị lợi dụng, kèm việc cần làm ngay và file `bao_cao.html` (có khung "Kiểm toán do cảnh báo
SIEM kích hoạt" ở đầu).

Điểm đáng nói khi demo: chính sách luồng mạng chỉ cho Internet vào web-01 qua 80/443, nhưng cuộc dò SSH vẫn tới được
vì firewall trên máy đang tắt (GT-03), đúng loại liên hệ "sự kiện ↔ cấu hình" mà agent phải tìm ra.

Không thấy cảnh báo? Trên tools-01: `sudo tail -f /var/ossec/logs/alerts/alerts.log` (có cảnh báo chưa) và
`sudo tail -f /var/ossec/logs/ossec.log | grep -i integrat` (integration có gọi được không). Trên auditor: log của bot
có dòng `[hook] ...`.
