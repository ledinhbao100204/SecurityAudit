#!/bin/bash
# =============================================================================
# Cài Wazuh SCA cho lab từ auditor-01 bằng MỘT lệnh (thay cho làm tay theo docs/WAZUH.md).
#
#   cd ~/secaudit && source .venv/bin/activate
#   bash lab/scripts/wazuh/setup_wazuh.sh            # toàn bộ
#   bash lab/scripts/wazuh/setup_wazuh.sh --only ws-01,golden-01
#
# Script hỏi mật khẩu quản trị lab MỘT lần (tài khoản vu trên các VM), rồi qua SSH:
#   tools-01  : dừng Greenbone (lấy RAM), cài wazuh-manager (không indexer/dashboard), mở cổng nếu ufw bật
#   4 máy Linux: cài wazuh-agent trỏ về tools-01, khoá kho apt để không tự nâng cấp
#   ws-01     : chạy PowerShell qua SSH để cài agent Windows
# Cuối cùng gọi Wazuh API kiểm tra từng agent đã có kết quả SCA chưa (chờ tối đa 10 phút).
#
# CHỈ DÙNG TRONG LAB. Trước khi chạy: chụp snapshot "pre-wazuh" cho các VM.
# =============================================================================
set -u
ADMIN=vu
MANAGER=10.10.10.50
declare -A IP=([tools-01]=10.10.10.50 [web-01]=10.10.10.21 [golden-01]=10.10.10.22 [db-01]=10.10.10.31
               [jump-01]=10.10.10.41 [ws-01]=10.10.10.51)
LINUX=(web-01 golden-01 db-01 jump-01)
WIN_MSI="wazuh-agent-4.14.7-1.msi"
ONLY="tools-01,web-01,golden-01,db-01,jump-01,ws-01"
[ "${1:-}" = "--only" ] && ONLY="$2"
want() { [[ ",$ONLY," == *",$1,"* ]]; }

ok()   { printf '  \e[32m✓\e[0m %s\n' "$*"; }
bad()  { printf '  \e[31m✗\e[0m %s\n' "$*"; FAILED+=("$*"); }
step() { printf '\n\e[1m== %s ==\e[0m\n' "$*"; }
FAILED=()

command -v sshpass >/dev/null || { echo "Cần sshpass trên auditor-01: sudo apt-get install -y sshpass"; exit 1; }
PW="${LABPW:-}"
[ -n "$PW" ] || { read -rsp "Mật khẩu tài khoản '$ADMIN' trên các VM lab: " PW; echo; }
export SSHPASS="$PW"
SSHO=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 -o LogLevel=ERROR)

# Chạy lệnh trên máy Linux: thử khoá SSH trước (golden-01 tắt đăng nhập mật khẩu), không được thì dùng mật khẩu.
# Mật khẩu sudo đi qua stdin, không nằm trên dòng lệnh.
rsh() {  # rsh <ip> <script>
    local ip=$1 script=$2
    if ssh "${SSHO[@]}" -o BatchMode=yes "$ADMIN@$ip" true 2>/dev/null; then
        printf '%s\n' "$PW" | ssh "${SSHO[@]}" -o BatchMode=yes "$ADMIN@$ip" "sudo -S -p '' bash -c $(printf %q "$script")"
    else
        printf '%s\n' "$PW" | sshpass -e ssh "${SSHO[@]}" "$ADMIN@$ip" "sudo -S -p '' bash -c $(printf %q "$script")"
    fi
}

REPO='set -e
export DEBIAN_FRONTEND=noninteractive
for p in gnupg curl; do command -v $p >/dev/null || apt-get install -y -q -o DPkg::Lock::Timeout=900 $p >/dev/null; done
[ -s /usr/share/keyrings/wazuh.gpg ] || curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import 2>/dev/null
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
# chỉ làm mới kho Wazuh (mirror Ubuntu có lúc treo), có timeout
apt-get update -q -o DPkg::Lock::Timeout=900 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o Acquire::Retries=2 \
  -o Dir::Etc::sourcelist=sources.list.d/wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null'

# ---------------------------------------------------------------------------
if want tools-01; then
    step "tools-01: Wazuh manager"
    rsh "${IP[tools-01]}" "$REPO
ids=\$(docker ps -q --filter label=com.docker.compose.project=greenbone 2>/dev/null); [ -n \"\$ids\" ] && docker stop \$ids >/dev/null && echo 'đã dừng Greenbone'
dpkg -s wazuh-manager >/dev/null 2>&1 || apt-get install -y -q -o DPkg::Lock::Timeout=900 -o Acquire::http::Timeout=30 wazuh-manager >/dev/null
systemctl daemon-reload; systemctl enable --now wazuh-manager >/dev/null 2>&1
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
if ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow from 10.10.10.0/24 to any port 1514,1515 proto tcp >/dev/null; ufw allow from 10.10.10.10 to any port 55000 proto tcp >/dev/null; echo 'đã mở 1514,1515,55000 trên ufw'
fi
for i in \$(seq 1 30); do ss -tln | grep -q ':55000 ' && break; sleep 2; done
ss -tln | grep -E ':(1514|1515|55000) ' | awk '{print \"   cổng\", \$4}'
free -h | awk '/Mem/{print \"   RAM còn trống:\", \$7}'" && ok "manager chạy trên tools-01" || bad "tools-01: cài manager lỗi"
fi

# ---------------------------------------------------------------------------
for h in "${LINUX[@]}"; do
    want "$h" || continue
    step "$h: Wazuh agent"
    rsh "${IP[$h]}" "$REPO
dpkg -s wazuh-agent >/dev/null 2>&1 || WAZUH_MANAGER=$MANAGER WAZUH_AGENT_NAME=$h apt-get install -y -q -o DPkg::Lock::Timeout=900 -o Acquire::http::Timeout=30 wazuh-agent >/dev/null
systemctl daemon-reload; systemctl enable --now wazuh-agent >/dev/null 2>&1
sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
systemctl is-active wazuh-agent" && ok "$h: agent đang chạy" || bad "$h: cài agent lỗi (golden-01 cần khoá SSH của auditor trong authorized_keys của $ADMIN)"
done

# ---------------------------------------------------------------------------
if want ws-01; then
    step "ws-01: Wazuh agent cho Windows (qua SSH + PowerShell)"
    PS="\$ProgressPreference='SilentlyContinue'; \$ErrorActionPreference='Stop';
if (-not (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)) {
  Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/$WIN_MSI -OutFile \$env:TEMP\\wazuh-agent.msi;
  Start-Process msiexec.exe -Wait -ArgumentList '/i', \"\$env:TEMP\\wazuh-agent.msi\", '/q', 'WAZUH_MANAGER=$MANAGER', 'WAZUH_AGENT_NAME=ws-01' }
Start-Sleep 5; Start-Service -Name WazuhSvc; (Get-Service -Name WazuhSvc).Status"
    ENC=$(printf '%s' "$PS" | iconv -t UTF-16LE | base64 -w0)
    sshpass -e ssh "${SSHO[@]}" "$ADMIN@${IP[ws-01]}" "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $ENC" \
        && ok "ws-01: agent đang chạy" || bad "ws-01: cài agent lỗi (nếu báo 404 thì đổi WIN_MSI theo bản mới nhất)"
fi

# ---------------------------------------------------------------------------
step "Chờ SCA chạy lần đầu (tối đa 10 phút)"
mkdir -p ~/.config/secaudit
[ -s ~/.config/secaudit/wazuh_api ] || { echo "wazuh" > ~/.config/secaudit/wazuh_api; chmod 600 ~/.config/secaudit/wazuh_api; }
python3 - <<'PY'
import sys, time
from pathlib import Path
try:
    from secaudit.wazuh import WazuhAPI, WazuhError
except ImportError:
    sys.exit("  (bỏ qua kiểm tra: chạy script trong ~/secaudit đã kích hoạt .venv)")
pw = Path("~/.config/secaudit/wazuh_api").expanduser().read_text().strip()
deadline = time.time() + 600
while True:
    try:
        api = WazuhAPI("https://10.10.10.50:55000", "wazuh", pw)
        agents = [a for a in api.items("/agents") if a["id"] != "000"]
        rows = []
        for a in agents:
            pols = api.items(f"/sca/{a['id']}")
            rows.append((a.get("name"), a.get("status"), ", ".join(f"{p['policy_id']} {p.get('score')}%" for p in pols)))
        done = agents and all(r[2] for r in rows)
        if done or time.time() > deadline:
            for n, st, p in rows:
                print(f"  {n:<10} {st:<12} {p or 'CHƯA CÓ KẾT QUẢ SCA'}")
            sys.exit(0 if done else 1)
        print(f"  {sum(1 for r in rows if r[2])}/{len(rows)} agent đã có SCA, chờ thêm…", flush=True)
    except WazuhError as e:
        if time.time() > deadline:
            sys.exit(f"  Wazuh API lỗi: {e}")
        print(f"  API chưa sẵn sàng ({str(e)[:80]}), chờ…", flush=True)
    time.sleep(30)
PY
SCA=$?

step "Kết quả"
[ ${#FAILED[@]} -eq 0 ] && [ $SCA -eq 0 ] && ok "Xong. Tiếp theo: secaudit import-wazuh runs/<RUN>" \
    || { for f in "${FAILED[@]}"; do echo "  - $f"; done; echo "  Chụp màn hình gửi lại để xử lý."; }
unset PW SSHPASS
