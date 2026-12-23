#!/bin/bash
# =============================================================================
# Dựng toàn bộ kịch bản lab từ auditor-01 bằng MỘT lệnh:
#
#   cd ~/secaudit && bash lab/scripts/lab_up.sh              # cả 4 máy đích
#   cd ~/secaudit && bash lab/scripts/lab_up.sh db-01         # chỉ một máy
#
# Với mỗi máy đích, script:
#   0. Hỏi mật khẩu sudo MỘT lần cho tất cả máy đích
#   1. Cài khoá SSH quản trị của auditor (chỉ hỏi mật khẩu với máy chưa có khoá)
#   2. Chép helper + script sang máy đích
#   3. Đăng ký máy cho secaudit (provision_target.sh)
#   4. Chạy kịch bản của máy: cài lỗi (web-01, db-01, jump-01) hoặc hardening (golden-01)
#      (provision cũng cài Lynis làm nguồn kiểm tra bổ sung)
#   5. Ghi host key của máy vào danh sách máy tin cậy của secaudit
#   6. Thử thu thập bằng khoá audit
# Nhật ký từng máy: ~/secaudit/lab-logs/<máy>.log
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$(pwd)"

# User quản trị trên 4 máy đích (đặt lúc cài máy mẫu). auditor-01 có thể dùng username khác.
ADMIN="${ADMIN:-vu}"
ALL=(web-01 golden-01 db-01 jump-01)
declare -A SCENARIO=(
    [web-01]="lab/scripts/inject/web-01.sh"
    [golden-01]="lab/scripts/harden/golden-01.sh"
    [db-01]="lab/scripts/inject/db-01.sh"
    [jump-01]="lab/scripts/inject/jump-01.sh"
)
AUDIT_KEY="$HOME/.ssh/secaudit_ed25519"
ADMIN_KEY="$HOME/.ssh/id_ed25519"
KNOWN="$HOME/.config/secaudit/known_hosts"
LOGS="$ROOT/lab-logs"

if [ $# -gt 0 ]; then TARGETS=("$@"); else TARGETS=("${ALL[@]}"); fi
for h in "${TARGETS[@]}"; do
    [ -n "${SCENARIO[$h]:-}" ] || { echo "Máy không hợp lệ: $h (hợp lệ: ${ALL[*]})"; exit 1; }
done

[ "$(hostname)" = "auditor-01" ] || { echo "Chạy script này trên auditor-01 (máy hiện tại: $(hostname))."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Không chạy bằng sudo/root. Chạy bằng user thường: bash $0"; exit 1; }
[ -f "${AUDIT_KEY}.pub" ] || { echo "Chưa có khoá audit. Chạy trước:  bash lab/scripts/setup_auditor.sh"; exit 1; }
mkdir -p "$LOGS" "$(dirname "$KNOWN")"
if [ ! -f "$ADMIN_KEY" ]; then
    echo "Tạo khoá SSH quản trị cho auditor-01 (khác khoá audit)"
    ssh-keygen -q -t ed25519 -N "" -C "admin@auditor-01" -f "$ADMIN_KEY"
fi

# Tra IP theo /etc/hosts nhưng BỎ QUA địa chỉ loopback: trên auditor-01, /etc/hosts có cả
# "127.0.1.1 auditor-01" lẫn "10.10.10.10 auditor-01"; getent sẽ trả về 127.0.1.1 (sai).
ip_of() {
    local a
    a="$(awk -v h="$1" '$1 !~ /^127\./ && $1 !~ /:/ { for (i = 2; i <= NF; i++) if ($i == h) { print $1; exit } }' /etc/hosts)"
    [ -n "$a" ] || a="$(getent ahostsv4 "$1" | awk '$1 !~ /^127\./ {print $1; exit}')"
    printf '%s' "$a"
}
AUDITOR_IP="$(ip_of auditor-01)"
case "$AUDITOR_IP" in
    ""|127.*) echo "LỖI: không xác định được IP LAN của auditor-01 (nhận '${AUDITOR_IP}'). Kiểm tra /etc/hosts."; exit 1 ;;
esac
echo "IP của auditor-01 (nguồn được phép thu thập): ${AUDITOR_IP}"

# Hỏi mật khẩu sudo MỘT lần, dùng cho mọi máy đích (chỉ giữ trong bộ nhớ của script)
read -rsp "Mật khẩu sudo của ${ADMIN} trên các máy đích (nhập một lần cho cả ${#TARGETS[@]} máy): " SUDO_PASS; echo
[ -n "$SUDO_PASS" ] || { echo "Chưa nhập mật khẩu."; exit 1; }

summary=()
for h in "${TARGETS[@]}"; do
    echo
    echo "================================================================"
    echo " ${h}  (${SCENARIO[$h]})"
    echo "================================================================"
    IP="$(ip_of "$h")"
    [ -n "$IP" ] || { echo "Không phân giải được tên $h. Kiểm tra /etc/hosts (chạy lại vm_init.sh trên auditor-01)."; exit 1; }
    if ! ping -c 1 -W 2 "$IP" >/dev/null 2>&1; then
        echo "LỖI: không ping được $h ($IP). Máy đã bật và đã chạy vm_init.sh chưa?"
        summary+=("$h: LỖI - không kết nối được"); continue
    fi

    echo "[1/6] Cài khoá quản trị (nếu được hỏi, nhập mật khẩu của ${ADMIN} trên ${h})"
    if ! ssh-copy-id -i "${ADMIN_KEY}.pub" -o StrictHostKeyChecking=accept-new "${ADMIN}@${h}"; then
        summary+=("$h: LỖI - không cài được khoá quản trị (sai mật khẩu?)"); continue
    fi

    echo "[2/6] Chép helper và script sang ${h}:/tmp/secaudit-lab"
    ssh "${ADMIN}@${h}" 'rm -rf /tmp/secaudit-lab && mkdir -p /tmp/secaudit-lab'
    scp -q lab/scripts/provision_target.sh src/secaudit/helper/collect.sh "${AUDIT_KEY}.pub" \
        "${SCENARIO[$h]}" "${ADMIN}@${h}:/tmp/secaudit-lab/"

    echo "[3/6][4/6] Đăng ký + chạy kịch bản (dùng mật khẩu sudo đã nhập)"
    SCRIPT="$(basename "${SCENARIO[$h]}")"
    # sudo -S đọc mật khẩu từ dòng đầu của stdin; -p '' để không in lời nhắc
    if ssh "${ADMIN}@${h}" "sudo -S -p '' bash -c 'set -e; cd /tmp/secaudit-lab; \
            bash provision_target.sh --pubkey secaudit_ed25519.pub --helper collect.sh --from ${AUDITOR_IP}; \
            echo; echo \"----- kịch bản ${SCRIPT} -----\"; bash ${SCRIPT}; echo @@LAB-SCENARIO-OK@@'" \
            <<< "$SUDO_PASS" 2>&1 | tee "$LOGS/${h}.log"; then
        :
    fi
    if grep -q "incorrect password\|Sorry, try again" "$LOGS/${h}.log"; then
        summary+=("$h: LỖI - sai mật khẩu sudo"); continue
    fi
    if ! grep -q "@@LAB-SCENARIO-OK@@" "$LOGS/${h}.log"; then
        summary+=("$h: LỖI ở bước đăng ký/kịch bản - xem $LOGS/${h}.log"); continue
    fi

    echo "[5/6] Ghi host key của ${h} (${IP}) cho secaudit"
    ssh-keygen -R "$IP" -f "$KNOWN" >/dev/null 2>&1 || true
    # Kịch bản vừa reload/restart sshd nên thử lại vài lần; không để lỗi ở đây dừng cả script
    # Đánh giá theo nội dung trả về (dòng không bắt đầu bằng #), không dựa vào mã thoát
    got=0
    for try in 1 2 3 4 5 6; do
        KEYS="$(ssh-keyscan -T 5 -t ed25519 "$IP" 2>/dev/null | grep -v '^#' || true)"
        if [ -n "$KEYS" ]; then printf '%s\n' "$KEYS" >> "$KNOWN"; got=1; break; fi
        sleep 5
    done
    # Dự phòng: nếu không quét được thì bước 6 tự ghi nhận host key ở lần kết nối đầu (accept-new)
    [ "$got" = 1 ] || echo "  Chưa quét được host key; bước 6 sẽ tự ghi nhận khi kết nối."

    echo "[6/6] Thử thu thập bằng khoá audit"
    if ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN" \
           -o IdentitiesOnly=yes -i "$AUDIT_KEY" "secaudit@${IP}" true 2>/dev/null | tail -n 1 | grep -q '@@SECAUDIT-DONE@@'; then
        summary+=("$h: OK")
    else
        summary+=("$h: LỖI - khoá audit chưa thu thập được (xem phần Gỡ lỗi)")
    fi
done

echo
echo "======================= TỔNG KẾT ======================="
for line in "${summary[@]}"; do echo "  $line"; done
echo "========================================================="
echo "Bước tiếp theo:"
echo "  source .venv/bin/activate"
echo "  secaudit run --ground-truth lab/ground_truth.csv --chains lab/expected_chains.yaml"
