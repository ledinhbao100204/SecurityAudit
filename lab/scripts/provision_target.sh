#!/bin/bash
# =============================================================================
# Đăng ký một máy đích để auditor-01 kiểm tra được.  Chạy bằng root trên MỖI máy đích.
#
#   sudo ./provision_target.sh --pubkey secaudit_ed25519.pub [--from 10.10.10.10]
#
# Tạo ra mô hình đặc quyền tối thiểu:
#   * user hệ thống "secaudit", mật khẩu bị khoá (chỉ vào được bằng SSH key)
#   * authorized_keys dùng "restrict" + forced command: khoá này CHỈ chạy được
#     đúng một lệnh là helper thu thập, không shell, không pty, không forwarding,
#     và chỉ chấp nhận kết nối xuất phát từ IP của auditor-01
#   * sudoers cho phép chạy đúng helper đó với quyền root, KHÔNG được truyền tham số
#   * helper do root sở hữu, người khác không sửa được
# Kể cả khi khoá của auditor bị lộ, kẻ tấn công chỉ đọc được đúng dữ liệu audit.
# =============================================================================
set -euo pipefail

PUBKEY=""
FROM="10.10.10.10"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HELPER_SRC="${SCRIPT_DIR}/../../src/secaudit/helper/collect.sh"
HELPER_DST="/usr/local/lib/secaudit/collect"
AUDIT_USER="secaudit"
AUDIT_HOME="/var/lib/secaudit"

usage() { sed -n '2,8p' "$0"; exit 1; }
while [ $# -gt 0 ]; do
    case "$1" in
        --pubkey) PUBKEY="$2"; shift 2 ;;
        --from)   FROM="$2"; shift 2 ;;
        --helper) HELPER_SRC="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Tham số lạ: $1"; usage ;;
    esac
done

[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng root (sudo)."; exit 1; }
[ -f "$PUBKEY" ] || { echo "Không thấy file public key: '$PUBKEY'"; usage; }
[ -f "$HELPER_SRC" ] || { echo "Không thấy helper: $HELPER_SRC (dùng --helper <đường dẫn collect.sh>)"; exit 1; }
grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)' "$PUBKEY" || { echo "File $PUBKEY không giống public key SSH"; exit 1; }

echo "[1/5] Cài helper chỉ-đọc vào ${HELPER_DST}"
install -D -o root -g root -m 0755 "$HELPER_SRC" "$HELPER_DST"
bash -n "$HELPER_DST"

# Lynis: nguồn kiểm tra độc lập thứ hai, helper gọi nếu có cài (không bắt buộc)
if ! command -v lynis >/dev/null 2>&1; then
    echo "      Cài Lynis (nguồn kiểm tra bổ sung)"
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -q lynis >/dev/null \
        || echo "      CẢNH BÁO: không cài được Lynis; secaudit vẫn chạy, chỉ thiếu nguồn Lynis."
fi

echo "[2/5] Tạo user hệ thống ${AUDIT_USER} (mật khẩu bị khoá)"
if ! id "$AUDIT_USER" >/dev/null 2>&1; then
    useradd --system --create-home --home-dir "$AUDIT_HOME" --shell /bin/sh \
            --comment "secaudit read-only collector" "$AUDIT_USER"
fi
passwd -l "$AUDIT_USER" >/dev/null

case "$FROM" in
    127.*|localhost|"") echo "DỪNG: --from '${FROM}' là địa chỉ loopback, auditor sẽ không thu thập được."; exit 1 ;;
esac
echo "[3/5] Cài authorized_keys với forced command, giới hạn nguồn ${FROM}"
install -d -o "$AUDIT_USER" -g "$AUDIT_USER" -m 0700 "${AUDIT_HOME}/.ssh"
KEY="$(grep -E '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)' "$PUBKEY" | head -n 1)"
printf 'restrict,from="%s",command="sudo -n %s" %s\n' "$FROM" "$HELPER_DST" "$KEY" \
    > "${AUDIT_HOME}/.ssh/authorized_keys"
chown "$AUDIT_USER:$AUDIT_USER" "${AUDIT_HOME}/.ssh/authorized_keys"
chmod 0600 "${AUDIT_HOME}/.ssh/authorized_keys"

echo "[4/5] Cấp sudo cho đúng một lệnh, không tham số"
TMP="$(mktemp)"
printf '%s ALL=(root) NOPASSWD: %s ""\n' "$AUDIT_USER" "$HELPER_DST" > "$TMP"
visudo -cf "$TMP" >/dev/null
install -o root -g root -m 0440 "$TMP" "/etc/sudoers.d/${AUDIT_USER}"
rm -f "$TMP"

echo "[5/5] Tự kiểm tra"
if sudo -u "$AUDIT_USER" sudo -n "$HELPER_DST" | tail -n 1 | grep -q '@@SECAUDIT-DONE@@'; then
    echo "  OK: helper chạy được qua sudo, output đầy đủ."
else
    echo "  LỖI: helper không chạy được qua sudo."; exit 1
fi
if grep -RqiE '^\s*(AllowUsers|AllowGroups)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
    echo "  CẢNH BÁO: sshd đang dùng AllowUsers/AllowGroups - nhớ thêm '${AUDIT_USER}' vào đó."
fi
command -v ss >/dev/null || echo "  CẢNH BÁO: thiếu lệnh ss (apt install iproute2) - rule về cổng sẽ báo lỗi thu thập."

echo
echo "Xong: $(hostname) đã sẵn sàng để auditor-01 thu thập."
