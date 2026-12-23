#!/bin/bash
# =============================================================================
# CÀI LỖI CÓ CHỦ ĐÍCH cho web-01 theo lab/ground_truth.csv (GT-01 .. GT-05)
# CHỈ CHẠY TRÊN VM LAB. Không bao giờ chạy trên máy thật.
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng root (sudo)."; exit 1; }
[ "$(hostname)" = "web-01" ] || { echo "Script này dành cho web-01 (hostname hiện tại: $(hostname))."; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "[chuẩn bị] Cài nginx"
apt-get -o DPkg::Lock::Timeout=600 update -q
apt-get -o DPkg::Lock::Timeout=600 install -y -q nginx

echo "[GT-01, GT-02] SSH cho root đăng nhập và cho xác thực bằng mật khẩu"
cat > /etc/ssh/sshd_config.d/00-lab-inject.conf <<'EOF'
# LAB INJECT GT-01, GT-02
PermitRootLogin yes
PasswordAuthentication yes
EOF
sshd -t && { systemctl reload ssh 2>/dev/null || systemctl restart ssh; }

echo "[GT-03] Tắt firewall host"
if command -v ufw >/dev/null; then ufw --force disable; fi

echo "[GT-04] Nginx lộ phiên bản (server_tokens on)"
if grep -qE '^\s*#?\s*server_tokens' /etc/nginx/nginx.conf; then
    sed -i -E 's/^\s*#?\s*server_tokens\s+\S+;/\tserver_tokens on;/' /etc/nginx/nginx.conf
else
    sed -i '/^\s*http\s*{/a \\tserver_tokens on;' /etc/nginx/nginx.conf
fi
nginx -t && systemctl reload nginx

echo "[GT-05] Đưa openssl về bản phát hành gốc (chưa vá) để có cập nhật bảo mật đang chờ"
REL="$(. /etc/os-release && echo "$VERSION_CODENAME")"
V_OPENSSL="$(apt-cache madison openssl | awk -v r="$REL/main" '$0 ~ r" " || $0 ~ r"$" {print $3}' | tail -n 1)"
V_LIBSSL="$(apt-cache madison libssl3t64 | awk -v r="$REL/main" '$0 ~ r" " || $0 ~ r"$" {print $3}' | tail -n 1)"
if [ -n "$V_OPENSSL" ] && [ -n "$V_LIBSSL" ]; then
    apt-get -o DPkg::Lock::Timeout=600 install -y -q --allow-downgrades "openssl=${V_OPENSSL}" "libssl3t64=${V_LIBSSL}"
    apt-mark hold openssl libssl3t64 >/dev/null     # tránh unattended-upgrades vá lại trước buổi demo
else
    echo "  Không tìm được bản gốc; GT-05 phụ thuộc việc máy chưa được apt upgrade."
fi
apt list --upgradable 2>/dev/null | grep -- -security || echo "  CẢNH BÁO: chưa thấy bản cập nhật bảo mật đang chờ."

echo
echo "Xong. Gỡ hold sau khi demo:  sudo apt-mark unhold openssl libssl3t64"
