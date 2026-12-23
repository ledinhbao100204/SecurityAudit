#!/bin/bash
# =============================================================================
# CÀI LỖI CÓ CHỦ ĐÍCH cho jump-01 theo lab/ground_truth.csv (GT-11 .. GT-13)
# CHỈ CHẠY TRÊN VM LAB.
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng root (sudo)."; exit 1; }
[ "$(hostname)" = "jump-01" ] || { echo "Script này dành cho jump-01 (hostname hiện tại: $(hostname))."; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "[GT-11] User 'ops' được sudo NOPASSWD: ALL"
id ops >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Operations (lab)" ops
passwd -l ops >/dev/null                      # ops chỉ dùng SSH key
TMP="$(mktemp)"
echo 'ops ALL=(ALL) NOPASSWD: ALL' > "$TMP"
visudo -cf "$TMP" >/dev/null && install -o root -g root -m 0440 "$TMP" /etc/sudoers.d/ops
rm -f "$TMP"

echo "[GT-12] Tài khoản cũ 'olddev' còn mật khẩu, chưa từng đăng nhập, không bị khoá"
id olddev >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Former developer (lab)" olddev
echo 'olddev:Lab-OldDev-2023!' | chpasswd
usermod -U olddev 2>/dev/null || true

echo "[GT-13] Không có auditd"
if systemctl list-unit-files auditd.service >/dev/null 2>&1; then
    systemctl disable --now auditd 2>/dev/null || true
fi

echo "[ngữ cảnh] ufw bật, chỉ mở SSH"
apt-get -o DPkg::Lock::Timeout=600 install -y -q ufw >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw --force enable

echo "Xong."
