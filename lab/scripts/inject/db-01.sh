#!/bin/bash
# =============================================================================
# CÀI LỖI CÓ CHỦ ĐÍCH cho db-01 theo lab/ground_truth.csv (GT-06 .. GT-10)
# CHỈ CHẠY TRÊN VM LAB.
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng root (sudo)."; exit 1; }
[ "$(hostname)" = "db-01" ] || { echo "Script này dành cho db-01 (hostname hiện tại: $(hostname))."; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "[chuẩn bị] Cài PostgreSQL, pwquality, telnet"
apt-get -o DPkg::Lock::Timeout=600 update -q
apt-get -o DPkg::Lock::Timeout=600 install -y -q postgresql libpam-pwquality inetutils-inetd inetutils-telnetd ufw

PGV="$(ls /etc/postgresql | sort -V | tail -n 1)"
CONF="/etc/postgresql/${PGV}/main"

echo "[GT-06] PostgreSQL lắng nghe trên mọi interface"
sed -i -E "s/^#?\s*listen_addresses\s*=.*/listen_addresses = '*'/" "${CONF}/postgresql.conf"

echo "[GT-07] pg_hba.conf dùng trust cho cả dải mạng lab"
grep -qE '^host\s+all\s+all\s+10\.10\.10\.0/24\s+trust' "${CONF}/pg_hba.conf" \
    || echo "host    all             all             10.10.10.0/24           trust" >> "${CONF}/pg_hba.conf"
systemctl restart postgresql

echo "[GT-08] Độ dài mật khẩu tối thiểu 6"
if grep -qE '^\s*#?\s*minlen' /etc/security/pwquality.conf; then
    sed -i -E 's/^\s*#?\s*minlen\s*=.*/minlen = 6/' /etc/security/pwquality.conf
else
    echo 'minlen = 6' >> /etc/security/pwquality.conf
fi

echo "[GT-09] Mật khẩu không hết hạn (PASS_MAX_DAYS 99999 - mặc định)"
sed -i -E 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t99999/' /etc/login.defs

echo "[GT-10] Bật dịch vụ telnet qua inetd"
systemctl enable --now inetutils-inetd

echo "[ngữ cảnh] ufw bật, chỉ mở SSH và PostgreSQL (telnet vẫn chạy nhưng bị chặn từ ngoài)"
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 5432/tcp
ufw --force enable

echo
ss -tlnp | grep -E ':(5432|23)\b' || true
echo "Xong."
