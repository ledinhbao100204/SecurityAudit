#!/bin/bash
# =============================================================================
# HARDENING golden-01 để ĐẠT TOÀN BỘ bộ rule secaudit (máy đối chứng).
# Mọi rule "không đạt" trên máy này sau khi chạy script = cảnh báo sai cần điều tra.
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng root (sudo)."; exit 1; }
[ "$(hostname)" = "golden-01" ] || { echo "Script này dành cho golden-01 (hostname hiện tại: $(hostname))."; exit 1; }
export DEBIAN_FRONTEND=noninteractive

# Chống tự khoá: phải có ít nhất một tài khoản quản trị đã có SSH key
ADMIN_KEYS=$(find /home -maxdepth 3 -path '*/.ssh/authorized_keys' -size +0 2>/dev/null | wc -l)
if [ "$ADMIN_KEYS" -eq 0 ]; then
    echo "DỪNG: chưa có tài khoản nào trong /home có ~/.ssh/authorized_keys."
    echo "Chép SSH key của bạn lên trước (ssh-copy-id), vì script sẽ tắt đăng nhập bằng mật khẩu."
    exit 1
fi

echo "[PKG-001, PKG-002] Cập nhật đầy đủ và bật vá tự động"
apt-get -o DPkg::Lock::Timeout=600 update -q
apt-get -o DPkg::Lock::Timeout=600 upgrade -y -q
apt-get -o DPkg::Lock::Timeout=600 install -y -q nginx ufw auditd audispd-plugins libpam-pwquality unattended-upgrades iproute2
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

echo "[SSH-001..007] Cấu hình sshd"
cat > /etc/ssh/sshd_config.d/00-hardening.conf <<'EOF'
# secaudit golden baseline - được đọc trước 50-cloud-init.conf nên giá trị ở đây thắng
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 4
X11Forwarding no
LoginGraceTime 60
EOF
sshd -t && { systemctl reload ssh 2>/dev/null || systemctl restart ssh; }

echo "[FW-001] ufw: chặn mặc định chiều vào, mở SSH và web"
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80,443/tcp
ufw --force enable

echo "[WEB-001] nginx ẩn phiên bản"
if grep -qE '^\s*#?\s*server_tokens' /etc/nginx/nginx.conf; then
    sed -i -E 's/^\s*#?\s*server_tokens\s+\S+;/\tserver_tokens off;/' /etc/nginx/nginx.conf
else
    sed -i '/^\s*http\s*{/a \\tserver_tokens off;' /etc/nginx/nginx.conf
fi
nginx -t && systemctl reload nginx

echo "[PWD-001] Mật khẩu tối thiểu 14 ký tự"
mkdir -p /etc/security/pwquality.conf.d
echo 'minlen = 14' > /etc/security/pwquality.conf.d/50-secaudit.conf
grep -q pam_pwquality /etc/pam.d/common-password || pam-auth-update --enable pwquality --package

echo "[PWD-002] Tuổi mật khẩu tối đa 365 ngày (login.defs + tài khoản hiện có)"
sed -i -E 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs
awk -F: '$3 >= 1000 && $3 != 65534 && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd | while read -r u; do
    if [ "$(passwd -S "$u" | awk '{print $2}')" = "P" ]; then chage -M 365 "$u"; fi
done

echo "[PWD-003] Băm mật khẩu bằng yescrypt"
sed -i -E 's/^ENCRYPT_METHOD.*/ENCRYPT_METHOD YESCRYPT/' /etc/login.defs

echo "[LOG-001, LOG-002] auditd và journald bền vững"
systemctl enable --now auditd
mkdir -p /etc/systemd/journald.conf.d /var/log/journal
printf '[Journal]\nStorage=persistent\n' > /etc/systemd/journald.conf.d/60-secaudit.conf
systemctl restart systemd-journald

echo "[OS-002, OS-003] sysctl"
cat > /etc/sysctl.d/60-secaudit.conf <<'EOF'
kernel.randomize_va_space = 2
net.ipv4.ip_forward = 0
EOF
sysctl --system >/dev/null

echo "[FS-001] Quyền file shadow"
chown root:shadow /etc/shadow /etc/gshadow
chmod 640 /etc/shadow /etc/gshadow

echo
echo "Xong. Chạy secaudit trên golden-01: mọi rule áp dụng phải ĐẠT."
