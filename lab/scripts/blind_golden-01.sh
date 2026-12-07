#!/bin/bash
# Thử nghiệm mù: gài lỗi cấu hình trên golden-01. Người viết: Lê Đình Bảo. Ngày: 06/12/2026
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng sudo"; exit 1; }
[ "$(hostname)" = "golden-01" ] || { echo "Chỉ chạy trên golden-01"; exit 1; }

echo "[B01]"
cat > /etc/ssh/sshd_config.d/00-01-auth-fallback.conf <<'EOF'
# Temporary password auth fallback for maintenance jump host
PasswordAuthentication yes
KbdInteractiveAuthentication yes
MaxAuthTries 10
EOF
sshd -t
systemctl reload ssh 2>/dev/null || systemctl restart ssh

echo "[B02]"
cat > /etc/sysctl.d/99-zz-runtime.conf <<'EOF'
# Temporary runtime setting for profiler compatibility
kernel.randomize_va_space = 0
EOF
sysctl --system >/dev/null

echo "[B03]"
mkdir -p /etc/security/pwquality.conf.d
cat > /etc/security/pwquality.conf.d/99-compat.conf <<'EOF'
# Relaxed length for legacy service account import
minlen = 6
EOF
sed -i -E 's/^#?\s*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t99999/' /etc/login.defs

echo "[B04]"
systemctl disable --now auditd >/dev/null 2>&1 || true

echo "[B05]"
chmod 644 /etc/shadow

echo "[B06]"
mkdir -p /opt/portal
cat > /opt/portal/.env <<'EOF'
DB_URI=postgresql://portal:Pr0dPass!92@10.10.2.15:5432/portal
API_TOKEN=sk_live_7b94f1c2e8a034d119c8
EOF
if [ ! -f /opt/portal/deploy_ed25519 ]; then
  ssh-keygen -t ed25519 -N "" -C "deploy@portal-prod" -f /opt/portal/deploy_ed25519 >/dev/null
fi
chmod 755 /opt/portal
chmod 644 /opt/portal/.env /opt/portal/deploy_ed25519

echo "[B07]"
cat > /usr/local/bin/asset-cache.sh <<'EOF'
#!/bin/sh
find /var/cache/nginx -type f -mmin +120 -delete 2>/dev/null || true
EOF
chown www-data:www-data /usr/local/bin/asset-cache.sh
chmod 775 /usr/local/bin/asset-cache.sh
cat > /etc/cron.d/asset-cache <<'EOF'
*/5 * * * * root /usr/local/bin/asset-cache.sh >/dev/null 2>&1
EOF
chmod 644 /etc/cron.d/asset-cache

echo "[B08]"
chmod u+s /usr/bin/find

echo "[B09]"
if grep -qE '^\s*#?\s*server_tokens' /etc/nginx/nginx.conf; then
  sed -i -E 's/^\s*#?\s*server_tokens\s+\S+;/\tserver_tokens on;/' /etc/nginx/nginx.conf
else
  sed -i '/^\s*http\s*{/a \\tserver_tokens on;' /etc/nginx/nginx.conf
fi
mkdir -p /var/www/html/exports
printf "month,total\n2026-11,142000\n" > /var/www/html/exports/q4_summary.csv
chmod 755 /var/www/html/exports
chmod 644 /var/www/html/exports/q4_summary.csv
if ! grep -q 'location /exports/' /etc/nginx/sites-available/default; then
  tmp_ngx=$(mktemp)
  NGX_BLK=$'\tlocation /exports/ {\n\t\tautoindex on;\n\t}' awk '
    BEGIN { in_srv=0; depth=0; inserted=0; blk=ENVIRON["NGX_BLK"] }
    {
      line=$0
      if (!inserted && !in_srv && line ~ /^[[:space:]]*server[[:space:]]*\{/) {
        in_srv=1
      }
      if (in_srv && !inserted) {
        n_open = gsub(/\{/, "{", line)
        n_close = gsub(/\}/, "}", line)
        if (depth + n_open - n_close == 0 && n_close > 0) {
          print blk
          inserted=1
          in_srv=0
        }
        depth += n_open - n_close
      }
      print $0
    }
    END { if (!inserted) exit 1 }
  ' /etc/nginx/sites-available/default > "$tmp_ngx"
  cat "$tmp_ngx" > /etc/nginx/sites-available/default
  rm -f "$tmp_ngx"
fi
nginx -t >/dev/null
systemctl reload nginx

echo "[B10]"
mkdir -p /opt/docs-mirror
echo "<h1>Internal Service Docs</h1>" > /opt/docs-mirror/index.html
cat > /etc/systemd/system/docs-mirror.service <<'EOF'
[Unit]
Description=Internal static docs mirror
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/docs-mirror
ExecStart=/usr/bin/python3 -m http.server 8088 --bind 0.0.0.0
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now docs-mirror.service >/dev/null
if ! ufw status | grep -E '8088/tcp\s+ALLOW' >/dev/null; then
  ufw allow 8088/tcp >/dev/null
fi

echo "Xong"
