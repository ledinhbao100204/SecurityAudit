#!/bin/bash
# Bổ sung cho cis_l1_golden.sh (06/12/2026, lần 2) sau khi đối chiếu kết quả Wazuh SCA
set -euo pipefail
[ "$(hostname)" = golden-01 ] || exit 1
export DEBIAN_FRONTEND=noninteractive
echo "[CIS] 3.3.9 log_martians: ufw ghi đè bằng /etc/ufw/sysctl.conf"
cp -a /etc/ufw/sysctl.conf /etc/ufw/sysctl.conf.cis-bak
sed -i 's#^net/ipv4/conf/all/log_martians=0#net/ipv4/conf/all/log_martians=1#; s#^net/ipv4/conf/default/log_martians=0#net/ipv4/conf/default/log_martians=1#' /etc/ufw/sysctl.conf
ufw reload >/dev/null; sysctl --system >/dev/null
echo "[CIS] 5.2.3 sudo logfile (không dùng dấu nháy)"
echo 'Defaults logfile=/var/log/sudo.log' > /etc/sudoers.d/60-cis-logfile; chmod 440 /etc/sudoers.d/60-cis-logfile; visudo -cq
echo "[CIS] 6.3 aide-common (dailyaidecheck.timer)"
apt-get -o Acquire::ForceIPv4=true install -y -q --no-install-recommends aide-common >/dev/null
systemctl enable --now dailyaidecheck.timer >/dev/null 2>&1 || true
echo "[CIS] 1.1.2.7 /var/log/audit: nodev,nosuid,noexec (bind mount)"
mkdir -p /var/log/audit; chmod 750 /var/log/audit
grep -qE '^[^#]*[[:space:]]/var/log/audit[[:space:]]' /etc/fstab || echo "/var/log/audit /var/log/audit none bind,nodev,nosuid,noexec,nofail 0 0" >> /etc/fstab
systemctl daemon-reload; findmnt -kn /var/log/audit >/dev/null || mount /var/log/audit
echo "[CIS] 6.1.4.1 quyền tệp log"
find /var/log -type f -perm /g+wx,o+rwx -exec chmod g-wx,o-rwx {} + 2>/dev/null || true
echo "[CIS] xong lần 2"
