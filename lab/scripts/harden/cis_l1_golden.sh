#!/bin/bash
# =============================================================================
# Gia cố golden-01 theo CIS Ubuntu Linux 24.04 LTS v1.0.0 - Level 1 Server (06/12/2026)
# Mục tiêu: các check Level 1 mà Wazuh SCA báo lỗi trên golden-01. Chạy bằng root. Idempotent.
# Sao lưu mọi file bị sửa vào /root/cis-backup-<thời điểm>/ . Khôi phục toàn bộ: snapshot VMware.
# KHÔNG làm (ngoại lệ có lý do, ghi trong báo cáo):
#   - Tách phân vùng riêng cho /home, /var, /var/log, /var/log/audit (cần phân vùng lại đĩa)
#   - Cài/cấu hình auditd (CIS 6.2.x thuộc Level 2 Server)
# Giữ đường quản trị: SSH chỉ cho vu và secaudit; ufw mở 22/80/443 vào, ra chỉ DNS/NTP/HTTP(S)/Wazuh.
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Cần root"; exit 1; }
[ "$(hostname)" = golden-01 ] || { echo "Chỉ dành cho golden-01"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
BK=/root/cis-backup-$(date +%Y%m%d%H%M%S); mkdir -p "$BK"
bk() { for f in "$@"; do [ -e "$f" ] && cp -a --parents "$f" "$BK" || true; done; }
say() { echo "[CIS] $*"; }
WAZUH_MGR=10.10.10.50
GRUB_PW=${GRUB_PW:-}; [ -n "$GRUB_PW" ] || read -r GRUB_PW   # mật khẩu GRUB đọc từ stdin, không ghi ra đĩa

say "1.3.1 AppArmor: cài apparmor-utils, tham số nhân"
apt-get -o Acquire::ForceIPv4=true install -y -q --no-install-recommends apparmor-utils >/dev/null
bk /etc/default/grub
grep -q 'apparmor=1' /etc/default/grub || sed -i 's/^GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 apparmor=1 security=apparmor"/' /etc/default/grub
sed -i 's/GRUB_CMDLINE_LINUX=" /GRUB_CMDLINE_LINUX="/' /etc/default/grub

say "1.4.1 Mật khẩu GRUB (chỉ khi sửa menu/console; khởi động thường không hỏi: --unrestricted)"
bk /etc/grub.d/40_custom /etc/grub.d/10_linux
if ! grep -q '^set superusers' /etc/grub.d/40_custom; then
    H=$(printf '%s\n%s\n' "$GRUB_PW" "$GRUB_PW" | grub-mkpasswd-pbkdf2 | awk '/grub.pbkdf2/{print $NF}')
    [ -n "$H" ] || { echo "Không tạo được băm mật khẩu GRUB"; exit 1; }
    printf 'set superusers="root"\npassword_pbkdf2 root %s\n' "$H" >> /etc/grub.d/40_custom
fi
grep -q 'CLASS="--class gnu-linux --class gnu --class os --unrestricted"' /etc/grub.d/10_linux || \
    sed -i 's/^CLASS="--class gnu-linux --class gnu --class os"/CLASS="--class gnu-linux --class gnu --class os --unrestricted"/' /etc/grub.d/10_linux
update-grub >/dev/null 2>&1
chown root:root /boot/grub/grub.cfg; chmod 600 /boot/grub/grub.cfg

say "1.1.2 /tmp (tmpfs), /dev/shm, /var/tmp: nodev,nosuid,noexec; /home, /var: nodev,nosuid (bind mount, nofail)"
cat > /etc/systemd/system/tmp.mount <<'U'
[Unit]
Description=Temporary Directory /tmp (CIS 1.1.2.1)
ConditionPathIsSymbolicLink=!/tmp
DefaultDependencies=no
Conflicts=umount.target
Before=local-fs.target umount.target
After=swap.target

[Mount]
What=tmpfs
Where=/tmp
Type=tmpfs
Options=mode=1777,strictatime,nosuid,nodev,noexec,size=50%%,nr_inodes=1m

[Install]
WantedBy=local-fs.target
U
systemctl daemon-reload; systemctl enable tmp.mount >/dev/null 2>&1
findmnt -kn /tmp >/dev/null || systemctl start tmp.mount
bk /etc/fstab
add_fstab() { grep -qE "^[^#]*[[:space:]]$2[[:space:]]" /etc/fstab || echo "$1" >> /etc/fstab; }
add_fstab "tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,nofail 0 0" /dev/shm
add_fstab "/var /var none bind,nodev,nosuid,nofail 0 0" /var
add_fstab "/var/tmp /var/tmp none bind,nodev,nosuid,noexec,nofail 0 0" /var/tmp
add_fstab "/var/log /var/log none bind,nodev,nosuid,noexec,nofail 0 0" /var/log
add_fstab "/home /home none bind,nodev,nosuid,nofail 0 0" /home
findmnt --verify --tab-file /etc/fstab >/dev/null 2>&1 || { echo "fstab lỗi, khôi phục"; cp -a "$BK/etc/fstab" /etc/fstab; exit 1; }
systemctl daemon-reload
mount -o remount,nosuid,nodev,noexec /dev/shm
for m in /var /var/tmp /var/log /home; do
    findmnt -kn "$m" >/dev/null || mount "$m"
    mount -o remount "$m"
done

say "1.5.3 Core dump, 1.5.5 apport"
printf '* hard core 0\n' > /etc/security/limits.d/60-cis-core.conf
systemctl disable --now apport.service >/dev/null 2>&1 || true
[ -f /etc/default/apport ] && { bk /etc/default/apport; sed -i 's/^enabled=.*/enabled=0/' /etc/default/apport; }

say "3.2 Mô-đun nhân dccp, tipc, rds, sctp"
for m in dccp tipc rds sctp; do printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" > /etc/modprobe.d/60-cis-$m.conf; modprobe -r $m 2>/dev/null || true; done

say "3.3 / 1.5.3 Tham số mạng và nhân (sysctl)"
cat > /etc/sysctl.d/60-cis.conf <<'S'
fs.suid_dumpable = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
S
sysctl --system >/dev/null

say "2.1.13 rsync, 2.2.4/2.2.6 telnet/ftp client"
systemctl mask rsync.service >/dev/null 2>&1 || true
apt-get purge -y -q telnet inetutils-telnet ftp tnftp >/dev/null 2>&1 || true

say "2.3.3 chrony thay systemd-timesyncd"
apt-get -o Acquire::ForceIPv4=true install -y -q --no-install-recommends chrony >/dev/null
systemctl disable --now systemd-timesyncd >/dev/null 2>&1 || true
systemctl mask systemd-timesyncd >/dev/null 2>&1 || true
systemctl enable --now chrony >/dev/null 2>&1

say "2.4 cron/at"
chown root:root /etc/crontab && chmod 600 /etc/crontab
for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do chown root:root $d; chmod 700 $d; done
for f in /etc/cron.allow /etc/at.allow; do echo root > $f; chown root:root $f; chmod 640 $f; done
rm -f /etc/cron.deny /etc/at.deny

say "4.2.7 ufw: mặc định chặn vào/ra/định tuyến, chỉ mở dịch vụ cần thiết"
ufw allow in 22/tcp >/dev/null; ufw allow in 80,443/tcp >/dev/null
ufw allow out 53 >/dev/null; ufw allow out 123/udp >/dev/null; ufw allow out 80,443/tcp >/dev/null
ufw allow out to $WAZUH_MGR port 1514,1515 proto tcp >/dev/null
ufw allow out on lo >/dev/null; ufw allow in on lo >/dev/null
ufw default deny incoming >/dev/null; ufw default deny outgoing >/dev/null; ufw default deny routed >/dev/null
ufw --force enable >/dev/null

say "5.1 SSH"
bk /etc/ssh/sshd_config /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/01-cis.conf <<'S'
# CIS Ubuntu 24.04 L1 (06/12/2026)
PermitRootLogin no
AllowUsers vu secaudit
Banner /etc/issue.net
ClientAliveInterval 15
ClientAliveCountMax 3
MaxStartups 10:30:60
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
S
grep -q '^PermitRootLogin no' /etc/ssh/sshd_config || sed -i '0,/^Include/s//PermitRootLogin no\n&/' /etc/ssh/sshd_config
chown root:root /etc/ssh/sshd_config; chmod 600 /etc/ssh/sshd_config
sshd -t || { echo "sshd -t lỗi, khôi phục"; rm -f /etc/ssh/sshd_config.d/01-cis.conf; cp -a "$BK/etc/ssh/sshd_config" /etc/ssh/sshd_config; exit 1; }
systemctl reload ssh.service 2>/dev/null || systemctl restart ssh.service 2>/dev/null || true

say "1.6 Banner"
bk /etc/issue /etc/issue.net
for f in /etc/issue /etc/issue.net; do echo "Hệ thống chỉ dành cho người dùng được cấp phép. Mọi hoạt động đều được ghi lại và giám sát." > $f; done

say "5.2 sudo log, su giới hạn"
echo 'Defaults logfile="/var/log/sudo.log"' > /etc/sudoers.d/60-cis-logfile; chmod 440 /etc/sudoers.d/60-cis-logfile
visudo -cq || { rm -f /etc/sudoers.d/60-cis-logfile; echo "sudoers lỗi"; exit 1; }
getent group sugroup >/dev/null || groupadd sugroup
bk /etc/pam.d/su
grep -qE '^auth\s+required\s+pam_wheel.so.*group=sugroup' /etc/pam.d/su || sed -i '0,/^# auth       required   pam_wheel.so$/s//auth required pam_wheel.so use_uid group=sugroup/' /etc/pam.d/su
grep -qE '^auth\s+required\s+pam_wheel.so' /etc/pam.d/su || echo 'auth required pam_wheel.so use_uid group=sugroup' >> /etc/pam.d/su

say "5.3 PAM: faillock, pwhistory, bỏ nullok, pwquality"
bk /etc/pam.d /usr/share/pam-configs /etc/security/pwquality.conf /etc/security/faillock.conf
cat > /usr/share/pam-configs/faillock <<'S'
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
S
cat > /usr/share/pam-configs/faillock_notify <<'S'
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
S
cat > /usr/share/pam-configs/pwhistory <<'S'
Name: pwhistory password history checking
Default: yes
Priority: 1024
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok
S
sed -i 's/\s*nullok//g' /usr/share/pam-configs/unix
pam-auth-update --force --enable unix faillock faillock_notify pwhistory pwquality >/dev/null
sed -i 's/\s*nullok//g' /etc/pam.d/common-auth /etc/pam.d/common-password
printf 'deny = 5\nunlock_time = 900\n' > /etc/security/faillock.conf
for kv in "minlen = 14" "difok = 2" "maxrepeat = 3" "maxsequence = 3" "enforce_for_root"; do
    k=${kv%% *}; grep -qE "^\s*$k\b" /etc/security/pwquality.conf && sed -i "s/^\s*$k\b.*/$kv/" /etc/security/pwquality.conf || echo "$kv" >> /etc/security/pwquality.conf
done

say "5.4 Khoá mật khẩu không hoạt động, umask root, TMOUT"
useradd -D -f 45
awk -F: '($2 ~ /^\$.+\$/) {print $1}' /etc/shadow | while read -r u; do chage --inactive 45 "$u"; done
bk /root/.bashrc
grep -q '^umask 0027' /root/.bashrc || echo 'umask 0027' >> /root/.bashrc
printf 'TMOUT=900\nreadonly TMOUT\nexport TMOUT\n' > /etc/profile.d/60-cis-tmout.sh

say "6.1 rsyslog FileCreateMode, quyền /var/log"
echo '$FileCreateMode 0640' > /etc/rsyslog.d/60-cis.conf
systemctl restart rsyslog >/dev/null 2>&1 || true
find /var/log -type f -perm /g+wx,o+rwx -exec chmod g-wx,o-rwx {} + 2>/dev/null || true

say "6.3 AIDE (khởi tạo CSDL chạy nền)"
apt-get -o Acquire::ForceIPv4=true install -y -q --no-install-recommends aide >/dev/null
systemctl enable dailyaidecheck.timer >/dev/null 2>&1 || true
[ -f /var/lib/aide/aide.db ] || (nohup aideinit -y -f >/var/log/aideinit.log 2>&1 &)

say "Xong. Sao lưu: $BK"
