#!/bin/bash
# Thử nghiệm mù lần 2 – gài 10 lỗi bằng kịch bản kiểm thử *.fail.sh NGUYÊN VĂN của ComplianceAsCode/content
# phiên bản v0.1.83 (commit 35eedbe1c53e13a7bf5359ebcc6fde74487ebf83). Mỗi lỗi chạy trong một subshell riêng; script ghi nhật ký trước/sau.
set -u
LOG=/root/mu2_plant.log; echo "=== $(date -Is) bắt đầu" | tee -a $LOG

# ---------- M01: accounts_password_pam_pwhistory_use_authtok (CIS 5.3.3.3.3)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/accounts/accounts-pam/locking_out_password_attempts/accounts_password_pam_pwhistory_use_authtok/tests/ubuntu_argument_missing_second_line.fail.sh
echo "--- M01 accounts_password_pam_pwhistory_use_authtok" | tee -a $LOG
(
#!/bin/bash
# platform = multi_platform_ubuntu
# packages = pam

config_file=/usr/share/pam-configs/tmp_pwhistory

cat << EOF > "$config_file"
Name: pwhistory password history checking
Default: yes
Priority: 1024
Password-Type: Primary
Password: 
    requisite pam_pwhistory.so remember=24 enforce_for_root try_first_pass # use_authtok
    [success=end default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt
    requisite pam_pwhistory.so remember=24 enforce_for_root try_first_pass
EOF

DEBIAN_FRONTEND=noninteractive pam-auth-update --enable tmp_pwhistory
rm "$config_file"
) >>$LOG 2>&1 && echo "M01 xong" | tee -a $LOG || echo "M01 LỖI rc=$?" | tee -a $LOG

# ---------- M02: groups_no_zero_gid_except_root (CIS 5.4.2.3)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/accounts/accounts-restrictions/root_logins/groups_no_zero_gid_except_root/tests/other_user_uid_0.fail.sh
echo "--- M02 groups_no_zero_gid_except_root" | tee -a $LOG
(
#!/bin/bash
# remediation = none

groupadd --non-unique --gid 0 root2
) >>$LOG 2>&1 && echo "M02 xong" | tee -a $LOG || echo "M02 LỖI rc=$?" | tee -a $LOG

# ---------- M03: ensure_pam_wheel_group_empty (CIS 5.2.7)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/accounts/accounts-restrictions/root_logins/ensure_pam_wheel_group_empty/tests/no_group.fail.sh
echo "--- M03 ensure_pam_wheel_group_empty" | tee -a $LOG
(
#!/bin/bash
# variables = var_pam_wheel_group_for_su=sugroup

GRP_NAME=sugroup
if grep -q ${GRP_NAME} /etc/group; then
    groupdel -f ${GRP_NAME}
fi
) >>$LOG 2>&1 && echo "M03 xong" | tee -a $LOG || echo "M03 LỖI rc=$?" | tee -a $LOG

# ---------- M04: accounts_tmout (CIS 5.4.3.2)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/accounts/accounts-session/accounts_tmout/tests/tmout_is_zero_profile_d.fail.sh
echo "--- M04 accounts_tmout" | tee -a $LOG
(
#!/bin/bash

# variables = var_accounts_tmout=900

TEST_FILE=/etc/profile.d/tmout.sh

sed -i "/.*TMOUT.*/d" /etc/profile

test -f $TEST_FILE || touch $TEST_FILE

if grep -q "TMOUT=" $TEST_FILE; then
    sed -i "s/.*TMOUT=.*/TMOUT=0/" $TEST_FILE
else
    echo "TMOUT=0" >> $TEST_FILE
fi
) >>$LOG 2>&1 && echo "M04 xong" | tee -a $LOG || echo "M04 LỖI rc=$?" | tee -a $LOG

# ---------- M05: file_groupowner_var_log_syslog (CIS 6.1.4.1)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/permissions/files/permissions_var_log_dir/file_groupowner_var_log_syslog/tests/incorrect_groupowner.fail.sh
echo "--- M05 file_groupowner_var_log_syslog" | tee -a $LOG
(
#!/bin/bash
# platform = Ubuntu 24.04

getent group "adm" &>/dev/null || groupadd adm
touch /var/log/syslog
chgrp nogroup /var/log/syslog
) >>$LOG 2>&1 && echo "M05 xong" | tee -a $LOG || echo "M05 LỖI rc=$?" | tee -a $LOG

# ---------- M06: aide_disable_silentreports (Ngoài CIS (STIG) UBTU-24-100130)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/software/integrity/software-integrity/aide/aide_disable_silentreports/tests/wrong_multiple_values.fail.sh
echo "--- M06 aide_disable_silentreports" | tee -a $LOG
(
#!/bin/bash
# platform = multi_platform_ubuntu
# packages = aide

FILE=/etc/default/aide

echo "SILENTREPORTS=no" >> $FILE
echo "SILENTREPORTS=wrong" >> $FILE
) >>$LOG 2>&1 && echo "M06 xong" | tee -a $LOG || echo "M06 LỖI rc=$?" | tee -a $LOG

# ---------- M07: dir_perms_world_writable_sticky_bits (Ngoài CIS (STIG) UBTU-24-600150)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/permissions/files/dir_perms_world_writable_sticky_bits/tests/tmp_no_sticky.fail.sh
echo "--- M07 dir_perms_world_writable_sticky_bits" | tee -a $LOG
(
#!/bin/bash

chmod o-t /tmp
) >>$LOG 2>&1 && echo "M07 xong" | tee -a $LOG || echo "M07 LỖI rc=$?" | tee -a $LOG

# ---------- M08: audit_rules_suid_privilege_function (Ngoài CIS (STIG) UBTU-24-200580)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/auditing/auditd_configure_rules/audit_rules_suid_privilege_function/tests/wrong_a.fail.sh
echo "--- M08 audit_rules_suid_privilege_function" | tee -a $LOG
(
#!/bin/bash
# packages = audit

OTHER_FILTERS_EUID=" -C uid!=euid -F euid=0"
OTHER_FILTERS_EGID=" -C gid!=egid -F egid=0"

echo "-a never,exit -F arch=b32 -S execve${OTHER_FILTERS_EGID} -k setgid" > /etc/audit/rules.d/privileged.rules
echo "-a never,exit -F arch=b64 -S execve${OTHER_FILTERS_EGID} -k setgid" >> /etc/audit/rules.d/privileged.rules
echo "-a never,exit -F arch=b32 -S execve${OTHER_FILTERS_EUID} -k setuid" >> /etc/audit/rules.d/privileged.rules
echo "-a never,exit -F arch=b64 -S execve${OTHER_FILTERS_EUID} -k setuid" >> /etc/audit/rules.d/privileged.rules
) >>$LOG 2>&1 && echo "M08 xong" | tee -a $LOG || echo "M08 LỖI rc=$?" | tee -a $LOG

# ---------- M09: accounts_max_concurrent_login_sessions (Ngoài CIS (STIG) UBTU-24-200000)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/accounts/accounts-session/accounts_max_concurrent_login_sessions/tests/wrong_value_1000.fail.sh
echo "--- M09 accounts_max_concurrent_login_sessions" | tee -a $LOG
(
#!/bin/bash
echo "* hard maxlogins 1000" >> /etc/security/limits.conf
) >>$LOG 2>&1 && echo "M09 xong" | tee -a $LOG || echo "M09 LỖI rc=$?" | tee -a $LOG

# ---------- M10: sudo_remove_nopasswd (Ngoài CIS (STIG) UBTU-24-300020)
# nguồn: https://github.com/ComplianceAsCode/content/blob/35eedbe1c53e13a7bf5359ebcc6fde74487ebf83/linux_os/guide/system/software/sudo/sudo_remove_nopasswd/tests/continued_entry.fail.sh
echo "--- M10 sudo_remove_nopasswd" | tee -a $LOG
(
#!/bin/bash
# packages = sudo

# A trailing backslash continues the entry on the next line.
mkdir -p /etc/sudoers.d
printf '%s\n' '%wheel ALL=(ALL) \' '    NOPASSWD: ALL' > /etc/sudoers.d/continued
chmod 440 /etc/sudoers.d/continued
) >>$LOG 2>&1 && echo "M10 xong" | tee -a $LOG || echo "M10 LỖI rc=$?" | tee -a $LOG

systemctl restart wazuh-agent && echo "wazuh-agent đã khởi động lại" | tee -a $LOG
echo "=== $(date -Is) xong" | tee -a $LOG
