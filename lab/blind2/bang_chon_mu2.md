| Mã | Nhóm | Mục (CIS / STIG) | Luật ComplianceAsCode | Kịch bản | Kết quả | Lý do loại |
|---|---|---|---|---|---|---|
| M01 | CIS | 5.3.3.3.3 | accounts_password_pam_pwhistory_use_authtok | ubuntu_argument_missing_second_line.fail.sh | CHỌN |  |
| — | CIS | 6.1.4.1 | file_owner_var_log_secure | incorrect_owner.fail.sh | loại | Quy tắc 4: /var/log/secure không có trên Ubuntu (đường dẫn của RHEL) |
| — | CIS | 6.1.4.1 | file_owner_var_log_localmessages | incorrect_owner.fail.sh | loại | Quy tắc 4: /var/log/localmessages không có trên Ubuntu |
| — | CIS | 6.1.4.1 | file_owner_var_log_journal | incorrect_owner.fail.sh | loại | Quy tắc 3: kịch bản chạy chown -R root /var/log, làm rsyslog mất quyền ghi nhật ký |
| M02 | CIS | 5.4.2.3 | groups_no_zero_gid_except_root | other_user_uid_0.fail.sh | CHỌN |  |
| — | CIS | 6.1.4.1 | file_groupowner_var_log_secure | incorrect_groupowner.fail.sh | loại | Quy tắc 4: /var/log/secure không có trên Ubuntu |
| — | CIS | 6.1.4.1 | file_groupownerships_var_log_sssd | incorrect_groupowner.fail.sh | loại | Quy tắc 4: máy không cài sssd |
| — | CIS | 5.3.2.4 | accounts_password_pam_pwhistory_enabled | commented.fail.sh | loại | Quy tắc 1: cùng chỗ (dòng pam_pwhistory) với lỗi đã chọn trước đó |
| M03 | CIS | 5.2.7 | ensure_pam_wheel_group_empty | no_group.fail.sh | CHỌN |  |
| M04 | CIS | 5.4.3.2 | accounts_tmout | tmout_is_zero_profile_d.fail.sh | CHỌN |  |
| M05 | CIS | 6.1.4.1 | file_groupowner_var_log_syslog | incorrect_groupowner.fail.sh | CHỌN |  |
| — | Ngoài CIS (STIG) | UBTU-24-900950 | auditd_offload_logs | nothing.fail.sh | loại | Quy tắc 2: kịch bản "nothing" không thay đổi gì trên máy |
| — | Ngoài CIS (STIG) | UBTU-24-200610 | accounts_passwords_pam_faillock_audit | ubuntu_missing_pamd.fail.sh | loại | Quy tắc 5: ghi đè toàn bộ /etc/security/faillock.conf |
| — | Ngoài CIS (STIG) | UBTU-24-400110 | prevent_direct_root_logins | passwd.fail.sh | loại | Quy tắc 3: đổi mật khẩu root |
| — | Ngoài CIS (STIG) | UBTU-24-400220 | set_password_hashing_algorithm_auth_stig | commented_value.fail.sh | loại | Quy tắc 3: ghi lại phần auth/account của PAM |
| M06 | Ngoài CIS (STIG) | UBTU-24-100130 | aide_disable_silentreports | wrong_multiple_values.fail.sh | CHỌN |  |
| M07 | Ngoài CIS (STIG) | UBTU-24-600150 | dir_perms_world_writable_sticky_bits | tmp_no_sticky.fail.sh | CHỌN |  |
| — | Ngoài CIS (STIG) | UBTU-24-400220 | accounts_password_pam_unix_rounds_password_auth | pamupdate_commented.fail.sh | loại | Quy tắc 3: ghi lại phần auth/account của PAM |
| M08 | Ngoài CIS (STIG) | UBTU-24-200580 | audit_rules_suid_privilege_function | wrong_a.fail.sh | CHỌN |  |
| — | Ngoài CIS (STIG) | UBTU-24-900730 | audit_rules_privileged_commands_modprobe | augenrules_modprobe_remove_all_rules.fail.sh | loại | Quy tắc 5: xóa toàn bộ luật audit |
| M09 | Ngoài CIS (STIG) | UBTU-24-200000 | accounts_max_concurrent_login_sessions | wrong_value_1000.fail.sh | CHỌN |  |
| M10 | Ngoài CIS (STIG) | UBTU-24-300020 | sudo_remove_nopasswd | continued_entry.fail.sh | CHỌN |  |
