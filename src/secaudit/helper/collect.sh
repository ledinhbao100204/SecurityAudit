#!/bin/bash
# =============================================================================
# secaudit collector helper  —  CHỈ ĐỌC (read-only)
#
# Cài tại: /usr/local/lib/secaudit/collect   (root:root, 0755)
# Được gọi qua:  sudo -n /usr/local/lib/secaudit/collect   (không nhận tham số)
# Khoá SSH của auditor bị ép (forced command) chỉ chạy được đúng lệnh này.
#
# Nguyên tắc:
#   * Không ghi, không sửa, không khởi động/dừng bất cứ thứ gì trên máy đích.
#     Ngoại lệ duy nhất: Lynis (nếu được cài) ghi báo cáo tạm vào một file mktemp
#     và file đó bị xoá ngay sau khi đọc; Lynis không ghi log (--no-log).
#     Lynis chạy với profile tạm refresh-repositories=no: mặc định bài PKGS-7392 của
#     Lynis tự chạy "apt-get update" với quyền root ở MỖI lần quét (sửa 01/12/2026).
#   * Tối thiểu hoá dữ liệu: chỉ xuất các trường mà rule cần.
#     KHÔNG BAO GIỜ xuất hash mật khẩu (/etc/shadow), khoá riêng, hay secret.
#   * stdout = dữ liệu (chia thành section), stderr = chẩn đoán.
#
# Định dạng mỗi section:
#   @@SECAUDIT-BEGIN <tên>@@
#   ...dữ liệu...
#   @@SECAUDIT-END <tên> rc=<mã thoát>@@
# Section không áp dụng (phần mềm không cài) in dòng duy nhất: @@ABSENT@@
# Dòng cuối cùng luôn là @@SECAUDIT-DONE@@ để phát hiện output bị cắt cụt.
# =============================================================================
set -u
export LC_ALL=C LANG=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

HELPER_VERSION="1.4.0"   # 1.4.0 (06/12/2026): + systemd_root, file_caps, priv_groups, web_exposed, ssh_keys_perms

have()   { command -v "$1" >/dev/null 2>&1; }
absent() { echo "@@ABSENT@@"; }

# In nội dung file (bỏ dòng trống và comment), có tiêu đề để parser biết nguồn.
emit_file() {
    [ -f "$1" ] || return 0
    printf '>>> FILE %s\n' "$1"
    grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null
    return 0
}

section() {
    local name="$1"; shift
    printf '@@SECAUDIT-BEGIN %s@@\n' "$name"
    "$@"
    local rc=$?
    printf '@@SECAUDIT-END %s rc=%d@@\n' "$name" "$rc"
}

# -----------------------------------------------------------------------------
# Thu thập
# -----------------------------------------------------------------------------
c_meta() {
    echo "helper_version=${HELPER_VERSION}"
    echo "collected_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "epoch=$(date -u +%s)"
    echo "hostname=$(hostname 2>/dev/null)"
    echo "euid=$(id -u)"
}

c_os_release() { cat /etc/os-release; }
c_kernel()     { uname -r; }

c_sysctl() {
    local k
    for k in kernel.randomize_va_space net.ipv4.ip_forward net.ipv6.conf.all.forwarding; do
        printf '%s=%s\n' "$k" "$(sysctl -n "$k" 2>/dev/null)"
    done
}

# Cấu hình sshd hiệu lực (đã gộp Include, Match mặc định). Có thể thất bại nếu
# thiếu /run/sshd (ssh.socket chưa kích hoạt) -> parser dùng sshd_config dự phòng.
c_sshd_effective() {
    have sshd || { absent; return 0; }
    sshd -T 2>/dev/null
}

c_sshd_config() {
    [ -f /etc/ssh/sshd_config ] || { absent; return 0; }
    local f
    emit_file /etc/ssh/sshd_config
    for f in /etc/ssh/sshd_config.d/*.conf; do emit_file "$f"; done
}

c_ufw() {
    have ufw || { absent; return 0; }
    ufw status verbose
}

c_nft_chains() {
    have nft || { absent; return 0; }
    nft list chains
}

c_listen() {
    have ss || { absent; return 0; }
    ss -H -tulpn
}

c_services() {
    have systemctl || { absent; return 0; }
    systemctl list-units --type=service --state=running --no-legend --plain --no-pager
}

# Cột 4-5: tên và phiên bản GÓI NGUỒN, dùng để tra CVE (OSV/Ubuntu theo gói nguồn)
c_packages() {
    dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n' 2>/dev/null
}

c_apt_upgradable() {
    have apt || { absent; return 0; }
    apt list --upgradable 2>/dev/null | grep -v '^Listing'
    return 0
}

c_apt_meta() {
    local newest
    newest=$(find /var/lib/apt/lists -maxdepth 1 -type f -name '*Release' -printf '%T@\n' 2>/dev/null | sort -n | tail -n 1)
    echo "lists_mtime=${newest%.*}"
    echo "unattended_pkg=$(dpkg-query -W -f='${db:Status-Abbrev}' unattended-upgrades 2>/dev/null)"
    echo "apt_daily_upgrade_timer=$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)"
    emit_file /etc/apt/apt.conf.d/20auto-upgrades
}

c_login_defs() {
    [ -f /etc/login.defs ] || { absent; return 0; }
    grep -vE '^[[:space:]]*(#|$)' /etc/login.defs
}

c_pwquality() {
    local f found=0
    for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; do
        [ -f "$f" ] && { found=1; emit_file "$f"; }
    done
    [ "$found" = 1 ] || absent
}

c_pam_password() {
    [ -f /etc/pam.d/common-password ] || { absent; return 0; }
    grep -vE '^[[:space:]]*(#|$)' /etc/pam.d/common-password
}

c_passwd()        { getent passwd; }
# Chỉ trạng thái (P/L/NP) và tham số hết hạn. Không có hash mật khẩu.
c_passwd_status() { passwd -S -a; }

c_lastlog() {
    if have lastlog; then lastlog
    elif have lastlog2; then lastlog2
    else absent
    fi
}

c_sudoers() {
    local f b
    emit_file /etc/sudoers
    for f in /etc/sudoers.d/*; do
        b=$(basename "$f")
        # sudo bỏ qua file có dấu chấm hoặc kết thúc bằng ~
        case "$b" in *.*|*~) continue ;; esac
        emit_file "$f"
    done
}

c_file_perms() {
    stat -c '%n %a %U %G' /etc/passwd /etc/shadow /etc/group /etc/gshadow 2>/dev/null
    return 0
}

c_world_writable_etc() {
    find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 200
    return 0
}

c_auditd() {
    echo "installed=$(have auditd && echo yes || echo no)"
    echo "active=$(systemctl is-active auditd 2>/dev/null)"
}

c_journald() {
    local f
    for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do emit_file "$f"; done
    echo "var_log_journal=$([ -d /var/log/journal ] && echo yes || echo no)"
}

c_nginx() {
    have nginx || { absent; return 0; }
    echo "version=$(nginx -v 2>&1 | sed 's/^nginx version: //')"
    echo "active=$(systemctl is-active nginx 2>/dev/null)"
    # Chỉ lấy chỉ thị server_tokens, không xuất toàn bộ cấu hình
    nginx -T 2>/dev/null | grep -E '^[[:space:]]*server_tokens[[:space:]]' | sed -E 's/^[[:space:]]*/directive: /'
    nginx -T 2>/dev/null | grep -E '^[[:space:]]*autoindex[[:space:]]' | sed -E 's/^[[:space:]]*/autoindex: /'
    return 0
}

c_postgres() {
    [ -d /etc/postgresql ] || { absent; return 0; }
    local d f
    for d in /etc/postgresql/*/*; do
        [ -d "$d" ] || continue
        printf '>>> CLUSTER %s\n' "${d#/etc/postgresql/}"
        emit_file "$d/postgresql.conf"
        for f in "$d"/conf.d/*.conf; do emit_file "$f"; done
        emit_file "/var/lib/postgresql/${d#/etc/postgresql/}/postgresql.auto.conf"
        emit_file "$d/pg_hba.conf"
    done
}

# Lynis: nguồn kiểm tra độc lập thứ hai. Chỉ xuất các khoá tổng hợp
# (phiên bản, chỉ số hardening, cảnh báo, gợi ý, danh sách test đã chạy),
# không xuất toàn bộ report.dat (chứa nhiều thông tin hệ thống không cần thiết).
# --- 1.3.0: các section bổ sung sau thử nghiệm mù (06/12/2026) --------------------------------
# Chỉ xuất đường dẫn + quyền + chủ sở hữu. KHÔNG xuất nội dung file.
c_suid() {
    find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /snap -o -path /var/lib/docker \) -prune \
        -o -type f -perm /6000 -printf '%m %u %g %p\n' 2>/dev/null | head -n 500
    return 0
}

c_secret_files() {
    local d
    for d in /opt /srv /var/www /home /root /etc /usr/local; do
        [ -d "$d" ] || continue
        # theo tên file thường chứa bí mật, đọc được bởi mọi người (other-read)
        find "$d" -xdev -type f -perm -0004 \( -name '*.key' -o -name 'id_rsa' -o -name 'id_dsa' \
            -o -name 'id_ecdsa' -o -name 'id_ed25519' -o -name '*_rsa' -o -name '*_ecdsa' -o -name '*_ed25519' \
            -o -name '.env' -o -name '*.env' -o -name '.pgpass' -o -name '.netrc' -o -name '.my.cnf' \
            -o -name 'credentials' -o -name 'credentials.*' -o -name '*.p12' -o -name '*.pfx' \) \
            ! -name '*.pub' ! -path '/etc/ssl/certs/*' -printf 'name %m %u %g %p\n' 2>/dev/null
        # theo nội dung: khoá riêng PEM/OpenSSH (chỉ in đường dẫn file khớp)
        find "$d" -xdev -type f -perm -0004 -size -64k ! -name '*.pub' ! -path '/etc/ssl/certs/*' \
            -exec grep -lsE -m1 -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' {} + 2>/dev/null |
            while IFS= read -r f; do stat -c 'pkey %a %U %G %n' "$f"; done
    done | sort -u | head -n 200
    return 0
}

_cron_cmd_paths() {   # đọc lệnh từ stdin, in các đường dẫn tuyệt đối đứng đầu một từ
    grep -oE '(^|[[:space:]])/[^[:space:];|&<>"'"'"'()]+' | sed 's/^[[:space:]]*//'
}

c_cron_root() {
    local f line
    {
        for f in /etc/crontab /etc/cron.d/*; do
            [ -f "$f" ] || continue
            grep -vE '^[[:space:]]*(#|$)|^[[:space:]]*[A-Za-z_]+[[:space:]]*=' "$f" | while IFS= read -r line; do
                set -f; set -- $line; set +f
                if [ "${1#@}" != "$1" ]; then [ "${2:-}" = root ] || continue; shift 2
                else [ "${6:-}" = root ] || continue; shift 6; fi
                printf '%s\n' "$*" | _cron_cmd_paths | sed "s|^|$f\||"
            done
        done
        if [ -f /var/spool/cron/crontabs/root ]; then
            grep -vE '^[[:space:]]*(#|$)|^[[:space:]]*[A-Za-z_]+[[:space:]]*=' /var/spool/cron/crontabs/root | while IFS= read -r line; do
                set -f; set -- $line; set +f
                if [ "${1#@}" != "$1" ]; then shift 1; else [ $# -gt 5 ] || continue; shift 5; fi
                printf '%s\n' "$*" | _cron_cmd_paths | sed 's|^|crontab:root\||'
            done
        fi
        for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
            [ -f "$f" ] && echo "run-parts|$f"
        done
    } | sort -u | head -n 300 | while IFS='|' read -r src p; do
        case "$p" in /dev/*|/proc/*|/sys/*) continue ;; esac
        [ -e "$p" ] || continue
        printf '%s|%s|%s|%s\n' "$src" "$(stat -L -c '%a %U %G' "$p")" "$(stat -L -c '%a %U %G' "$(dirname "$p")")" "$p"
    done
    return 0
}

# --- 1.4.0: mở rộng các kiểm tra ngoài CIS (06/12/2026) -------------------------------------------
c_systemd_root() {   # dịch vụ đang bật chạy bằng root: chương trình ExecStart và unit file
    local u user exe frag
    systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | grep -v '@' | head -n 200 |
    while IFS= read -r u; do
        user=$(systemctl show -p User --value "$u" 2>/dev/null)
        [ -z "$user" ] || [ "$user" = root ] || continue
        frag=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null)
        systemctl show -p ExecStart --value "$u" 2>/dev/null | grep -oE 'path=[^ ;]+' | sed 's/^path=//' | sort -u |
        while IFS= read -r exe; do
            [ -e "$exe" ] || continue
            printf '%s|%s|%s|%s\n' "$u" "$(stat -L -c '%a %U %G' "$exe")" "$(stat -L -c '%a %U %G' "$(dirname "$exe")")" "$exe"
        done
        [ -n "$frag" ] && [ -e "$frag" ] && printf '%s|%s|%s|%s\n' "$u" "$(stat -L -c '%a %U %G' "$frag")" "$(stat -L -c '%a %U %G' "$(dirname "$frag")")" "$frag"
    done
    return 0
}

c_file_caps() {
    have getcap || { absent; return 0; }
    getcap -r /usr /opt /srv /home /var/www /usr/local 2>/dev/null | head -n 200
    return 0
}

c_priv_groups() {
    local g
    echo "tool docker=$(have docker && echo yes || echo no)"
    echo "tool lxd=$( { have lxc || have lxd || [ -e /snap/bin/lxc ]; } && echo yes || echo no)"
    echo "tool libvirt=$(have virsh && echo yes || echo no)"
    for g in docker lxd lxc disk libvirt sudo adm shadow; do
        getent group "$g" 2>/dev/null
    done
    return 0
}

c_web_exposed() {   # tệp nhạy cảm nằm trong thư mục web (chỉ in đường dẫn)
    local roots d
    roots=$( { have nginx && nginx -T 2>/dev/null | grep -E '^[[:space:]]*root[[:space:]]' | awk '{print $2}' | tr -d ';'; echo /var/www; echo /srv; } | sort -u)
    for d in $roots; do
        [ -d "$d" ] || continue
        find "$d" -xdev -maxdepth 6 \( -name .git -o -name .svn -o -name .hg -o -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' \
            -o -name '*.old' -o -name '*.orig' -o -name '*.swp' -o -name '*~' -o -name '*.zip' -o -name '*.tar' -o -name '*.tar.gz' \
            -o -name '*.tgz' -o -name '.env' -o -name '.htpasswd' -o -name 'id_rsa*' -o -name '*.pem' -o -name '*.key' \) \
            -printf '%y %m %u %p\n' 2>/dev/null
    done | sort -u | head -n 200
    return 0
}

c_ssh_keys_perms() {   # ~/.ssh và authorized_keys của từng tài khoản: chủ sở hữu và quyền
    local user home f
    getent passwd | awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1":"$6}' | while IFS=: read -r user home; do
        for f in "$home" "$home/.ssh" "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
            [ -e "$f" ] && printf '%s|%s|%s\n' "$user" "$(stat -c '%a %U %G' "$f")" "$f"
        done
    done
    return 0
}

c_lynis() {
    have lynis || { absent; return 0; }
    local tmp prf rc
    tmp="$(mktemp /tmp/secaudit-lynis.XXXXXX)" || return 1
    # Không cho Lynis làm mới chỉ mục apt: collector phải chỉ đọc, và chỉ mục bị làm mới giữa
    # các lần quét làm kết quả PKG-001 đổi theo bản vá Ubuntu vừa phát hành.
    prf="$(mktemp /tmp/secaudit-lynis-prf.XXXXXX)" || { rm -f "$tmp"; return 1; }
    echo "refresh-repositories=no" > "$prf"
    if have timeout; then
        timeout 300 lynis audit system --cronjob --no-log --profile "$prf" --report-file "$tmp" >/dev/null 2>&1
    else
        lynis audit system --cronjob --no-log --profile "$prf" --report-file "$tmp" >/dev/null 2>&1
    fi
    rc=$?
    grep -E '^(lynis_version|hardening_index|warning\[\]|suggestion\[\]|tests_executed|report_datetime_start|report_datetime_end)=' "$tmp" 2>/dev/null
    rm -f "$tmp" "$prf"
    # Lynis trả mã khác 0 khi có cảnh báo; chỉ coi là lỗi nếu bị timeout (124)
    [ "$rc" = 124 ] && return 124
    return 0
}

# -----------------------------------------------------------------------------
section meta              c_meta
section os_release        c_os_release
section kernel            c_kernel
section sysctl            c_sysctl
section sshd_effective    c_sshd_effective
section sshd_config       c_sshd_config
section ufw               c_ufw
section nft_chains        c_nft_chains
section listen            c_listen
section services          c_services
section packages          c_packages
section apt_upgradable    c_apt_upgradable
section apt_meta          c_apt_meta
section login_defs        c_login_defs
section pwquality         c_pwquality
section pam_password      c_pam_password
section passwd            c_passwd
section passwd_status     c_passwd_status
section lastlog           c_lastlog
section sudoers           c_sudoers
section file_perms        c_file_perms
section world_writable_etc c_world_writable_etc
section auditd            c_auditd
section journald          c_journald
section nginx             c_nginx
section postgres          c_postgres
section suid              c_suid
section secret_files      c_secret_files
section cron_root         c_cron_root
section systemd_root      c_systemd_root
section file_caps         c_file_caps
section priv_groups       c_priv_groups
section web_exposed       c_web_exposed
section ssh_keys_perms    c_ssh_keys_perms
section lynis             c_lynis
echo "@@SECAUDIT-DONE@@"
