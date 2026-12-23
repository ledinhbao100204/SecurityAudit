#!/bin/bash
# =============================================================================
# Đặt danh tính và IP tĩnh cho MỘT máy ảo lab, ngay sau khi clone từ máy mẫu.
# Chạy trong cửa sổ console của VMware (không chạy qua SSH, vì IP sẽ đổi):
#
#   sudo bash ~/secaudit/lab/scripts/vm_init.sh web-01
#   sudo bash ~/secaudit/lab/scripts/vm_init.sh --dry-run web-01   (chỉ xem trước)
#
# Script làm 6 việc:
#   1. Đặt hostname
#   2. Ghi /etc/hosts gồm tên cả 5 máy lab
#   3. Tạo machine-id mới (mỗi máy clone phải khác nhau)
#   4. Tạo SSH host key mới (để auditor phân biệt được các máy)
#   5. Tắt cấu hình mạng của cloud-init, ghi netplan IP tĩnh
#   6. Áp dụng mạng mới và tự kiểm tra
# =============================================================================
set -euo pipefail

SUBNET_PREFIX="10.10.10"
GATEWAY="${SUBNET_PREFIX}.2"          # NAT gateway + DNS của VMware VMnet8
declare -A IPS=(
    [auditor-01]="${SUBNET_PREFIX}.10"
    [web-01]="${SUBNET_PREFIX}.21"
    [golden-01]="${SUBNET_PREFIX}.22"
    [db-01]="${SUBNET_PREFIX}.31"
    [jump-01]="${SUBNET_PREFIX}.41"
    [tools-01]="${SUBNET_PREFIX}.50"     # máy công cụ: OpenVAS (Greenbone) chạy bằng Docker
)
ORDER=(auditor-01 web-01 golden-01 db-01 jump-01 tools-01)
# ws-01 (Windows 10, 10.10.10.51) đặt IP bằng tay trong Windows; chỉ thêm vào /etc/hosts
EXTRA_HOSTS="${SUBNET_PREFIX}.51 ws-01"

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then DRY_RUN=1; shift; fi
NAME="${1:-}"

usage() {
    echo "Cách dùng: sudo bash vm_init.sh <tên máy>"
    echo "Tên máy hợp lệ: ${ORDER[*]}"
    exit 1
}
[ -n "$NAME" ] || usage
[ -n "${IPS[$NAME]:-}" ] || { echo "Tên máy không hợp lệ: '$NAME'"; usage; }
ADDR="${IPS[$NAME]}"

# Card mạng đầu tiên không phải loopback (trên VMware thường là ens33)
IFACE="$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d@ -f1)"
[ -n "$IFACE" ] || { echo "Không tìm thấy card mạng."; exit 1; }

hosts_content() {
    cat <<EOF
127.0.0.1   localhost
127.0.1.1   ${NAME}
::1         localhost ip6-localhost ip6-loopback
ff02::1     ip6-allnodes
ff02::2     ip6-allrouters

# --- secaudit lab (VMware VMnet8 ${SUBNET_PREFIX}.0/24) ---
EOF
    local h
    for h in "${ORDER[@]}"; do printf '%-11s %s\n' "${IPS[$h]}" "$h"; done
    printf '%-11s %s\n' ${EXTRA_HOSTS}
}

# Ubuntu Desktop quản lý mạng bằng NetworkManager, Ubuntu Server dùng systemd-networkd
RENDERER="networkd"
if systemctl is-active --quiet NetworkManager 2>/dev/null; then RENDERER="NetworkManager"; fi

netplan_content() {
    cat <<EOF
# secaudit lab: IP tĩnh cho ${NAME}
network:
  version: 2
  renderer: ${RENDERER}
  ethernets:
    ${IFACE}:
      dhcp4: false
      dhcp6: false
      addresses: [${ADDR}/24]
      routes:
        - to: default
          via: ${GATEWAY}
      nameservers:
        addresses: [${GATEWAY}]
EOF
}

if [ "$DRY_RUN" = 1 ]; then
    echo "=== Xem trước cho ${NAME} (${ADDR}) trên card ${IFACE}, renderer ${RENDERER} ==="
    echo "--- /etc/hosts ---";                       hosts_content
    echo "--- /etc/netplan/01-secaudit-lab.yaml ---"; netplan_content
    exit 0
fi

[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng sudo:  sudo bash $0 $NAME"; exit 1; }
# Nếu chạy qua SSH, phiên sẽ đứt khi đổi IP: bỏ qua SIGHUP để script vẫn chạy đến hết
trap '' HUP
if [ -n "${SSH_CONNECTION:-}" ]; then
    echo "CẢNH BÁO: bạn đang chạy qua SSH. Khi đổi IP, phiên SSH này sẽ bị ngắt."
    echo "Nên chạy trong cửa sổ console của VMware. Tiếp tục sau 10 giây (Ctrl+C để huỷ)..."
    sleep 10
fi

echo "[1/6] Đặt hostname: ${NAME}"
hostnamectl set-hostname "$NAME"

echo "[2/6] Ghi /etc/hosts"
hosts_content > /etc/hosts

echo "[3/6] Tạo machine-id mới"
rm -f /etc/machine-id
systemd-machine-id-setup >/dev/null

echo "[4/6] Tạo SSH host key mới"
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
systemctl restart ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || true

echo "[5/6] Ghi netplan IP tĩnh ${ADDR}/24 trên ${IFACE}"
if [ -d /etc/cloud ]; then
    mkdir -p /etc/cloud/cloud.cfg.d
    echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
fi
BACKUP="/root/netplan-backup-$(date +%Y%m%d%H%M%S)"
mkdir -p "$BACKUP"
find /etc/netplan -maxdepth 1 -name '*.yaml' ! -name '01-secaudit-lab.yaml' -exec mv {} "$BACKUP"/ \;
netplan_content > /etc/netplan/01-secaudit-lab.yaml
chmod 600 /etc/netplan/01-secaudit-lab.yaml
netplan generate

echo "[6/6] Áp dụng mạng mới (nếu đang SSH, phiên sẽ đứt ở đây: đó là bình thường)"
if [ "$RENDERER" = "NetworkManager" ]; then
    # Bỏ các kết nối DHCP cũ mà NetworkManager tự tạo, để chỉ còn cấu hình IP tĩnh của lab.
    # Làm SAU khi đã ghi netplan, vì xoá kết nối là mất mạng ngay.
    nmcli -t -f NAME,TYPE connection show 2>/dev/null | awk -F: '$2 ~ /ethernet/ && $1 !~ /^netplan-/ {print $1}' | while read -r c; do
        nmcli connection delete "$c" >/dev/null 2>&1 || true
    done
fi
netplan apply
sleep 3

echo
echo "===== Kiểm tra ====="
ok=1
CUR="$(ip -4 -o addr show "$IFACE" | awk '{print $4}' | head -n 1)"
if [ "$CUR" = "${ADDR}/24" ]; then echo "  OK   IP: $CUR"; else echo "  LỖI  IP hiện tại: ${CUR:-không có} (mong đợi ${ADDR}/24)"; ok=0; fi
if ping -c 1 -W 2 "$GATEWAY" >/dev/null 2>&1; then echo "  OK   ping gateway ${GATEWAY}"; else echo "  LỖI  không ping được gateway ${GATEWAY}"; ok=0; fi
if getent hosts archive.ubuntu.com >/dev/null 2>&1; then echo "  OK   phân giải tên miền (DNS)"; else echo "  LỖI  không phân giải được tên miền"; ok=0; fi
echo "  hostname: $(hostname)"
echo
if [ "$ok" = 1 ]; then
    echo "XONG: ${NAME} = ${ADDR}. Từ Windows có thể SSH:  ssh ${SUDO_USER:-$(id -un)}@${ADDR}"
    echo "BẮT BUỘC: khởi động lại máy ngay (sudo reboot). machine-id vừa đổi, chưa reboot thì"
    echo "          mỗi lần đăng nhập SSH sẽ bị treo khoảng 25 giây (dbus/systemd-logind dùng ID cũ)."
else
    echo "CÓ LỖI. Kiểm tra lại VMnet8 đã đặt subnet ${SUBNET_PREFIX}.0 trong Virtual Network Editor chưa."
    echo "Cấu hình mạng cũ được lưu ở ${BACKUP}"
    exit 1
fi
