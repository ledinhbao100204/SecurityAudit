#!/bin/bash
# =============================================================================
# Dựng OpenVAS (Greenbone Community Edition, bản container) trên tools-01.
# Chạy trên tools-01 bằng user thường (KHÔNG sudo), script tự gọi sudo khi cần:
#
#   bash ~/secaudit/lab/scripts/tools/openvas_up.sh
#
# Lần đầu: tải image (vài GB) + đồng bộ dữ liệu lỗ hổng (feed) mất 1-3 giờ tuỳ mạng.
# Giao diện web chỉ nghe trên 127.0.0.1 của tools-01 (mặc định của Greenbone).
# Từ Windows mở bằng đường hầm SSH:
#   ssh -N -L 9443:127.0.0.1:443 vu@10.10.10.50     rồi vào https://127.0.0.1:9443
# =============================================================================
set -euo pipefail
[ "$(hostname)" = "tools-01" ] || { echo "Chạy script này trên tools-01 (máy hiện tại: $(hostname))."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Không chạy bằng sudo. Chạy: bash $0"; exit 1; }

DIR="$HOME/greenbone"
COMPOSE="$DIR/compose.yaml"
URL="https://greenbone.github.io/docs/latest/_static/compose.yaml"
DC=(docker compose -p greenbone -f "$COMPOSE")

echo "[1/4] Cài Docker (gói của Ubuntu) và curl"
sudo apt-get -o DPkg::Lock::Timeout=600 update -q
sudo apt-get -o DPkg::Lock::Timeout=600 install -y -q docker.io docker-compose-v2 curl
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"

echo "[2/4] Tải compose.yaml chính thức của Greenbone"
mkdir -p "$DIR"
curl -fsSL "$URL" -o "$COMPOSE"
[ -s "$COMPOSE" ] || { echo "Tải compose.yaml thất bại."; exit 1; }

echo "[3/4] Tải image (vài GB, có thể mất 10-30 phút)"
sudo "${DC[@]}" pull

echo "[4/4] Khởi động; dữ liệu feed sẽ tự đồng bộ ở nền (1-3 giờ lần đầu)"
sudo "${DC[@]}" up -d
sudo "${DC[@]}" ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'

cat <<MSG

Xong phần khởi động. Việc tiếp theo:
  1. Đặt mật khẩu admin cho giao diện web (thay MATKHAU):
       sudo docker compose -p greenbone -f $COMPOSE exec -u gvmd gvmd gvmd --user=admin --new-password='MATKHAU'
  2. Theo dõi đồng bộ feed (Ctrl+C để thoát xem, không dừng container):
       sudo docker compose -p greenbone -f $COMPOSE logs -f gvmd
  3. Từ PowerShell trên Windows, mở đường hầm rồi vào https://127.0.0.1:9443 :
       ssh -N -L 9443:127.0.0.1:443 vu@10.10.10.50
  Tắt OpenVAS khi không dùng (giải phóng RAM):  sudo docker compose -p greenbone -f $COMPOSE stop
  Bật lại:                                     sudo docker compose -p greenbone -f $COMPOSE start
MSG
