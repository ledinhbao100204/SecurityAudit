#!/bin/bash
# =============================================================================
# Cài secaudit trên auditor-01. Chạy bằng user thường (KHÔNG sudo), trong thư mục dự án:
#
#   cd ~/secaudit && bash lab/scripts/setup_auditor.sh
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" != 0 ] || { echo "Không chạy bằng sudo. Chạy:  bash $0"; exit 1; }
[ "$(hostname)" = "auditor-01" ] || echo "CẢNH BÁO: máy này tên '$(hostname)', không phải auditor-01."

echo "[1/4] Cài gói hệ thống (sẽ hỏi mật khẩu sudo)"
sudo apt-get -o DPkg::Lock::Timeout=600 update -q
sudo apt-get -o DPkg::Lock::Timeout=600 install -y -q python3-venv python3-pip openssh-client

echo "[2/4] Tạo môi trường Python và cài secaudit"
python3 -m venv .venv
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -e ".[dev]"

echo "[3/4] Tạo khoá SSH dùng riêng cho audit"
mkdir -p ~/.ssh ~/.config/secaudit
chmod 700 ~/.ssh
if [ ! -f ~/.ssh/secaudit_ed25519 ]; then
    ssh-keygen -q -t ed25519 -N "" -C "secaudit@auditor-01" -f ~/.ssh/secaudit_ed25519
fi

echo "[4/4] Tự kiểm tra"
secaudit rules lint
python -m pytest -q 2>&1 | tail -n 1
secaudit run --replay samples/lab --runs-dir /tmp/secaudit-selftest >/dev/null 2>&1 \
    && echo "  OK: chạy thử trên dữ liệu mẫu thành công" \
    || echo "  LỖI: chạy thử trên dữ liệu mẫu thất bại"

echo
echo "Xong. Mỗi lần mở terminal mới:  cd ~/secaudit && source .venv/bin/activate"
