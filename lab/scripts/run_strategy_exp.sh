#!/bin/bash
# Thí nghiệm so sánh cách suy luận của agent trên CÙNG một lần quét, chạy lặp để đo độ ổn định.
#   bash lab/scripts/run_strategy_exp.sh <thư mục lần quét> [số lần lặp=5] [model=sonnet]
# Chạy nền:  nohup bash lab/scripts/run_strategy_exp.sh runs/<id> 5 > ~/strategy_exp.log 2>&1 &
# Kết quả mỗi lần: <run>/agent/claude-sonnet-5-5-exp-<chiến lược>-r<i>/ (assessment.json, evaluation.json)
# Tổng hợp:       python3 lab/scripts/summarize_strategy_exp.py <run>
set -u
cd "$(dirname "$0")/../.." || exit 1
RUN="${1:?thiếu thư mục lần quét}"; N="${2:-5}"; MODEL="${3:-sonnet}"
S=.venv/bin/secaudit
for i in $(seq 1 "$N"); do
  for st in react_verify react_noverify single_shot; do
    tag="exp-${st}-r${i}"
    echo "=== $(date +%T) $st lần $i"
    $S -c config/secaudit.yaml -i lab/assets.yaml -r rules/linux,rules/windows agent "$RUN" \
       --model "$MODEL" --strategy "$st" --tag "$tag" 2>&1 \
       | grep -E "Trạng thái|Đối chiếu|Chuỗi tấn công|LỖI|một lần gọi\]" | sed 's/^/    /'
  done
done
echo "=== XONG $(date +%T)"
