# Kết quả thực nghiệm (bản mẫu đã làm sạch)

- `scan_20261204_baseline/`: lần quét chuẩn 20261204T091846Z-a946 dùng cho mục 4.2 của báo cáo
  (`results.json` của tầng 1 kèm Wazuh SCA, Lynis, OpenVAS; `eval_tools.*` so sánh riêng lẻ/kết hợp;
  `eval_priority.md` thứ tự ưu tiên; `cis_map_draft.csv` ánh xạ 42 luật sang CIS).
- `agent_runs/`: kết quả của agent (Claude Sonnet 5.5, cách react_verify) trên lần quét 20261203T003714Z-9749.
- `tools01_unplanted/`: lần quét 20261205T071457Z-7de4 trên tools-01, máy không gài lỗi (mục 4.4).

Không gồm đầu ra thô của bộ thu thập (`runs/*/raw`, `facts`) và hội thoại agent (`transcript.jsonl`).
Địa chỉ IP và tài khoản trong các tệp là của phòng thí nghiệm ảo, không phải hệ thống thật.
