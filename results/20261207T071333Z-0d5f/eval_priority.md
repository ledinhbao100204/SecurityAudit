# Thí nghiệm ưu tiên khắc phục — lần quét 20261207T071333Z-0d5f

3 chuỗi tấn công (lab/priority_chains.yaml). Ô = số chuỗi bị cắt sau khi sửa k mục đầu danh sách.

| Cách | Số mục trong danh sách | k=3 | k=5 | k=10 | k=20 | k=50 | Số mục phải sửa để cắt hết chuỗi | Ghi chú |
|---|---|---|---|---|---|---|---|---|
| Chỉ Wazuh SCA | 822 | 0.0/3 | 0.0/3 | 0.0/3 | 0.1/3 | 0.2/3 | 549 | không có mức nghiêm trọng: thứ tự ngẫu nhiên, trung bình 2000 lần |
| Chỉ Lynis | 189 | 0.0/3 | 0.0/3 | 0.0/3 | 0.1/3 | 0.3/3 | không cắt hết | cảnh báo trước, gợi ý sau |
| Chỉ OpenVAS | 30 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | không cắt hết | theo CVSS giảm dần |
| Chỉ công cụ (gộp 3 công cụ) | 1041 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 530 | OpenVAS CVSS ≥ 7 → cảnh báo Lynis → phần còn lại ngẫu nhiên |
| Tầng 1 (L×I theo tài sản) | 13 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 5 | xếp theo điểm rủi ro |
| Auditor + agent (claude-haiku-5-5-exp-react_noverify-r1) | 23 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 5 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-react_noverify-r2) | 26 | 2/3 | 2/3 | 2/3 | 3/3 | 3/3 | 15 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-react_noverify-r3) | 21 | 2/3 | 2/3 | 3/3 | 3/3 | 3/3 | 9 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-react_verify-r1) | 19 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 5 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-react_verify-r2) | 25 | 2/3 | 2/3 | 3/3 | 3/3 | 3/3 | 9 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-react_verify-r3) | 15 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 5 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-single_shot-r1) | 0 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | không cắt hết | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-single_shot-r2) | 16 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 4 | danh sách ưu tiên của agent |
| Auditor + agent (claude-haiku-5-5-exp-single_shot-r3) | 18 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3 | danh sách ưu tiên của agent |
| Chuyên gia (đáp án) | 13 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3 | mốc tham chiếu |
