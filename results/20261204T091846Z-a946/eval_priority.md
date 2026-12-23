# Thí nghiệm ưu tiên khắc phục — lần quét 20261204T091846Z-a946

3 chuỗi tấn công (lab/priority_chains.yaml). Ô = số chuỗi bị cắt sau khi sửa k mục đầu danh sách.

| Cách | Số mục trong danh sách | k=3 | k=5 | k=10 | k=20 | k=50 | Số mục phải sửa để cắt hết chuỗi | Ghi chú |
|---|---|---|---|---|---|---|---|---|
| Chỉ Wazuh SCA | 786 | 0.0/3 | 0.0/3 | 0.0/3 | 0.1/3 | 0.2/3 | 525 | không có mức nghiêm trọng: thứ tự ngẫu nhiên, trung bình 2000 lần |
| Chỉ Lynis | 196 | 0.0/3 | 0.0/3 | 0.0/3 | 0.1/3 | 0.3/3 | không cắt hết | cảnh báo trước, gợi ý sau |
| Chỉ OpenVAS | 29 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | không cắt hết | theo CVSS giảm dần |
| Chỉ công cụ (gộp 3 công cụ) | 1011 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 2.0/3 | 510 | OpenVAS CVSS ≥ 7 → cảnh báo Lynis → phần còn lại ngẫu nhiên |
| Tầng 1 (L×I theo tài sản) | 42 | 2/3 | 2/3 | 3/3 | 3/3 | 3/3 | 7 | xếp theo điểm rủi ro |
| Auditor + agent (claude-sonnet-5-5-anth1) | 42 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 4 | danh sách ưu tiên của agent |
| Auditor + agent (claude-sonnet-5-5-fab1) | 42 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2 | danh sách ưu tiên của agent |
| Auditor + agent (claude-sonnet-5-5-tg25) | 42 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3 | danh sách ưu tiên của agent |
| Chuyên gia (đáp án) | 13 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3 | mốc tham chiếu |
