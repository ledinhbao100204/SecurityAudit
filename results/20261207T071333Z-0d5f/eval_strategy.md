# Thí nghiệm cách suy luận — lần quét 20261207T071333Z-0d5f

Trung bình ± độ lệch chuẩn qua các lần lặp. Độ lệch chuẩn nhỏ = ổn định. 'Lỗi verifier' = số lỗi verifier tìm thấy trong kết quả cuối (với react_verify là số lần bắt sửa).

| Chiến lược | Số lần (hoàn tất) | Chuỗi đáp án tìm ra | Kendall τ | Top-3 trùng | ATT&CK Jaccard | Lỗi verifier | Số bước | Chi phí ước tính (USD) | Thời gian (s) |
|---|---|---|---|---|---|---|---|---|---|
| react_verify | 3 (3) | 1.00 ± 0.00 / 2 | 0.30 ± 0.20 | 1.00 ± 0.00 | 0.62 ± 0.06 | 4.7 ± 0.9 | 20 ± 3 | 0.13 ± 0.05 | 247 ± 8 |
| react_noverify | 3 (3) | 1.00 ± 0.00 / 2 | 0.29 ± 0.10 | 1.00 ± 0.00 | 0.63 ± 0.03 | 22.3 ± 8.8 | 15 ± 2 | 0.05 ± 0.03 | 157 ± 36 |
| single_shot | 3 (2) | 0.00 ± 0.00 / 2 | 0.42 ± 0.08 | 1.00 ± 0.82 | 0.64 ± 0.08 | 5.3 ± 2.9 | 1 ± 0 | 0.01 ± 0.00 | 39 ± 6 |
