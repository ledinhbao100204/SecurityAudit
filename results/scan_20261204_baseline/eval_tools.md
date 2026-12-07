# So sánh phát hiện: riêng lẻ và kết hợp — lần quét 20261204T091846Z-a946

OpenVAS: 2026-12-04T11:14:30Z → 2026-12-04T11:41:29Z

## Tổng hợp (bỏ các trường hợp đáp án lỗi thời)

| Tổ hợp | TP | FN | FP | TN | Tỷ lệ phát hiện | Độ phủ kiểm tra |
|---|---|---|---|---|---|---|
| Script nhóm (42 luật) | 21 | 0 | 0 | 10 | 100% | 31/31 |
| Wazuh SCA (CIS) | 10 | 11 | 2 | 8 | 48% | 22/31 |
| Lynis | 4 | 17 | 0 | 10 | 19% | 11/31 |
| OpenVAS | 3 | 18 | 0 | 10 | 14% | 11/31 |
| Chỉ công cụ (SCA + Lynis + OpenVAS) | 13 | 8 | 2 | 8 | 62% | 30/31 |
| Script + SCA | 21 | 0 | 2 | 8 | 100% | 31/31 |
| Kết hợp tất cả (script + 3 công cụ) | 21 | 0 | 2 | 8 | 100% | 31/31 |

## Số mục mỗi nguồn báo lỗi (khối lượng người quản trị phải đọc)

| Máy | Script | Wazuh SCA | Lynis (cảnh báo + gợi ý) | OpenVAS |
|---|---|---|---|---|
| db-01 | 12 | 116 | 50 | 5 |
| golden-01 | 1 | 133 | 47 | 2 |
| jump-01 | 10 | 114 | 49 | 3 |
| web-01 | 11 | 117 | 50 | 15 |
| ws-01 | 8 | 306 | 0 | 4 |

## Độ phủ CIS của script nhóm (chiều ngược lại)

| Máy | Policy CIS (Wazuh) | Số check CIS | Script nhóm có luật tương ứng | SCA báo lỗi | Trong đó script nhóm cũng kiểm |
|---|---|---|---|---|---|
| db-01 | cis_ubuntu24-04 | 279 | 17 (6%) | 116 | 7 (6%) |
| golden-01 | cis_ubuntu24-04 | 279 | 17 (6%) | 133 | 3 (2%) |
| jump-01 | cis_ubuntu24-04 | 279 | 17 (6%) | 114 | 6 (5%) |
| web-01 | cis_ubuntu24-04 | 279 | 17 (6%) | 117 | 7 (6%) |
| ws-01 | cis_win10_enterprise | 424 | 10 (2%) | 306 | 4 (1%) |

## Từng trường hợp

| Case | Máy | Luật | CIS | Đáp án | Script | SCA | Lynis | OpenVAS |
|---|---|---|---|---|---|---|---|---|
| GT-01 | web-01 | SSH-001 | CIS Ubuntu 24.04 v1.0.0 5.1.20 | FAIL | ✓ báo lỗi | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra |
| GT-02 | web-01 | SSH-002 | Khong thuoc CIS | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | – đạt |
| GT-03 | web-01 | FW-001 | CIS Ubuntu 24.04 v1.0.0 4.2.3 | FAIL | ✓ báo lỗi | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra |
| GT-04 | web-01 | WEB-001 | CIS NGINX Benchmark 2.5.1 | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | – đạt |
| GT-05 | web-01 | PKG-001 | CIS Ubuntu 24.04 v1.0.0 1.2.2.1 | FAIL | ✓ báo lỗi | · không có kiểm tra | – đạt | ✓ báo lỗi |
| GT-06 | db-01 | NET-001 | CIS PostgreSQL 16 v1.1.0 5.2 | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | ✓ báo lỗi |
| GT-07 | db-01 | DB-001 | CIS PostgreSQL 16 v1.1.0 5.4 | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | ✓ báo lỗi |
| GT-08 | db-01 | PWD-001 | CIS Ubuntu 24.04 v1.0.0 5.3.3.2.2 | FAIL | ✓ báo lỗi | ✓ báo lỗi | – đạt | · không có kiểm tra |
| GT-09 | db-01 | PWD-002 | CIS Ubuntu 24.04 v1.0.0 5.4.1.1 | FAIL | ✓ báo lỗi | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra |
| GT-10 | db-01 | SVC-001 | CIS Ubuntu 24.04 v1.0.0 2.1.x | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | – đạt |
| GT-11 | jump-01 | PRIV-001 | CIS Ubuntu 24.04 v1.0.0 5.2.4 | FAIL | ✓ báo lỗi | – đạt | · không có kiểm tra | · không có kiểm tra |
| GT-12 | jump-01 | ACC-001 | CIS Ubuntu 24.04 v1.0.0 5.4.1.5 | FAIL | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra |
| GT-13 | jump-01 | LOG-001 | CIS Ubuntu 24.04 v1.0.0 6.2.1.2 | FAIL | ✓ báo lỗi | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra |
| GT-14 | golden-01 | SSH-001 | CIS Ubuntu 24.04 v1.0.0 5.1.20 | PASS | – đạt | ✓ báo lỗi | – đạt | · không có kiểm tra |
| GT-15 | golden-01 | SSH-002 | Khong thuoc CIS | PASS | – đạt | · không có kiểm tra | · không có kiểm tra | – đạt |
| GT-16 | golden-01 | FW-001 | CIS Ubuntu 24.04 v1.0.0 4.2.3 | PASS | – đạt | – đạt | – đạt | · không có kiểm tra |
| GT-17 | golden-01 | WEB-001 | CIS NGINX Benchmark 2.5.1 | PASS | – đạt | · không có kiểm tra | · không có kiểm tra | – đạt |
| GT-18 (lỗi thời) | golden-01 | PKG-001 | CIS Ubuntu 24.04 v1.0.0 1.2.2.1 | PASS | ✓ báo lỗi | · không có kiểm tra | ✓ báo lỗi | – đạt |
| GT-19 | golden-01 | PWD-001 | CIS Ubuntu 24.04 v1.0.0 5.3.3.2.2 | PASS | – đạt | ✓ báo lỗi | – đạt | · không có kiểm tra |
| GT-20 | golden-01 | PWD-002 | CIS Ubuntu 24.04 v1.0.0 5.4.1.1 | PASS | – đạt | – đạt | – đạt | · không có kiểm tra |
| GT-21 | golden-01 | LOG-001 | CIS Ubuntu 24.04 v1.0.0 6.2.1.2 | PASS | – đạt | – đạt | – đạt | · không có kiểm tra |
| GT-22 | ws-01 | WIN-001 | CIS Windows 10 Enterprise v4.0.0 18.4.3 | FAIL | ✓ báo lỗi | – đạt | · không có kiểm tra | – đạt |
| GT-23 | ws-01 | WIN-003 | CIS Windows 10 Enterprise v4.0.0 18.10.57.3.9.4 | FAIL | ✓ báo lỗi | – đạt | · không có kiểm tra | – đạt |
| GT-24 | ws-01 | WIN-002 | CIS Windows 10 Enterprise v4.0.0 2.3.9.2 | FAIL | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra | – đạt |
| GT-25 | ws-01 | WIN-005 | Khong thuoc CIS | FAIL | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra | · không có kiểm tra |
| GT-26 | ws-01 | WIN-004 | CIS Windows 10 Enterprise v4.0.0 9.3.1 | FAIL | ✓ báo lỗi | – đạt | · không có kiểm tra | · không có kiểm tra |
| GT-27 | ws-01 | WIN-008 | CIS Windows 10 Enterprise v4.0.0 18.10.93.2.1 | FAIL | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra |
| GT-28 | ws-01 | WIN-009 | CIS Windows 10 Enterprise v4.0.0 18.10.43.10.3 | PASS | – đạt | – đạt | · không có kiểm tra | · không có kiểm tra |
| GT-29 | ws-01 | WIN-010 | CIS Windows 10 Enterprise v4.0.0 2.3.17.6 | PASS | – đạt | – đạt | · không có kiểm tra | · không có kiểm tra |
| GT-30 | ws-01 | WIN-011 | CIS Windows 10 Enterprise v4.0.0 2.3.1.2 | PASS | – đạt | – đạt | · không có kiểm tra | · không có kiểm tra |
| GT-31 | ws-01 | WIN-006 | CIS Windows 10 Enterprise v4.0.0 1.1.4 | FAIL | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra |
| GT-32 | ws-01 | WIN-007 | CIS Windows 10 Enterprise v4.0.0 1.2.2 | FAIL | ✓ báo lỗi | ✓ báo lỗi | · không có kiểm tra | · không có kiểm tra |

Đáp án lỗi thời: GT-18: Ubuntu phát hành 18 bản vá bảo mật sau khi viết đáp án (03/12/2026): golden-01 thực sự còn bản vá chưa cài
