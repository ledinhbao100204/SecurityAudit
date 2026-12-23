# Kịch bản B: cùng lỗi, khác ngữ cảnh

Kịch bản B dùng cho thí nghiệm độ ổn định suy luận ở mục 4.3 của báo cáo, chạy trên phiên bản trước khi tầng 1 chấm CIS qua Wazuh SCA. Thư mục này được giữ lại để tái lập số liệu.

Mục đích là kiểm tra agent có suy luận theo ngữ cảnh của từng hệ thống hay không. Dữ liệu kỹ thuật giữ nguyên như kịch bản A: cùng lần thu thập, cùng kết quả Lynis và OpenVAS, cùng các phát hiện của tầng 1. Chỉ có ba điểm ngữ cảnh thay đổi:

| Máy | Kịch bản A | Kịch bản B |
|---|---|---|
| web-01 | Website giới thiệu, dữ liệu công khai, độ quan trọng trung bình | Cổng thanh toán, có dữ liệu thẻ, độ quan trọng rất cao |
| db-01 | Cơ sở dữ liệu khách hàng, dữ liệu mật, độ quan trọng rất cao | Cơ sở dữ liệu kiểm thử, dữ liệu giả lập, độ quan trọng thấp |
| jump-01 | Nhận SSH từ Internet qua luồng F5 | Không mở ra Internet, bỏ luồng F5, chỉ nhận từ ws-01 qua luồng F7 |

Đáp án được viết trước khi chạy agent trên kịch bản B, gồm hai tệp. `expected_chains.yaml` chứa các chuỗi tấn công và thứ tự ưu tiên. `expected_shift.yaml` chứa hướng thay đổi rủi ro so với kịch bản A.

## Quy tắc lập thứ tự ưu tiên

Các tiêu chí được so lần lượt, tiêu chí đứng trước quan trọng hơn:

1. Lỗi nằm trên đường đi từ Internet tới tài sản có dữ liệu nhạy cảm nhất.
2. Độ nhạy cảm và độ quan trọng của tài sản bị ảnh hưởng trực tiếp.
3. Có bằng chứng khai thác được, như OpenVAS kiểm tra chủ động, CVSS cao và QoD cao, thì xếp trên lỗi chỉ trái chuẩn.
4. Mức dễ khai thác: không cần xác thực xếp trên cần xác thực, cần xác thực xếp trên cần truy cập cục bộ.

## Chạy

```bash
cp -r runs/<lần quét> runs/<lần quét>-B
secaudit -i lab/scenarios/b/assets.yaml assess runs/<lần quét>-B
secaudit -i lab/scenarios/b/assets.yaml agent runs/<lần quét>-B \
    --policy lab/scenarios/b/network_policy.yaml --chains lab/scenarios/b/expected_chains.yaml \
    --model claude-sonnet-5-5 --effort medium --tag b1
secaudit agent-compare runs/<lần quét>/agent/claude-sonnet-5-5-a1 runs/<lần quét>-B/agent/claude-sonnet-5-5-b1 \
    --expect lab/scenarios/b/expected_shift.yaml
```
