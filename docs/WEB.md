# Giao diện web

Giao diện web chạy chung tiến trình với bot khi chạy lệnh `secaudit bot`. Nó được bật bằng khóa `bot.web_bind` trong `config/secaudit.yaml`, trong lab là `10.10.10.10:8080`. Giao diện web dùng chung hàng đợi việc và trần chi phí với bot Telegram.

| Trang | Nội dung |
|---|---|
| Tổng quan | Điểm tuân thủ, phát hiện của tầng 1 và sau khi agent đánh giá, sơ đồ mạng tô màu theo rủi ro, chuỗi tấn công, tóm tắt, lộ trình khắc phục, xu hướng điểm |
| Kiểm toán | Nút quét, phân tích bằng Haiku hoặc Sonnet, hoặc quét rồi phân tích; nhật ký trực tiếp từng bước của agent |
| Lần quét | Danh sách các lần quét, báo cáo tầng 1, `bao_cao.html` và nhật ký agent |
| Cảnh báo | Các cảnh báo Wazuh đã nhận, việc kích hoạt hay bỏ qua kèm lý do, kết luận của agent về sự kiện |
| Thực nghiệm | So sánh kịch bản A và B, chỉ số các lần chạy agent, độ chính xác của tầng 1 |

## Đăng nhập

Mật khẩu quản trị nằm trong `~/.config/secaudit/web_password`. Nếu tệp chưa có, hệ thống tự sinh mật khẩu ngẫu nhiên. Muốn đổi mật khẩu thì ghi đè tệp rồi chạy `systemctl --user restart secaudit-bot`.

Tài khoản chỉ xem là tùy chọn. Ghi mật khẩu vào `~/.config/secaudit/web_viewer_password` để bật. Tài khoản này không thấy nút chạy việc, và máy chủ trả mã 403 nếu tài khoản này cố gửi việc.

Cookie phiên có cờ HttpOnly và SameSite=Strict. Mọi yêu cầu POST đều bị kiểm tra Origin. Máy chủ chỉ phục vụ tệp `.html` trong thư mục `runs/`.

## Truy cập từ xa qua Tailscale

Chỉ auditor-01 tham gia mạng Tailscale và làm subnet router cho dải `10.10.10.0/24`. Các máy đích không cài Tailscale, để không làm thay đổi cấu hình đang được kiểm toán và không tạo đường đi nằm ngoài `network_policy.yaml`.

Trên auditor-01:

```bash
sudo tailscale up --hostname=secaudit-lab --advertise-routes=10.10.10.0/24 --accept-dns=false
```

Sau đó:

1. Trong trang quản trị Tailscale, duyệt route `10.10.10.0/24` ở mục Machines, máy secaudit-lab, Edit route settings.
2. Mời thành viên ở mục Users, Invite. Thành viên bật "Use Tailscale subnets" rồi mở `http://10.10.10.10:8080`.
3. Trên laptop đang chạy VMware, không bật "Use Tailscale subnets", để kết nối tới lab không bị đi vòng qua Tailscale.
