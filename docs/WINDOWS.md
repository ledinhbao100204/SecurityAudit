# Thu thập cấu hình Windows

`src/secaudit/helper/collect.ps1` là bộ thu thập chỉ đọc cho Windows 10/11, chạy qua OpenSSH với forced command,
tương tự `collect.sh` bên Linux. Nó đọc **trạng thái hiệu lực** (Get-SmbServerConfiguration, RDP-Tcp\UserAuthentication,
Get-NetFirewallProfile kèm loại mạng đang dùng, nhóm Administrators theo SID, secedit, Windows Update, Defender, UAC,
cổng nghe), khác với bộ CIS Windows của Wazuh SCA vốn chỉ đọc khóa Group Policy.

## Chuẩn bị máy đích (một lần)

Cần OpenSSH Server đang chạy. Trên máy đích, PowerShell quyền Administrator:

```powershell
powershell -ExecutionPolicy Bypass -File provision_windows.ps1 `
  -PublicKey "<nội dung ~/.ssh/secaudit_ed25519.pub trên auditor>" -Helper .\collect.ps1
```

Script tạo tài khoản `secaudit` (mật khẩu ngẫu nhiên, chỉ đăng nhập bằng khoá), thêm vào Administrators, cài helper vào
`C:\ProgramData\secaudit`, ghi khoá vào `administrators_authorized_keys` với
`command="powershell ... collect.ps1",no-pty,no-port-forwarding,...`. Chạy lại an toàn.

Sau đó trên auditor: `secaudit run --hosts ws-01 --accept-new-hostkeys` (lần đầu).

## Quy tắc

`rules/windows/windows.yaml`: WIN-001 SMBv1 · WIN-002 ký SMB · WIN-003 RDP/NLA · WIN-004 firewall mọi profile ·
WIN-005 Administrators ngoài danh sách duyệt (`policy.windows_approved_admins`) · WIN-006 độ dài mật khẩu ·
WIN-007 khoá tài khoản · WIN-008 cập nhật tự động · WIN-009 Defender · WIN-010 UAC · WIN-011 Guest.

## Đối chiếu với Wazuh SCA (ws-01, 25/11/2026)

Wazuh SCA bắt đúng 2/6 lỗi gài và báo PASS sai ở 3 check (SMBv1 server, NLA, firewall Public) vì chỉ đọc khóa GPO.
Chi tiết: `lab/ws01_wazuh_map.yaml`. Các check này được đánh dấu `gpo_only` trong `rules/wazuh_known_issues.yaml`;
agent luôn thấy chúng (`passed_with_known_issue`) và verifier không cho ghi `confirmed` khi dẫn một check Wazuh PASS.
