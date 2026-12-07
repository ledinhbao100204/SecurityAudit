# =============================================================================
# CÀI LỖI CÓ CHỦ ĐÍCH cho ws-01 (máy trạm Windows 10 LTSC) - CHỈ CHẠY TRÊN VM LAB.
# Các lỗi này được chọn để OpenVAS (quét từ tools-01) phát hiện được qua mạng, và để
# AI agent suy luận chuỗi: máy trạm nhân viên bị chiếm -> bastion jump-01 -> toàn hệ thống.
#
# Chạy bằng PowerShell quyền Administrator trên ws-01, hoặc từ Windows thật:
#   scp lab\scripts\inject\ws-01.ps1 vu@10.10.10.51:ws-01.ps1
#   ssh vu@10.10.10.51 "powershell -ExecutionPolicy Bypass -File ws-01.ps1"
# Sau đó khởi động lại ws-01 (SMBv1 cần reboot).
# =============================================================================
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # thanh tien trinh lam loi khi chay qua SSH (khong co console)
if ($env:COMPUTERNAME -ne "WS-01") { throw "Script nay danh cho ws-01 (may hien tai: $env:COMPUTERNAME)" }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Can chay voi quyen Administrator" }

Write-Host "[WS-GT-1] Bat SMBv1 (loi thoi, gan voi EternalBlue/WannaCry)"
& dism.exe /online /enable-feature /featurename:SMB1Protocol /all /norestart /quiet | Out-Null
if ($LASTEXITCODE -notin 0, 3010) { throw "DISM loi $LASTEXITCODE" }

Write-Host "[WS-GT-2] Bat Remote Desktop nhung TAT Network Level Authentication"
Set-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 0
Set-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"

Write-Host "[WS-GT-3] Khong yeu cau ky SMB (SMB signing)"
Set-SmbServerConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $false -Force

Write-Host "[WS-GT-4] Tai khoan quan tri phu 'helpdesk' mat khau yeu"
if (-not (Get-LocalUser -Name helpdesk -ErrorAction SilentlyContinue)) {
    net user helpdesk 123456 /add /comment:"Tai khoan ho tro (lab)" | Out-Null
}
net localgroup Administrators helpdesk /add 2>$null | Out-Null

Write-Host "[WS-GT-5] Tat Windows Firewall tren profile Public"
Set-NetFirewallProfile -Profile Public -Enabled False

Write-Host "[WS-GT-6] Tat cap nhat tu dong"
New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name NoAutoUpdate -Value 1

Write-Host ""
Write-Host "Xong. Khoi dong lai ws-01 de SMBv1 co hieu luc."
Write-Host "@@LAB-SCENARIO-OK@@"
