# =============================================================================
# Chuẩn bị máy Windows để secaudit thu thập cấu hình (tương đương provision_target.sh bên Linux).
#
#  - Tạo tài khoản cục bộ 'secaudit' (mật khẩu ngẫu nhiên dài, không ai biết; chỉ đăng nhập bằng khoá SSH),
#    thêm vào Administrators (cần quyền này để đọc cấu hình SMB, firewall, chính sách bảo mật).
#  - Cài helper vào C:\ProgramData\secaudit\collect.ps1, chỉ Administrators/SYSTEM ghi được.
#  - Thêm khoá công khai của auditor vào C:\ProgramData\ssh\administrators_authorized_keys với forced command:
#    khoá này CHỈ chạy được collect.ps1 (không shell, không pty, không chuyển tiếp cổng).
#
# Chạy bằng PowerShell quyền Administrator trên máy đích:
#   powershell -ExecutionPolicy Bypass -File provision_windows.ps1 -PublicKey "ssh-ed25519 AAAA... secaudit@auditor-01" -Helper .\collect.ps1
# Chạy lại an toàn (idempotent). Cần OpenSSH Server đang chạy.
# =============================================================================
param(
    [Parameter(Mandatory = $true)][string]$PublicKey,
    [string]$Helper = ".\collect.ps1",
    [string]$User = "secaudit"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Can chay voi quyen Administrator" }
if ($PublicKey -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+) [A-Za-z0-9+/=]+') { throw "PublicKey khong hop le" }
if (-not (Test-Path $Helper)) { throw "Khong thay helper: $Helper" }

function Lock-Acl([string]$Path) {
    # Chỉ SYSTEM và Administrators có quyền; bỏ kế thừa (sshd từ chối file khoá mà người khác ghi được)
    & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls loi tren $Path" }
}

# 1. Tài khoản thu thập
$adminGroup = Get-LocalGroup -SID "S-1-5-32-544"
if (-not (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)) {
    $bytes = New-Object byte[] 48
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + "aA1!") -AsPlainText -Force
    New-LocalUser -Name $User -Password $pw -PasswordNeverExpires -UserMayNotChangePassword `
        -Description "secaudit: thu thap cau hinh chi doc (khoa SSH)" | Out-Null
    Write-Host "[+] Tao tai khoan $User"
} else { Write-Host "[=] Tai khoan $User da co" }
if (-not (Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$User" })) {
    Add-LocalGroupMember -Group $adminGroup -Member $User
    Write-Host "[+] Them $User vao $($adminGroup.Name)"
}

# 2. Helper
$dir = "C:\ProgramData\secaudit"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item -Force $Helper "$dir\collect.ps1"
Lock-Acl $dir
Lock-Acl "$dir\collect.ps1"
Write-Host "[+] Helper: $dir\collect.ps1"

# 3. Khoá SSH với forced command
$ak = "C:\ProgramData\ssh\administrators_authorized_keys"
$opts = 'command="powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\secaudit\collect.ps1",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding'
$keyBody = ($PublicKey -split ' ')[1]
$lines = @()
if (Test-Path $ak) { $lines = @(Get-Content $ak | Where-Object { $_ -and ($_ -notmatch [regex]::Escape($keyBody)) }) }
$lines += "$opts $PublicKey"
Set-Content -Path $ak -Value $lines -Encoding ascii
Lock-Acl $ak
Write-Host "[+] Khoa auditor da them vao $ak (forced command)"

# 4. sshd phải dùng administrators_authorized_keys cho nhóm Administrators (mặc định của OpenSSH cho Windows)
$cfg = Get-Content "C:\ProgramData\ssh\sshd_config" -Raw
if ($cfg -notmatch '(?m)^\s*Match Group administrators') {
    Write-Warning "sshd_config khong co 'Match Group administrators' -> khoa trong $ak se khong duoc dung"
}
Write-Host "@@PROVISION-OK@@"
