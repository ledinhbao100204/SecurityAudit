# Mô phỏng kẻ tấn công từ Internet dò mật khẩu root qua SSH vào web-01 (demo luồng Wazuh -> secaudit).
# Chạy trên laptop (Windows), trong PowerShell:
#   powershell -ExecutionPolicy Bypass -File demo_attack.ps1
# Mỗi lượt thử 3 mật khẩu sai trong một phiên SSH -> PAM ghi "more authentication failures"
# -> Wazuh rule 2502 (mức 10) -> bot tự kiểm toán. Chỉ dùng trong lab.
# Nếu máy không hỗ trợ SSH_ASKPASS, ssh sẽ hỏi mật khẩu: gõ bừa 3 lần mỗi lượt là được.
param([string]$Target = "10.10.10.21", [string]$User = "root", [int]$Rounds = 3)

$ask = Join-Path $env:TEMP "sa_askpass.cmd"
Set-Content -Path $ask -Value "@echo sai$(Get-Random)" -Encoding ascii
$env:SSH_ASKPASS = $ask; $env:SSH_ASKPASS_REQUIRE = "force"; $env:DISPLAY = "localhost:0"
try {
    for ($i = 1; $i -le $Rounds; $i++) {
        Write-Host "[$i/$Rounds] Thu dang nhap $User@$Target ..." -ForegroundColor Yellow
        ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o PubkeyAuthentication=no `
            -o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=3 `
            -o ConnectTimeout=5 "$User@$Target" exit 2>&1 | Select-Object -Last 1
        Start-Sleep -Seconds 1
    }
} finally {
    Remove-Item $ask -ErrorAction SilentlyContinue
    Remove-Item Env:SSH_ASKPASS, Env:SSH_ASKPASS_REQUIRE, Env:DISPLAY -ErrorAction SilentlyContinue
}
Write-Host "Xong. Cho ~30 giay: Telegram se bao 'Wazuh canh bao', trang Canh bao tren web hien su kien." -ForegroundColor Green
