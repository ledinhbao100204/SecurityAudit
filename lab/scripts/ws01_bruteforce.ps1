# Chạy TRÊN ws-01 (do demo_attack_ws01.* gửi sang qua SSH): dò mật khẩu tài khoản cũ olddev trên bastion jump-01
# qua luồng F7 (ws-01 -> jump-01:22, được phép theo network_policy). Mỗi lượt 3 mật khẩu sai -> Wazuh trên jump-01
# sinh cảnh báo dò mật khẩu (mức 10) với srcip 10.10.10.51. Chỉ dùng trong lab.
# Gọi ssh qua Start-Process có thời hạn: trong phiên SSH không tương tác, ssh/PowerShell có thể chờ stdin mãi.
$ProgressPreference = "SilentlyContinue"
$ask = Join-Path $env:TEMP "sa_ap.cmd"
$err = Join-Path $env:TEMP "sa_ssh_err.txt"
Set-Content -Path $ask -Value "@echo sai%RANDOM%" -Encoding ascii
$env:SSH_ASKPASS = $ask; $env:SSH_ASKPASS_REQUIRE = "force"; $env:DISPLAY = "localhost:0"
$opts = "-n -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o PubkeyAuthentication=no " +
        "-o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=3 -o ConnectTimeout=5"
try {
    for ($i = 1; $i -le 3; $i++) {
        Write-Output "[ws-01 -> jump-01] luot $i/3: thu 3 mat khau cho olddev@10.10.10.41"
        $p = Start-Process -FilePath ssh -ArgumentList "$opts olddev@10.10.10.41 exit" -NoNewWindow -PassThru `
             -RedirectStandardError $err
        if (-not $p.WaitForExit(20000)) { $p.Kill(); Write-Output "  (het thoi gian)" }
        Get-Content $err -ErrorAction SilentlyContinue | Select-Object -Last 1
        Start-Sleep -Seconds 1
    }
} finally {
    Remove-Item $ask, $err -ErrorAction SilentlyContinue
}
