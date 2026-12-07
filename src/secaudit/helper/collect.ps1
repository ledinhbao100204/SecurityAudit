# =============================================================================
# secaudit - bộ thu thập cấu hình CHỈ ĐỌC cho Windows (tương đương collect.sh bên Linux)
#
# Chạy trên máy đích qua OpenSSH, với forced command trong administrators_authorized_keys:
#   command="powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\secaudit\collect.ps1"
# Không thay đổi cấu hình. Ghi file tạm duy nhất là bản export secedit (xoá ngay sau khi đọc).
#
# Khác với Wazuh SCA (bộ CIS Windows đọc khóa Group Policy), script này đọc TRẠNG THÁI HIỆU LỰC:
# Get-SmbServerConfiguration, RDP-Tcp\UserAuthentication, Get-NetFirewallProfile, thành viên
# nhóm Administrators... Vì vậy cấu hình đặt thẳng (không qua GPO) vẫn bị phát hiện.
#
# Định dạng output giống collect.sh: các section bao bởi
#   @@SECAUDIT-BEGIN <tên>@@ ... @@SECAUDIT-END <tên> rc=<n>@@
# nội dung mỗi section là một dòng JSON.
# =============================================================================
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}
$HelperVersion = "w1.0.0"

function Section([string]$Name, [scriptblock]$Body) {
    [Console]::Out.WriteLine("@@SECAUDIT-BEGIN $Name@@")
    $rc = 0
    try {
        $obj = & $Body
        [Console]::Out.WriteLine(($obj | ConvertTo-Json -Compress -Depth 5))
    } catch {
        [Console]::Out.WriteLine((@{ error = "$($_.Exception.Message)" } | ConvertTo-Json -Compress))
        $rc = 1
    }
    [Console]::Out.WriteLine("@@SECAUDIT-END $Name rc=$rc@@")
}

function RegVal([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function IsoDate($d) { if ($d) { ([datetime]$d).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null } }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

Section "meta" {
    $now = [DateTimeOffset]::UtcNow
    [ordered]@{
        helper_version = $HelperVersion
        os_family      = "windows"
        collected_at   = $now.ToString("yyyy-MM-ddTHH:mm:ssZ")
        epoch          = $now.ToUnixTimeSeconds()
        euid           = $(if ($isAdmin) { 0 } else { 1000 })   # 0 = quản trị (giống root bên Linux)
        user           = "$env:USERDOMAIN\$env:USERNAME"
    }
}

Section "win_os" {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    [ordered]@{
        hostname     = $env:COMPUTERNAME
        caption      = $os.Caption
        version      = $os.Version
        build        = $os.BuildNumber
        ubr          = RegVal $cv "UBR"
        display      = RegVal $cv "DisplayVersion"
        edition      = RegVal $cv "EditionID"
        install_date = IsoDate $os.InstallDate
        last_boot    = IsoDate $os.LastBootUpTime
    }
}

Section "win_smb" {
    $s = Get-SmbServerConfiguration
    $c = Get-SmbClientConfiguration
    $feat = $null
    try { $feat = "$((Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State)" } catch {}
    [ordered]@{
        smb1_server            = [bool]$s.EnableSMB1Protocol
        smb1_feature           = $feat
        server_require_signing = [bool]$s.RequireSecuritySignature
        server_enable_signing  = [bool]$s.EnableSecuritySignature
        server_encrypt_data    = [bool]$s.EncryptData
        client_require_signing = [bool]$c.RequireSecuritySignature
        lanmanserver_status    = "$((Get-Service LanmanServer).Status)"
    }
}

Section "win_rdp" {
    $ts = "HKLM:\System\CurrentControlSet\Control\Terminal Server"
    $tcp = "$ts\WinStations\RDP-Tcp"
    $pol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
    [ordered]@{
        deny_connections        = RegVal $ts "fDenyTSConnections"
        user_authentication     = RegVal $tcp "UserAuthentication"   # 1 = bắt buộc NLA
        security_layer          = RegVal $tcp "SecurityLayer"
        port                    = RegVal $tcp "PortNumber"
        policy_deny_connections = RegVal $pol "fDenyTSConnections"
        policy_user_auth        = RegVal $pol "UserAuthentication"
        termservice_status      = "$((Get-Service TermService).Status)"
    }
}

Section "win_firewall" {
    $profiles = @(Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{ name = "$($_.Name)"; enabled = [bool]($_.Enabled -eq $true -or "$($_.Enabled)" -eq "True")
                    inbound = "$($_.DefaultInboundAction)"; outbound = "$($_.DefaultOutboundAction)" }
    })
    $active = @(Get-NetConnectionProfile | ForEach-Object {
        [ordered]@{ interface = $_.InterfaceAlias; category = "$($_.NetworkCategory)" }
    })
    [ordered]@{ profiles = $profiles; active = $active }
}

Section "win_accounts" {
    $users = @(Get-LocalUser | ForEach-Object {
        [ordered]@{
            name = $_.Name; sid = "$($_.SID)"; enabled = [bool]$_.Enabled
            password_required = [bool]$_.PasswordRequired
            password_last_set = IsoDate $_.PasswordLastSet
            last_logon = IsoDate $_.LastLogon; description = $_.Description
        }
    })
    # Nhóm Administrators tìm theo SID (không phụ thuộc ngôn ngữ hệ điều hành)
    $grp = Get-LocalGroup -SID "S-1-5-32-544"
    $members = @()
    try {
        $members = @(Get-LocalGroupMember -Group $grp | ForEach-Object {
            [ordered]@{ name = "$($_.Name)"; sid = "$($_.SID)"; source = "$($_.PrincipalSource)"; class = "$($_.ObjectClass)" }
        })
    } catch {
        # Get-LocalGroupMember lỗi khi nhóm có SID mồ côi -> dùng ADSI
        $members = @(([ADSI]"WinNT://./$($grp.Name),group").psbase.Invoke("Members") | ForEach-Object {
            [ordered]@{ name = $_.GetType().InvokeMember("Name", "GetProperty", $null, $_, $null); sid = $null; source = "adsi"; class = "" }
        })
    }
    [ordered]@{ users = $users; admin_group = $grp.Name; admins = $members }
}

Section "win_secpol" {
    # secedit chỉ export ra file; file tạm nằm trong %TEMP% của tài khoản thu thập và bị xoá ngay
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), "secaudit-$([guid]::NewGuid().ToString('N')).inf")
    try {
        $null = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY /quiet
        $sa = [ordered]@{}
        $in = $false
        foreach ($line in (Get-Content -LiteralPath $tmp -Encoding Unicode)) {
            if ($line -match '^\[(.+)\]$') { $in = ($Matches[1] -eq "System Access"); continue }
            if ($in -and $line -match '^\s*([^=]+?)\s*=\s*(.*)$') { $sa[$Matches[1]] = $Matches[2].Trim('"', ' ') }
        }
        $sa
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

Section "win_update" {
    $au = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    $svc = Get-CimInstance Win32_Service -Filter "Name='wuauserv'"
    [ordered]@{
        no_auto_update   = RegVal $au "NoAutoUpdate"
        au_options       = RegVal $au "AUOptions"
        wuauserv_start   = $svc.StartMode
        wuauserv_status  = $svc.State
        hotfix_count     = $hf.Count
        last_hotfix      = $(if ($hf.Count) { $hf[0].HotFixID } else { $null })
        last_hotfix_date = $(if ($hf.Count) { IsoDate $hf[0].InstalledOn } else { $null })
    }
}

Section "win_defender" {
    $m = Get-MpComputerStatus
    [ordered]@{
        service_enabled   = [bool]$m.AMServiceEnabled
        antivirus_enabled = [bool]$m.AntivirusEnabled
        realtime          = [bool]$m.RealTimeProtectionEnabled
        signature_age     = $m.AntivirusSignatureAge
        tamper_protected  = $m.IsTamperProtected
    }
}

Section "win_uac" {
    $p = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    [ordered]@{
        enable_lua                    = RegVal $p "EnableLUA"
        consent_prompt_admin          = RegVal $p "ConsentPromptBehaviorAdmin"
        local_account_token_filter    = RegVal $p "LocalAccountTokenFilterPolicy"
    }
}

Section "win_listen" {
    $procs = @{}
    Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    @(Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object {
        [ordered]@{ address = $_.LocalAddress; port = $_.LocalPort; process = $procs[[int]$_.OwningProcess] }
    })
}

[Console]::Out.WriteLine("@@SECAUDIT-DONE@@")
