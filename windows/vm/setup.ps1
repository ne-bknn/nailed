# nailed test VM provisioning. Runs once, elevated, at the first logon of the
# autounattend.xml "tester" account (copied to C:\nailed by the specialize
# pass). Idempotent: safe to re-run by hand.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\nailed\setup.ps1
#
# What it sets up:
#   - OpenSSH server (Windows capability, GitHub Win32-OpenSSH as fallback),
#     PowerShell as the default shell, C:\nailed\authorized_keys for admins
#   - qemu guest agent + virtio drivers from the attached virtio-win ISO
#   - never sleep, no hibernate, no unattended Windows Update reboots
#   - C:\nailed\bin on the machine PATH (where vm.sh deploys nailed.exe)
#   - C:\nailed\ready marker, then one reboot
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path 'C:\nailed', 'C:\nailed\bin', 'C:\nailed\out' | Out-Null
Start-Transcript -Path 'C:\nailed\setup.log' -Append | Out-Null

$script:failed = @()
function Step([string]$name, [scriptblock]$body) {
    Write-Host "== $name"
    try { & $body; Write-Host "   ok: $name" }
    catch { $script:failed += $name; Write-Host "   FAILED: $name -- $_" }
}

Step 'power: never sleep, no hibernate' {
    powercfg /change monitor-timeout-ac 0 | Out-Null
    powercfg /change standby-timeout-ac 0 | Out-Null
    powercfg /hibernate off | Out-Null
}

Step 'network: private profile (firewall)' {
    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
}

Step 'defender: exclude C:\nailed (unsigned test binaries)' {
    # Tamper Protection may refuse this; best effort.
    Add-MpPreference -ExclusionPath 'C:\nailed' -ErrorAction Stop
}

Step 'PATH: C:\nailed\bin' {
    $p = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($p -notlike '*C:\nailed\bin*') {
        [Environment]::SetEnvironmentVariable('Path', "$p;C:\nailed\bin", 'Machine')
    }
}

Step 'virtio-win guest tools + qemu guest agent' {
    $cd = Get-PSDrive -PSProvider FileSystem |
        Where-Object { Test-Path (Join-Path $_.Root 'virtio-win-guest-tools.exe') } |
        Select-Object -First 1
    if (-not $cd) { throw 'virtio-win ISO is not attached' }
    $tools = Join-Path $cd.Root 'virtio-win-guest-tools.exe'
    # WiX Burn bundle: drivers, qemu-ga, spice agent.
    Start-Process -Wait -FilePath $tools -ArgumentList '/quiet', '/norestart'
    if (-not (Get-Service 'QEMU-GA' -ErrorAction SilentlyContinue)) {
        $msi = Join-Path $cd.Root 'guest-agent\qemu-ga-x86_64.msi'
        Start-Process -Wait -FilePath msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart'
    }
    Set-Service 'QEMU-GA' -StartupType Automatic
    Start-Service 'QEMU-GA'
}

Step 'OpenSSH server' {
    $installed = $false
    try {
        $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
        if ($cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name $cap.Name | Out-Null }
        $installed = (Get-WindowsCapability -Online -Name $cap.Name).State -eq 'Installed'
    } catch { Write-Host "   capability install failed: $_" }
    if (-not $installed) {
        # Fallback: upstream Win32-OpenSSH release.
        $zip = 'C:\nailed\OpenSSH-Win64.zip'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -OutFile $zip `
            -Uri 'https://github.com/PowerShell/Win32-OpenSSH/releases/latest/download/OpenSSH-Win64.zip'
        Expand-Archive -Force $zip 'C:\Program Files'
        Rename-Item -Force 'C:\Program Files\OpenSSH-Win64' 'C:\Program Files\OpenSSH' -ErrorAction SilentlyContinue
        & 'C:\Program Files\OpenSSH\install-sshd.ps1'
    }
    Set-Service sshd -StartupType Automatic
    Set-Service ssh-agent -StartupType Automatic -ErrorAction SilentlyContinue

    New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -PropertyType String -Force `
        -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' | Out-Null

    $sshDir = Join-Path $env:ProgramData 'ssh'
    New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
    $ak = Join-Path $sshDir 'administrators_authorized_keys'
    Copy-Item -Force 'C:\nailed\authorized_keys' $ak
    icacls $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null

    if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
            -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
    }
    Restart-Service sshd
}

Step 'windows update: no unattended reboots' {
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    New-Item -Path $au -Force | Out-Null
    New-ItemProperty -Path $au -Name NoAutoRebootWithLoggedOnUsers -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $au -Name AUOptions -Value 2 -PropertyType DWord -Force | Out-Null
}

Step 'remote desktop' {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
    Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
}

Step 'inventory' {
    Write-Host ("Windows: " + (Get-CimInstance Win32_OperatingSystem).Caption + " " + (Get-CimInstance Win32_OperatingSystem).Version)
    Write-Host ("Firmware: " + $env:firmware_type)
    try { Write-Host ("Secure Boot: " + (Confirm-SecureBootUEFI)) } catch { Write-Host "Secure Boot: $_" }
    $tpm = Get-Tpm
    Write-Host ("TPM present/ready/spec: " + $tpm.TpmPresent + "/" + $tpm.TpmReady + "/" + (Get-CimInstance -Namespace root\cimv2\security\microsofttpm -ClassName Win32_Tpm).SpecVersion)
}

Stop-Transcript | Out-Null
$status = if ($script:failed.Count -eq 0) { 'ok' } else { 'failed: ' + ($script:failed -join '; ') }
Set-Content -Path 'C:\nailed\ready' -Value ("{0} {1}" -f (Get-Date -Format o), $status)
Restart-Computer -Force
