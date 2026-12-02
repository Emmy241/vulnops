<#
.SYNOPSIS
  VulnOps CIS hardening checks for Windows 10/11 - a focused subset of the CIS Microsoft Windows
  Benchmark (Level 1) covering high-value controls. Outputs JSON for `vulnops ingest`.

.EXAMPLE
  .\cis_windows.ps1 -OutFile C:\VulnOps\cis-pw-win.json     (run elevated)

.NOTES
  Control numbers follow the CIS Windows 11 Enterprise benchmark numbering and can shift between
  benchmark versions. This is a subset, not a replacement for CIS-CAT.
#>
[CmdletBinding()]
param([string]$OutFile = ".\cis-$($env:COMPUTERNAME.ToLower()).json")
$ErrorActionPreference = "SilentlyContinue"

function RegValue($path, $name) { (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name }

$results = New-Object System.Collections.Generic.List[object]
function Check($id, $title, $severity, $expected, $actual, [bool]$pass, $remediation) {
  $results.Add([ordered]@{ id = $id; title = $title; severity = $severity; expected = "$expected"; actual = "$actual";
                           status = $(if ($pass) { "pass" } else { "fail" }); remediation = $remediation })
}

# --- Account policies -------------------------------------------------------
$net = net accounts
$minLen  = [int](($net | Select-String "Minimum password length").ToString().Split(":")[-1].Trim())
$lockout = (($net | Select-String "Lockout threshold").ToString().Split(":")[-1].Trim())
Check "1.1.4" "Minimum password length is 14 or more" "high" ">= 14" $minLen ($minLen -ge 14) `
  "Set 'Minimum password length' to 14 in Local Security Policy / GPO (net accounts /minpwlen:14)."
$lockNum = if ($lockout -match '^\d+$') { [int]$lockout } else { 0 }
Check "1.2.2" "Account lockout threshold is 1-5 invalid attempts" "medium" "1-5" $lockout ($lockNum -ge 1 -and $lockNum -le 5) `
  "net accounts /lockoutthreshold:5"

# --- Local accounts ---------------------------------------------------------
$guest = Get-LocalUser -Name Guest
Check "2.3.1.2" "Guest account disabled" "medium" "Disabled" $(if ($guest.Enabled) {"Enabled"} else {"Disabled"}) (-not $guest.Enabled) `
  "Disable-LocalUser -Name Guest"

# --- Network protocols ------------------------------------------------------
$smb1 = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State
Check "18.4.2" "SMBv1 protocol disabled" "high" "Disabled" $smb1 ($smb1 -ne "Enabled") `
  "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"
$sign = RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "RequireSecuritySignature"
Check "2.3.9.2" "SMB server requires signing" "medium" "1" $sign ($sign -eq 1) `
  "Set-SmbServerConfiguration -RequireSecuritySignature `$true -Force"
$llmnr = RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast"
Check "18.6.4.4" "LLMNR turned off" "medium" "0" $llmnr ($llmnr -eq 0) `
  "GPO: Computer > Admin Templates > Network > DNS Client > Turn off multicast name resolution = Enabled"
$lm = RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel"
Check "2.3.11.7" "LAN Manager auth level: NTLMv2 only, refuse LM & NTLM" "high" "5" $lm ($lm -eq 5) `
  "Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = 5"
$wdigest = RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential"
Check "18.4.8" "WDigest authentication disabled (no cleartext creds in LSASS)" "high" "0 or unset" $wdigest ($wdigest -ne 1) `
  "Set HKLM\...\WDigest\UseLogonCredential = 0"

# --- Remote access ----------------------------------------------------------
$rdpDeny = RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
$nla = RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication"
Check "18.10.57.3.9.4" "RDP requires Network Level Authentication (or RDP disabled)" "high" "NLA=1 or RDP off" "deny=$rdpDeny nla=$nla" `
  ($rdpDeny -eq 1 -or $nla -eq 1) "System Properties > Remote > Allow connections only with NLA"

# --- Host protection --------------------------------------------------------
$fwOff = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object Name)
Check "9.1.1" "Windows Firewall enabled on all profiles" "high" "all enabled" $(if ($fwOff) {"off: $($fwOff -join ',')"} else {"all enabled"}) ($fwOff.Count -eq 0) `
  "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
$mp = Get-MpComputerStatus
Check "18.10.43.10.2" "Defender real-time protection on" "high" "True" $mp.RealTimeProtectionEnabled ($mp.RealTimeProtectionEnabled -eq $true) `
  "Set-MpPreference -DisableRealtimeMonitoring `$false"
$uac = RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA"
Check "2.3.17.6" "UAC enabled (Admin Approval Mode)" "high" "1" $uac ($uac -eq 1) "Set EnableLUA = 1 and reboot"
$autorun = RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun"
Check "18.10.8.3" "AutoPlay disabled for all drives" "low" "255" $autorun ($autorun -eq 255) `
  "GPO: Turn off Autoplay = Enabled: All drives"

# --- Logging ----------------------------------------------------------------
$sbl = RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
Check "18.10.87.1" "PowerShell script block logging enabled" "medium" "1" $sbl ($sbl -eq 1) `
  "GPO: Windows PowerShell > Turn on PowerShell Script Block Logging = Enabled"
$proc = (auditpol /get /subcategory:"Process Creation" /r | ConvertFrom-Csv)."Inclusion Setting"
Check "17.3.2" "Audit Process Creation = Success" "medium" "Success" $proc ($proc -match "Success") `
  'auditpol /set /subcategory:"Process Creation" /success:enable'
$secLog = (Get-WinEvent -ListLog Security).MaximumSizeInBytes / 1KB
Check "18.10.26.2.2" "Security log max size >= 196,608 KB" "low" ">= 196608" ([int]$secLog) ($secLog -ge 196608) `
  "wevtutil sl Security /ms:201326592"

$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1).IPAddress
$report = [ordered]@{
  host = $ip; hostname = $env:COMPUTERNAME.ToLower()
  benchmark = "CIS Microsoft Windows 11 Enterprise L1 (VulnOps subset)"
  scanned_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  checks = $results
}
$report | ConvertTo-Json -Depth 4 | Set-Content -Path $OutFile -Encoding UTF8
$fail = @($results | Where-Object { $_.status -eq "fail" }).Count
Write-Host "CIS checks: $($results.Count) run, $fail failed -> $OutFile"
