# Drix SIEM agent for Windows 10, 11 and Server 2016 or newer.
# Made by the SIEM on {{GENERATED}}. Sends this computer's security events to
# {{SERVER}} over TLS 1.3 with post-quantum key exchange.
#
# Unpack the zip file, then in PowerShell as administrator, in that folder:
#   powershell -ExecutionPolicy Bypass -File .\install-drix-agent.ps1                   install or update, and start
#   powershell -ExecutionPolicy Bypass -File .\install-drix-agent.ps1 -Uninstall -Key KEY  remove it
#
# The uninstall key is per-device; find it in the SIEM under Devices. It stops a
# user from simply uninstalling the agent.
#
# It runs as SYSTEM, because only administrators may read the Security log, from a
# scheduled task that starts with Windows and restarts it if it stops.
# Messages: C:\ProgramData\Drix SIEM Agent\agent.log
#Requires -RunAsAdministrator
param([switch]$Uninstall, [string]$Key)
$ErrorActionPreference = 'Stop'

$Server = '{{SERVER}}'
$TaskName = 'Drix SIEM agent'
$ProgramDir = Join-Path $env:ProgramFiles 'Drix SIEM Agent'
$DataDir = Join-Path $env:ProgramData 'Drix SIEM Agent'
$Exe = Join-Path $ProgramDir 'drix-agent.exe'
$UninstallSalt = '{{UNINSTALL_SALT}}'
$UninstallHash = '{{UNINSTALL_HASH}}'

function Stop-Agent {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Get-Process -Name 'drix-agent' -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 1
}

if ($Uninstall) {
    # The uninstall key (shown in the SIEM) must match, so a user cannot just remove
    # the agent. The endpoint keeps only a salted hash, never the key itself.
    $bytes = [Text.Encoding]::UTF8.GetBytes("${UninstallSalt}:$Key")
    $got = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    if ($got -ne $UninstallHash) {
        throw 'Wrong or missing -Key. Find this device''s uninstall key in the SIEM under Devices.'
    }
    Stop-Agent
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $ProgramDir, $DataDir
    Write-Host 'The Drix SIEM agent was removed. Events it already sent stay in the SIEM.'
    exit 0
}
if (-not [Environment]::Is64BitOperatingSystem) { throw 'This agent needs 64-bit Windows.' }

# The agent comes in the same zip file. It is checked before it is installed.
$source = Join-Path $PSScriptRoot 'drix-agent.exe'
if (-not (Test-Path $source)) { throw "drix-agent.exe is missing. Unpack the whole zip file and run this script from there." }
$bytes = [IO.File]::ReadAllBytes($source)
$sha = [Security.Cryptography.SHA256]::Create()
$hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
if ($hash -ne '{{SHA256_WINDOWS}}') { throw 'drix-agent.exe is damaged or not the one from this SIEM; download the zip file again.' }

Stop-Agent
New-Item -ItemType Directory -Force -Path $ProgramDir, $DataDir | Out-Null
# Only SYSTEM and administrators may change the agent's settings and log.
& icacls $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
[IO.File]::WriteAllBytes($Exe, $bytes)
$ca = @'
{{CA}}
'@
[IO.File]::WriteAllText((Join-Path $DataDir 'ca.crt'), $ca)

# This device's sign-in certificate and key travel beside the script; move them into
# the protected data folder.
foreach ($f in 'drix-agent.crt', 'drix-agent.key') {
    $src = Join-Path $PSScriptRoot $f
    if (-not (Test-Path $src)) { throw "$f is missing. Unpack the whole zip file and run from there." }
    Copy-Item $src (Join-Path $DataDir $f) -Force
}

$arguments = "--server $Server --ca-file `"$DataDir\ca.crt`"" +
    " --cert-file `"$DataDir\drix-agent.crt`" --key-file `"$DataDir\drix-agent.key`"" +
    " --command-key {{COMMAND_PUBKEY}} --serial {{SERIAL}}" +
    " --log-file `"$DataDir\agent.log`""
$action = New-ScheduledTaskAction -Execute $Exe -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "Sends security events to the Drix SIEM at $Server" | Out-Null
Start-ScheduledTask -TaskName $TaskName

$log = Join-Path $DataDir 'agent.log'
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 1
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern ' connected ' -Quiet)) {
        Write-Host "The Drix SIEM agent is running and connected to $Server."
        exit 0
    }
}
Write-Host "The agent is installed but has not reached $Server yet; it keeps trying."
Write-Host "Check that this computer can reach port $($Server.Split(':')[-1]). Messages: $log"
