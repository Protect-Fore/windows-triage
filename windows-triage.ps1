<#
.SYNOPSIS
  Lists the places that malware uses most often to stay on a Windows computer.
.DESCRIPTION
  Shows Microsoft Defender settings and exclusions, programs that start with Windows, scheduled tasks and WMI event
  consumers, and marks entries that deserve a closer look. The script only reads and sends nothing.
  Run it as administrator to see everything.
.PARAMETER All
  Also lists the entries without a mark.
.PARAMETER Json
  Prints the result as JSON.
#>
[CmdletBinding()]
param([switch]$All, [switch]$Json)

$ErrorActionPreference = 'Stop'
$entries = New-Object System.Collections.Generic.List[object]
$gaps = New-Object System.Collections.Generic.List[string]
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Reasons are hints for a person, not a verdict. Honest programs match some of them too.
$patterns = @(
  @{ Reason = 'Hidden or encoded PowerShell'; Match = 'powershell.*\s-(e|ec|en|enc\w*|w\w*\s+h\w*)\b|pwsh.*\s-(e|ec|en|enc\w*|w\w*\s+h\w*)\b' }
  @{ Reason = 'Downloads from the command line'; Match = 'downloadstring|downloadfile|invoke-webrequest|\biwr\b|certutil.*-urlcache|bitsadmin.*/transfer|mshta(\.exe)?["\s]+https?:' }
  @{ Reason = 'Script host'; Match = '\b(wscript|cscript|mshta)(\.exe)?\b' }
  @{ Reason = 'Runs from a temporary or shared folder'; Match = '\\(temp|tmp)\\|%te?mp%|\\users\\public\\|\\\$recycle\.bin\\' }
)
# Culture-invariant, because on Turkish Windows a plain case-insensitive match treats I and i as different letters.
function Test-Text([string]$Text, [string]$Pattern) { [regex]::IsMatch($Text, $Pattern, 'IgnoreCase, CultureInvariant') }
function Get-Reason([string]$Command) { @($patterns | Where-Object { Test-Text $Command $_.Match } | ForEach-Object { $_.Reason }) }
function Add-Entry([string]$Area, [string]$Name, [string]$Value, [string[]]$Reasons) {
  $entries.Add([pscustomobject]@{ Area = $Area; Name = $Name; Value = $Value; Reasons = @($Reasons | Where-Object { $_ }) })
}
function Invoke-Step([string]$Name, [scriptblock]$Action) { try { & $Action } catch { $gaps.Add("${Name}: $($_.Exception.Message)") } }

Invoke-Step 'Defender status' {
  $status = Get-MpComputerStatus
  foreach ($setting in 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'IsTamperProtected') {
    Add-Entry 'Defender' $setting $status.$setting $(if (-not $status.$setting) { 'Protection is off' })
  }
}
if ($isAdmin) {
  Invoke-Step 'Defender exclusions' {
    $settings = Get-MpPreference
    foreach ($kind in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') {
      foreach ($value in $settings.$kind) { if ($value) { Add-Entry 'Defender' $kind $value 'Defender does not check this' } }
    }
  }
} else { $gaps.Add('Defender exclusions: only an administrator can read them.') }

Invoke-Step 'Run keys' {
  foreach ($root in 'HKLM:\Software', 'HKLM:\Software\WOW6432Node', 'HKCU:\Software') {
    foreach ($leaf in 'Run', 'RunOnce') {
      $key = Get-Item "$root\Microsoft\Windows\CurrentVersion\$leaf" -ErrorAction SilentlyContinue
      if ($key) { foreach ($name in $key.GetValueNames()) { $value = [string]$key.GetValue($name); Add-Entry 'Starts at sign-in' "$($key.Name)\$name" $value (Get-Reason $value) } }
    }
  }
}
Invoke-Step 'Sign-in programs' {
  $key = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
  Add-Entry 'Starts at sign-in' 'Winlogon Shell' $key.Shell $(if ($key.Shell -and $key.Shell -ne 'explorer.exe') { 'Not the Windows default' })
  Add-Entry 'Starts at sign-in' 'Winlogon Userinit' $key.Userinit $(if (-not (Test-Text $key.Userinit '^[a-z]:\\windows\\system32\\userinit\.exe,?\s*$')) { 'Not the Windows default' })
}
Invoke-Step 'Startup folders' {
  foreach ($folder in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
    if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
    foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force | Where-Object Name -ne 'desktop.ini') {
      Add-Entry 'Starts at sign-in' 'Startup folder' $file.FullName $(if (Test-Text $file.Extension '^\.(vbs|vbe|js|jse|wsf|hta|bat|cmd|ps1|scr)$') { 'Script or screensaver' })
    }
  }
}
Invoke-Step 'Scheduled tasks' {
  foreach ($task in Get-ScheduledTask | Where-Object State -ne 'Disabled') {
    foreach ($action in $task.Actions | Where-Object { $_.Execute }) {
      $command = "$($action.Execute) $($action.Arguments)".Trim()
      $reasons = @(Get-Reason $command)
      # Windows brings hundreds of tasks of its own, so those are only shown with a reason.
      if ($reasons -or $task.TaskPath -notlike '\Microsoft\*') { Add-Entry 'Scheduled task' "$($task.TaskPath)$($task.TaskName)" $command $reasons }
    }
  }
}
Invoke-Step 'WMI event consumers' {
  foreach ($class in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
    foreach ($consumer in Get-CimInstance -Namespace root/subscription -ClassName $class -ErrorAction Stop) {
      Add-Entry 'WMI' "$class $($consumer.Name)" "$($consumer.CommandLineTemplate)$($consumer.ScriptText)" 'Rare outside of management software'
    }
  }
}

$marked = @($entries | Where-Object { $_.Reasons.Count })
if ($Json) {
  [pscustomobject]@{ Administrator = $isAdmin; Entries = @($(if ($All) { $entries } else { $marked })); Total = $entries.Count; NotChecked = @($gaps) } | ConvertTo-Json -Depth 5
} else {
  foreach ($group in $(if ($All) { $entries } else { $marked }) | Group-Object Area) {
    Write-Host "`n$($group.Name)"
    foreach ($entry in $group.Group) {
      Write-Host "  $($entry.Name)`n    $($entry.Value)"
      if ($entry.Reasons.Count) { Write-Host "    Look at this: $($entry.Reasons -join ', ')" -ForegroundColor Yellow }
    }
  }
  Write-Host "`n$($entries.Count) entries read, $($marked.Count) worth a look."
  foreach ($gap in $gaps) { Write-Host "Not checked: $gap" }
}
exit 0
