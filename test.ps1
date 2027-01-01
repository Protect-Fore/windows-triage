# Checks the rules on made-up commands, then runs the whole script once. Changes nothing.
$ErrorActionPreference = 'Stop'
$failed = 0
function Check($Name, $Condition) { if ($Condition) { Write-Host "ok   $Name" } else { Write-Host "FAIL $Name"; $script:failed++ } }

# Loads only the rules and their functions from the script.
$tree = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\windows-triage.ps1", [ref]$null, [ref]$null)
$parts = $tree.FindAll({ param($node)
  ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in 'Test-Text', 'Get-Reason') -or
  ($node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$patterns') }, $true)
foreach ($part in $parts) { . ([scriptblock]::Create($part.Extent.Text)) }

$thread = [Threading.Thread]::CurrentThread
$before = $thread.CurrentCulture
foreach ($culture in 'en-US', 'tr-TR') {
  $thread.CurrentCulture = [Globalization.CultureInfo]$culture
  Check "$culture hidden PowerShell" ((Get-Reason 'POWERSHELL.EXE -WINDOWSTYLE HIDDEN -File x.ps1') -contains 'Hidden or encoded PowerShell')
  Check "$culture script host" ((Get-Reason 'C:\WINDOWS\SYSTEM32\WSCRIPT.EXE x.vbs') -contains 'Script host')
  Check "$culture download" ((Get-Reason 'cmd /c BITSADMIN /TRANSFER a b c') -contains 'Downloads from the command line')
  Check "$culture shared folder" ((Get-Reason 'C:\Users\PUBLIC\a.exe') -contains 'Runs from a temporary or shared folder')
  Check "$culture ordinary program" (@(Get-Reason '"C:\Program Files\Example\app.exe" --background').Count -eq 0)
}
$thread.CurrentCulture = $before

$shell = (Get-Process -Id $PID).Path
$report = & $shell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\windows-triage.ps1" -Json -All | Out-String | ConvertFrom-Json
Check 'the full run reads entries' ($report.Total -gt 0)
Check 'the Windows default for Userinit is not marked' (@($report.Entries | Where-Object { $_.Name -eq 'Winlogon Userinit' -and $_.Reasons.Count }).Count -eq 0)
if ($failed) { exit 1 }
exit 0
