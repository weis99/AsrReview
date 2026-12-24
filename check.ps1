# Runs the same checks as CI. Needs Pester 5.5 or later and PSScriptAnalyzer.
$ErrorActionPreference = 'Stop'
Import-Module Pester -MinimumVersion 5.5
Import-Module PSScriptAnalyzer

$null = Test-ModuleManifest "$PSScriptRoot/AsrReview/AsrReview.psd1"
$issues = Invoke-ScriptAnalyzer "$PSScriptRoot/AsrReview" -Recurse -Settings "$PSScriptRoot/PSScriptAnalyzerSettings.psd1"
$issues | Format-Table ScriptName, Line, RuleName, Message -AutoSize -Wrap | Out-String | Write-Output
$tests = Invoke-Pester "$PSScriptRoot/tests" -PassThru
if ($issues -or $tests.Result -ne 'Passed') { exit 1 }
