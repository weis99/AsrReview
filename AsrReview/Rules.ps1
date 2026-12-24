# Source: https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference (page of 2026-12-14)
# Action is the advanced hunting ActionType without its Audited, Blocked or WarnBypassed ending.
$script:AsrRules = @(
    [pscustomobject]@{ Id = '56a863a9-875e-4185-98a7-b882c64b5ce5'; Action = 'AsrVulnerableSignedDriver'; Name = 'Block abuse of exploited vulnerable signed drivers' }
    [pscustomobject]@{ Id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; Action = 'AsrLsassCredentialTheft'; Name = 'Block credential stealing from the Windows local security authority subsystem' }
    [pscustomobject]@{ Id = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; Action = 'AsrPersistenceThroughWmi'; Name = 'Block persistence through WMI event subscription' }
    [pscustomobject]@{ Id = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Action = 'AsrAdobeReaderChildProcess'; Name = 'Block Adobe Reader from creating child processes' }
    [pscustomobject]@{ Id = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Action = 'AsrOfficeChildProcess'; Name = 'Block all Office applications from creating child processes' }
    [pscustomobject]@{ Id = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Action = 'AsrExecutableEmailContent'; Name = 'Block executable content from email client and webmail' }
    [pscustomobject]@{ Id = '01443614-cd74-433a-b99e-2ecdc07bfc25'; Action = 'AsrUntrustedExecutable'; Name = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion' }
    [pscustomobject]@{ Id = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Action = 'AsrObfuscatedScript'; Name = 'Block execution of potentially obfuscated scripts' }
    [pscustomobject]@{ Id = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Action = 'AsrScriptExecutableDownload'; Name = 'Block JavaScript or VBScript from launching downloaded executable content' }
    [pscustomobject]@{ Id = '3b576869-a4ec-4529-8536-b80a7769e899'; Action = 'AsrExecutableOfficeContent'; Name = 'Block Office applications from creating executable content' }
    [pscustomobject]@{ Id = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Action = 'AsrOfficeProcessInjection'; Name = 'Block Office applications from injecting code into other processes' }
    [pscustomobject]@{ Id = '26190899-1602-49e8-8b27-eb1d0a1ce869'; Action = 'AsrOfficeCommAppChildProcess'; Name = 'Block Office communication application from creating child processes' }
    [pscustomobject]@{ Id = 'd1e49aac-8f56-4280-b9ba-993a6d77406c'; Action = 'AsrPsexecWmiChildProcess'; Name = 'Block process creations originating from PSExec and WMI commands' }
    [pscustomobject]@{ Id = '33ddedf1-c6e0-47cb-833e-de6133960387'; Action = 'AsrSafeModeReboot'; Name = 'Block rebooting machine in Safe Mode' }
    [pscustomobject]@{ Id = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Action = 'AsrUntrustedUsbProcess'; Name = 'Block untrusted and unsigned processes that run from USB' }
    [pscustomobject]@{ Id = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'; Action = 'AsrAbusedSystemTool'; Name = 'Block use of copied or impersonated system tools' }
    [pscustomobject]@{ Id = 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'; Action = ''; Name = 'Block Webshell creation for Servers' }
    [pscustomobject]@{ Id = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Action = 'AsrOfficeMacroWin32ApiCalls'; Name = 'Block Win32 API calls from Office macros' }
    [pscustomobject]@{ Id = 'c1db55ab-c21a-4637-bb3f-a12568109d35'; Action = 'AsrRansomware'; Name = 'Use advanced protection against ransomware' }
)

$script:LsassRuleId = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'

function Get-AsrRuleName([string]$Id) {
    $rule = $script:AsrRules | Where-Object Id -EQ $Id
    if ($rule) { $rule.Name } else { "Unknown rule $Id" }
}
