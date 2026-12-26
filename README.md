# AsrReview

You ran Defender's attack surface reduction (ASR) rules in audit mode for a month. Now you want to switch them to block, and the event log is full of rule GUIDs and file paths. Somebody has to decide which of those paths get an exclusion, for which rule, and how narrow it should be.

AsrReview does the sorting. It reads the ASR events from your PCs, groups them per rule and per app, and proposes the narrowest exclusion that covers them. It also checks the exclusions you already have, because those lists tend to grow for years without anyone looking back.

It only reads. It needs no Graph permissions, no app registration and no connection to your tenant.

![Report with proposed exclusions per rule and a check of existing exclusions](docs/report.png)

*The names and paths in this report are made up.*

## Install

AsrReview is not in the PowerShell Gallery yet. For now, get it from GitHub:

```powershell
git clone https://github.com/weis99/AsrReview.git
Import-Module .\AsrReview\AsrReview
```

Without git, download the ZIP from the green Code button and run `Get-ChildItem -Recurse | Unblock-File` in the unpacked folder first.

AsrReview works on Windows, in Windows PowerShell 5.1 and in PowerShell 7.

## Find out what to exclude

Collect the Defender log from a few PCs. Run this on each one:

```powershell
wevtutil epl "Microsoft-Windows-Windows Defender/Operational" "C:\Temp\$env:COMPUTERNAME.evtx"
```

Put the files in one folder and run:

```powershell
$candidates = Get-AsrEvent .\logs\*.evtx | Get-AsrExclusionCandidate
$candidates | Format-List RuleName, Exclusion, Risk, Reason, Computers, Events
```

```text
RuleName  : Block all Office applications from creating child processes
Exclusion : C:\Program Files\Contoso\Labels\*\LabelPrint.exe
Risk      : Low
Reason    : No common problem found. Confirm the file and its publisher
Computers : 3
Events    : 3

RuleName  : Block all Office applications from creating child processes
Exclusion : C:\Windows\System32\cmd.exe
Risk      : High
Reason    : cmd.exe can run almost anything. Look for a fix in the app that starts it
Computers : 1
Events    : 1
```

You get a `*` only where the events differed. LabelPrint ran from a `4.1.0` folder on one PC and a `4.2.0` folder on another, so that folder became a wildcard. If every PC had used the same version, the full path would be there.

To look at the PC you are on, run `Get-AsrEvent` without a path. If Windows denies access to the log, use an elevated prompt.

### With advanced hunting

If you have Defender for Endpoint Plan 2, you can export the events from the portal. Run this query, save the result as CSV and pass the file to `Get-AsrEvent`:

```kusto
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType startswith "Asr"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessFolderPath, InitiatingProcessFileName
```

Advanced hunting records each unique process once per hour, so the event counts are lower than in the local logs.

## Check the exclusions you already have

Run this from an elevated prompt, because Defender hides exclusions from other users:

```powershell
(Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Test-AsrExclusion
```

For exclusions per rule, make a CSV with the columns `Exclusion` and `RuleId`. Leave `RuleId` empty for exclusions that apply to all rules. There is an example in [examples/exclusions.csv](examples/exclusions.csv).

```powershell
$checks = Import-Csv .\exclusions.csv | Test-AsrExclusion
```

The check finds:

- whole drives, system folders and other folders that are wider than they need to be
- paths where standard users can often write
- tools such as `powershell.exe` that can run almost anything, and other files in the Windows folder
- entries Defender cannot use, for example with quotes, a wildcard as drive letter or `%APPDATA%`
- duplicates, and entries that a broader exclusion already covers

## Make a report

```powershell
Export-AsrReport .\report.html -Candidate $candidates -ExclusionCheck $checks
```

For a spreadsheet, pipe `$candidates` or `$checks` to `Export-Csv`.

## Know the limits

- "Low" means that AsrReview found no common problem. It does not check signatures or scan files, so confirm the file and its publisher yourself.
- AsrReview cannot tell you that an old exclusion is unused. Defender records no events for excluded files. To find out, remove the exclusion for a small group of PCs in audit mode and see what comes back.
- The "standard users can write here" warning looks at the path. It does not read the real folder permissions.
- The Defender log overwrites its oldest events. On a busy PC, 30 days of auditing may leave you with much less than 30 days of events.
- Reading audit events (1122) was tested on a real PC. Block and warn events, and the advanced hunting CSV, were only tested with made-up data so far.
- The reader uses event IDs 1121, 1122 and 1129. Microsoft's overview page also names 1132 and 1134 for audit events, but its event reference does not. If you see ASR events under those IDs, please [open an issue](https://github.com/weis99/AsrReview/issues).

## What about Microsoft's own report?

Use it if you have it. The [ASR report](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-report) in the Defender portal shows detections and the expected effect of an exclusion. AsrReview helps when you only have the local logs, want one proposal per rule and app, or need to review the exclusions that are already there.

## Privacy

AsrReview leaves out the user field and the command lines, because command lines can contain passwords. Paths and computer names stay in the output, and a path under `C:\Users` can contain a user name. Check the report before you share it. The original `.evtx` files still contain everything, so store them with care and never attach them to an issue.

## Help out

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the tests.

[MIT licence](LICENSE)
