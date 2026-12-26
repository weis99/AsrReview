# Contributing

Thanks for helping. For a bug or a small fix, open an issue or a pull request right away. For a new command or a bigger change, open an issue first so we can agree on the idea before you spend an evening on it.

## Never share real data

Do not post real event logs, computer names, user names or paths from your employer. Rename them to something like `C:\Program Files\Contoso\app.exe` and `pc-001.example.com`. This also goes for tests and screenshots.

## Run the checks

You need Windows, Pester 5.5 or later and PSScriptAnalyzer:

```powershell
Install-Module Pester -MinimumVersion 5.5 -MaximumVersion 5.99 -Scope CurrentUser -Force -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser
.\check.ps1
```

CI runs the same script in Windows PowerShell 5.1 and PowerShell 7. The code has to work in both.

## What fits

- AsrReview stays read-only. It does not change exclusions, rules or policies.
- It has no dependencies, and new ones need a very good reason.
- A new risk check needs a test and a reason the reader can act on.
- When Microsoft adds a rule, add it to `AsrReview/Rules.ps1` and link to the Microsoft page in your pull request.

## Release (maintainer)

1. Set the new version in `AsrReview/AsrReview.psd1` and in `CHANGELOG.md`.
2. Run `.\check.ps1`, commit, and tag the commit, for example `v0.1.0`.
3. In PowerShell 7, run the command below. It asks for the API key, so the key does not end up in your command history.

```powershell
Publish-PSResource -Path .\AsrReview -Repository PSGallery -ApiKey (Read-Host 'API key' -MaskInput)
```
