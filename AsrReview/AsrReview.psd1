@{
    RootModule           = 'AsrReview.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = 'aabb030a-5d93-492a-8248-3f40979a206a'
    Author               = 'Weis Mateen'
    Copyright            = '(c) 2026 Weis Mateen. MIT licence.'
    Description          = 'Turns Defender attack surface reduction (ASR) events into narrow per-rule exclusions, and checks the exclusions that are already in place. Read-only, no tenant access needed.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Get-AsrEvent', 'Get-AsrExclusionCandidate', 'Test-AsrExclusion', 'Export-AsrReport')
    CmdletsToExport      = @()
    AliasesToExport      = @()
    VariablesToExport    = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('Defender', 'ASR', 'AttackSurfaceReduction', 'Intune', 'Security', 'Exclusions', 'Windows')
            LicenseUri = 'https://github.com/weis99/AsrReview/blob/main/LICENSE'
            ProjectUri = 'https://github.com/weis99/AsrReview'
            ReleaseNotes = 'https://github.com/weis99/AsrReview/blob/main/CHANGELOG.md'
        }
    }
}
