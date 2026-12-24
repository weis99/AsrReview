foreach ($file in 'Rules', 'Paths', 'Get-AsrEvent', 'Get-AsrExclusionCandidate', 'Test-AsrExclusion', 'Export-AsrReport') {
    . "$PSScriptRoot\$file.ps1"
}
