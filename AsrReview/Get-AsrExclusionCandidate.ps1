function Get-AsrExclusionCandidate {
    <#
    .SYNOPSIS
    Groups ASR events into the narrowest per-rule exclusion that covers them.
    .DESCRIPTION
    A wildcard appears only where the events differ: another user profile, version folder or GUID folder.
    A person still has to judge every candidate. The command never decides that a file is safe.
    .PARAMETER InputObject
    Events from Get-AsrEvent.
    .EXAMPLE
    Get-AsrEvent .\logs\*.evtx | Get-AsrExclusionCandidate | Export-Csv .\candidates.csv -NoTypeInformation
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [PSTypeName('AsrReview.Event')]$InputObject
    )
    begin { $groups = @{} }
    process {
        # For the LSASS rule the target is always lsass.exe. The app that opened it is the one to judge.
        $file = if ($InputObject.RuleId -eq $script:LsassRuleId) { $InputObject.Process } else { $InputObject.Target }
        if (-not $file) { Write-Warning "Skipped an event without a path on $($InputObject.Computer)"; return }

        $parts = $file.Split('\')
        $shape = for ($i = 0; $i -lt $parts.Count; $i++) {
            $isFolder = $i -lt $parts.Count - 1
            $isProfile = $i -eq 2 -and $parts[1] -eq 'Users' -and $parts[2] -ne 'Public'
            $isVersion = $parts[$i] -match '^(app-|v)?\d+(\.\d+)+([-_]\w+)*$'
            $isGuid = $parts[$i] -match '^\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?$'
            if ($isFolder -and ($isProfile -or $isVersion -or $isGuid)) { '*' } else { $parts[$i] }
        }
        $key = ($InputObject.RuleId + '|' + ($shape -join '\')).ToLowerInvariant()
        if (-not $groups.ContainsKey($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
        $groups[$key].Add([pscustomobject]@{ Event = $InputObject; Parts = $parts })
    }
    end {
        $result = foreach ($group in $groups.Values) {
            $first = $group[0]
            $pattern = for ($i = 0; $i -lt $first.Parts.Count; $i++) {
                $values = @($group | ForEach-Object { $_.Parts[$i] } | Sort-Object -Unique)
                if ($values.Count -eq 1) { $first.Parts[$i] } else { '*' }
            }
            $exclusion = $pattern -join '\'
            $events = @($group | ForEach-Object Event)
            $times = @($events | ForEach-Object Time | Sort-Object)
            $risk = Get-AsrPathRisk $exclusion
            [pscustomobject]@{
                PSTypeName = 'AsrReview.Candidate'
                RuleName   = $first.Event.RuleName
                RuleId     = $first.Event.RuleId
                Exclusion  = $exclusion
                Risk       = $risk.Risk
                Reason     = $risk.Reason
                Events     = $events.Count
                Computers  = @($events | ForEach-Object Computer | Sort-Object -Unique).Count
                Blocked    = @($events | Where-Object Mode -EQ 'Block').Count
                StartedBy  = ($events | Where-Object Process | ForEach-Object { $_.Process.Split('\')[-1] } | Sort-Object -Unique) -join ', '
                FirstSeen  = $times[0]
                LastSeen   = $times[-1]
            }
        }
        $result | Sort-Object RuleName, @{ Expression = 'Computers'; Descending = $true }, @{ Expression = 'Events'; Descending = $true }, Exclusion
    }
}
