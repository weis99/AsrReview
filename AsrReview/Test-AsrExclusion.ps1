function Test-AsrExclusion {
    <#
    .SYNOPSIS
    Checks existing ASR exclusions for entries that are too broad, invalid, duplicated or already covered.
    .DESCRIPTION
    Excluded files leave no events, so this command cannot tell whether an exclusion is still in use.
    .PARAMETER Exclusion
    The excluded path. The pipeline takes text, or objects with Exclusion and RuleId properties.
    .PARAMETER RuleId
    The rule that the exclusion belongs to. Leave it out for exclusions that apply to all rules.
    .EXAMPLE
    (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Test-AsrExclusion

    Needs an elevated prompt, because Defender hides exclusions from other users.
    .EXAMPLE
    Import-Csv .\exclusions.csv | Test-AsrExclusion | Where-Object Risk -eq High
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName, Position = 0)]
        [AllowNull()][AllowEmptyString()]
        [string]$Exclusion,
        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$RuleId
    )
    begin { $all = [System.Collections.Generic.List[object]]::new() }
    process {
        # Get-MpPreference returns nothing for an empty list, and this text to users without admin rights.
        if (-not $Exclusion) { return }
        if ($Exclusion -match '^N/A:') { throw 'Defender hides the exclusions. Run Get-MpPreference from an elevated prompt.' }
        $all.Add([pscustomobject]@{ Path = $Exclusion; RuleId = $RuleId.Trim('{', '}', ' ').ToLowerInvariant() })
    }
    end {
        # shortcut: compares every pair, group by first folder if lists grow past a few thousand entries
        for ($i = 0; $i -lt $all.Count; $i++) {
            $item = $all[$i]
            $risk = Get-AsrPathRisk $item.Path
            $overlap = for ($j = 0; $j -lt $all.Count; $j++) {
                $other = $all[$j]
                if ($i -eq $j -or ($other.RuleId -and $other.RuleId -ne $item.RuleId)) { continue }
                if (-not (Test-AsrPathCovered $other.Path $item.Path)) { continue }
                # Two entries that cover each other are the same. Report only the later one.
                $isSame = $other.RuleId -eq $item.RuleId -and (Test-AsrPathCovered $item.Path $other.Path)
                if ($isSame -and $j -gt $i) { continue }
                $other.Path
            }
            [pscustomobject]@{
                PSTypeName = 'AsrReview.ExclusionCheck'
                Exclusion  = $item.Path
                RuleId     = $item.RuleId
                RuleName   = if ($item.RuleId) { Get-AsrRuleName $item.RuleId } else { 'All rules' }
                Risk       = $risk.Risk
                Reason     = $risk.Reason
                CoveredBy  = ($overlap | Select-Object -Unique) -join '; '
            }
        }
    }
}
