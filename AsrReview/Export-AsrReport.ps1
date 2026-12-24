function Export-AsrReport {
    <#
    .SYNOPSIS
    Writes candidates and exclusion checks to one HTML file.
    .PARAMETER Path
    The HTML file to write. An existing file is replaced.
    .PARAMETER Candidate
    Output of Get-AsrExclusionCandidate.
    .PARAMETER ExclusionCheck
    Output of Test-AsrExclusion.
    .EXAMPLE
    Export-AsrReport -Path .\report.html -Candidate $candidates -ExclusionCheck $checks
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([IO.FileInfo])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [object[]]$Candidate,
        [object[]]$ExclusionCheck
    )
    $body = @(
        '<h1>ASR exclusion review</h1>'
        "<p>Made on $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC. A person has to approve every exclusion. Low risk only means that no common problem was found.</p>"
        if ($Candidate) {
            '<h2>Exclusions to consider</h2>'
            foreach ($rule in $Candidate | Group-Object RuleName) {
                "<h3>$(ConvertTo-AsrHtml $rule.Name)</h3>"
                ConvertTo-AsrTable $rule.Group 'Risk', 'Exclusion', 'Reason', 'Computers', 'Events', 'Blocked', 'StartedBy', 'LastSeen'
            }
        }
        if ($ExclusionCheck) {
            '<h2>Exclusions already in place</h2>'
            ConvertTo-AsrTable $ExclusionCheck 'Risk', 'Exclusion', 'RuleName', 'Reason', 'CoveredBy'
        }
        if (-not $Candidate -and -not $ExclusionCheck) { '<p>There was nothing to report.</p>' }
    ) -join "`n"
    $file = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
    if ($PSCmdlet.ShouldProcess($file, 'Write report')) {
        [IO.File]::WriteAllText($file, $script:AsrPage.Replace('{{body}}', $body))
        Get-Item -LiteralPath $file
    }
}

# Paths come from events that malware can influence, so every value is encoded.
function ConvertTo-AsrHtml($Value) {
    if ($Value -is [datetime]) { $Value = $Value.ToString('yyyy-MM-dd') }
    [Net.WebUtility]::HtmlEncode("$Value")
}

function ConvertTo-AsrTable($Rows, [string[]]$Columns) {
    $titles = @{ StartedBy = 'Started by'; LastSeen = 'Last seen'; RuleName = 'Rule'; CoveredBy = 'Already covered by' }
    '<div class="scroll" tabindex="0"><table><thead><tr>'
    foreach ($column in $Columns) { "<th scope=`"col`">$(if ($titles[$column]) { $titles[$column] } else { $column })</th>" }
    '</tr></thead><tbody>'
    foreach ($row in $Rows) {
        '<tr>'
        foreach ($column in $Columns) {
            $class = if ($column -eq 'Risk') { "risk $(ConvertTo-AsrHtml $row.Risk)" } else { $column.ToLowerInvariant() }
            "<td class=`"$class`">$(ConvertTo-AsrHtml $row.$column)</td>"
        }
        '</tr>'
    }
    '</tbody></table></div>'
}

$script:AsrPage = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ASR exclusion review</title>
<style>
:root { color-scheme: light dark; }
body { font: 15px/1.5 "Segoe UI", system-ui, sans-serif; max-width: 1280px; margin: 2rem auto; padding: 0 1rem; }
h2 { margin-top: 2.5rem; }
h3 { font-size: 1rem; margin: 1.5rem 0 .5rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: .5rem .75rem; border-bottom: 1px solid #8886; }
.exclusion, .coveredby { font-family: Consolas, monospace; font-size: 13px; overflow-wrap: anywhere; min-width: 14rem; }
.reason { min-width: 14rem; }
.lastseen { white-space: nowrap; }
.risk { font-weight: 600; }
.High { color: light-dark(#b3261e, #ff8a80); }
.Medium { color: light-dark(#7a4f00, #ffc46b); }
.Low { color: light-dark(#1b6e3c, #7fd99f); }
</style>
</head>
<body>
{{body}}
</body>
</html>
'@
