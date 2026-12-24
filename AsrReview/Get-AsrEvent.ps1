function Get-AsrEvent {
    <#
    .SYNOPSIS
    Reads attack surface reduction events from event logs or an advanced hunting export.
    .DESCRIPTION
    Reads event IDs 1121 (block), 1122 (audit) and 1129 (warn, allowed by the user). Command lines and user names
    are left out on purpose. Times are UTC. The command changes nothing on the PC or in the tenant.
    .PARAMETER Path
    One or more .evtx or .csv files. Wildcards work. Without a path, the command reads the log of this PC, which
    needs an elevated prompt.
    .EXAMPLE
    Get-AsrEvent -Path .\logs\*.evtx
    .EXAMPLE
    Get-AsrEvent -Path .\hunting.csv | Get-AsrExclusionCandidate
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ValueFromPipeline, ValueFromPipelineByPropertyName, Position = 0)]
        [Alias('FullName')]
        [string[]]$Path
    )
    process {
        if (-not $Path) {
            Read-AsrEventLog @{ LogName = 'Microsoft-Windows-Windows Defender/Operational' }
            return
        }
        foreach ($file in ($Path | Resolve-Path -ErrorAction Stop).ProviderPath) {
            switch ([IO.Path]::GetExtension($file)) {
                '.evtx' { Read-AsrEventLog @{ Path = $file } }
                '.csv' { Import-Csv -LiteralPath $file | ConvertFrom-AsrHuntingRow }
                default { Write-Error "Not an .evtx or .csv file: $file" }
            }
        }
    }
}

function Read-AsrEventLog([hashtable]$Source) {
    try {
        Get-WinEvent -FilterHashtable ($Source + @{ Id = 1121, 1122, 1129 }) -ErrorAction Stop |
            ForEach-Object { ConvertFrom-AsrEventXml $_.ToXml() }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        Write-Verbose "No ASR events in $($Source.Values)"
    }
}

function ConvertFrom-AsrEventXml([xml]$Xml) {
    $system = $Xml.Event.System
    $data = @{}
    foreach ($item in $Xml.Event.EventData.Data) { $data[$item.Name] = $item.InnerText }
    # EventID can be an element with attributes, so read its text.
    $mode = @{ '1121' = 'Block'; '1122' = 'Audit'; '1129' = 'Warn' }[$system.SelectSingleNode('*[local-name()="EventID"]').InnerText]
    New-AsrEvent -Time $system.TimeCreated.SystemTime -Computer $system.Computer -RuleId $data['ID'] -Mode $mode `
        -Target $data['Path'] -Process $data['Process Name']
}

function ConvertFrom-AsrHuntingRow {
    param([Parameter(ValueFromPipeline)]$Row)
    begin { $checked = $false }
    process {
        if (-not $checked) {
            $needed = 'Timestamp', 'DeviceName', 'ActionType', 'FolderPath', 'FileName', 'InitiatingProcessFolderPath', 'InitiatingProcessFileName'
            $missing = $needed | Where-Object { $_ -notin $Row.PSObject.Properties.Name }
            if ($missing) { throw "The CSV misses these columns: $($missing -join ', '). The README has a query that returns them." }
            $checked = $true
        }
        # Microsoft writes AsrSafeModeRebootedAudited but AsrSafeModeRebootBlocked, hence the optional "ed".
        if ($Row.ActionType -notmatch '^(Asr\w+?)(?:ed)?(Audited|Blocked|WarnBypassed)$') { return }
        $action, $ending = $Matches[1], $Matches[2]
        $rule = $script:AsrRules | Where-Object Action -EQ $action
        if (-not $rule) { Write-Warning "Skipped unknown ActionType $($Row.ActionType)"; return }
        New-AsrEvent -Time $Row.Timestamp -Computer $Row.DeviceName -RuleId $rule.Id `
            -Mode @{ Audited = 'Audit'; Blocked = 'Block'; WarnBypassed = 'Warn' }[$ending] `
            -Target (Join-AsrPath $Row.FolderPath $Row.FileName) `
            -Process (Join-AsrPath $Row.InitiatingProcessFolderPath $Row.InitiatingProcessFileName)
    }
}

# The folder column can already end with the file name.
function Join-AsrPath([string]$Folder, [string]$File) {
    if (-not $Folder) { return $File }
    if (-not $File -or $Folder.EndsWith("\$File", [StringComparison]::OrdinalIgnoreCase)) { return $Folder }
    $Folder.TrimEnd('\') + '\' + $File
}

function New-AsrEvent($Time, $Computer, $RuleId, $Mode, $Target, $Process) {
    $id = "$RuleId".Trim('{', '}', ' ').ToLowerInvariant()
    [pscustomobject]@{
        PSTypeName = 'AsrReview.Event'
        Time       = [datetime]::Parse($Time, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
        Computer   = $Computer
        RuleId     = $id
        RuleName   = Get-AsrRuleName $id
        Mode       = $Mode
        Target     = $Target
        Process    = $Process
    }
}
