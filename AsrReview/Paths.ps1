# Tools an attacker can use as easily as an admin. Excluding one of these opens the rule for everything it runs.
$script:DualUseTools = @(
    'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
    'regsvr32.exe', 'msbuild.exe', 'installutil.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe', 'wmiprvse.exe',
    'psexec.exe', 'psexec64.exe', 'psexesvc.exe', 'python.exe', 'pythonw.exe', 'node.exe', 'java.exe', 'javaw.exe',
    'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe', 'mspub.exe', 'acrord32.exe',
    'acrobat.exe', 'explorer.exe', 'svchost.exe', 'lsass.exe', 'bcdedit.exe'
)

function Get-AsrPathRisk([string]$Path) {
    $high = [System.Collections.Generic.List[string]]::new()
    $medium = [System.Collections.Generic.List[string]]::new()

    $clean = $Path.Trim().Trim('"', "'").TrimEnd('\')
    $leaf = $clean.Split('\')[-1]
    $isFile = $leaf -match '\.[a-z][a-z0-9]*$'

    if ($Path -ne $Path.Trim() -or $Path -match '["'']') { $high.Add('Quotes and outer spaces are not supported in an exclusion') }
    if ($clean -match '^[*?]:') { $high.Add('A wildcard cannot replace the drive letter') }
    if ($clean -match '^\\Device\\') { $high.Add('This is a device path. Replace it with the drive letter path') }
    if ($clean -match '%(USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOMEPATH|USERNAME|ONEDRIVE\w*)%') {
        $high.Add('User variables do not point to the signed-in user, because Defender runs as SYSTEM')
    }
    if ($clean -match '^([a-z]:|%SystemDrive%)?[\\*?]*$' -or
        $clean -match '^([a-z]:|%SystemDrive%)\\(Windows|Program Files( \(x86\))?|ProgramData|Users)[\\*]*$' -or
        $clean -match '^%(SystemRoot|windir|ProgramFiles(\(x86\))?|ProgramData|PUBLIC)%[\\*]*$') {
        $high.Add('Covers a whole drive or a top-level system folder')
    }
    if ($leaf -in $script:DualUseTools) { $high.Add("$leaf can run almost anything. Look for a fix in the app that starts it") }
    elseif ($clean -match '^(([a-z]:|%SystemDrive%)\\Windows|%(SystemRoot|windir)%)\\(?!Temp(\\|$))') {
        $medium.Add('In the Windows folder, so probably part of Windows. Find out what started it first')
    }

    if ($clean -match '^([a-z]:|%SystemDrive%)\\(Users|ProgramData|Temp|Windows\\Temp)(\\|$)' -or
        $clean -match '^%(PUBLIC|ProgramData|ALLUSERSPROFILE)%' -or $clean -match '^%(SystemRoot|windir)%\\Temp(\\|$)') {
        $text = 'Standard users can often write here, so malware could use the same path'
        if ($isFile -and $leaf -notmatch '[*?]') { $medium.Add($text) } else { $high.Add($text) }
    }
    if ($clean -match '^\\\\') { $medium.Add('Network path: check who can write to the share') }
    if (-not $isFile) { $medium.Add('Excludes a folder. Name the exact file if possible') }
    elseif ($leaf -match '[*?]') { $medium.Add('Wildcard in the file name') }

    $risk = if ($high.Count) { 'High' } elseif ($medium.Count) { 'Medium' } else { 'Low' }
    $reasons = @($high) + @($medium)
    if (-not $reasons) { $reasons = @('No common problem found. Confirm the file and its publisher') }
    [pscustomobject]@{ Risk = $risk; Reason = $reasons -join '; ' }
}

# True when $Broad already covers $Narrow. One * stays inside one folder, except at the end of a path.
function Test-AsrPathCovered([string]$Broad, [string]$Narrow) {
    $base = $Broad.TrimEnd('\') -replace '\\\*$', ''
    $pattern = [regex]::Escape($base).Replace('\*', '[^\\]*').Replace('\?', '[^\\]')
    $Narrow -match "^$pattern(\\.*)?$"
}
