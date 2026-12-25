BeforeAll {
    Import-Module "$PSScriptRoot/../AsrReview/AsrReview.psd1" -Force
    $examples = "$PSScriptRoot/../examples"

    function New-TestEvent($Target, $Process = 'C:\Office\EXCEL.EXE', $Rule = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', $Computer = 'pc-1', $Mode = 'Audit') {
        [pscustomobject]@{
            PSTypeName = 'AsrReview.Event'; Time = [datetime]'2026-11-01'; Computer = $Computer; RuleId = $Rule
            RuleName = 'Test rule'; Mode = $Mode; Target = $Target; Process = $Process
        }
    }
}

Describe 'Rule list' {
    It 'has 19 rules with unique, valid GUIDs' {
        InModuleScope AsrReview {
            $AsrRules.Count | Should -Be 19
            @($AsrRules.Id | ForEach-Object { [guid]$_ } | Sort-Object -Unique).Count | Should -Be 19
        }
    }
}

Describe 'Get-AsrEvent' {
    It 'reads a hunting export' {
        $events = Get-AsrEvent "$examples/hunting.csv"
        $events.Count | Should -Be 7
        $events[0].Target | Should -Be 'C:\Program Files\Contoso\Labels\4.1.0\LabelPrint.exe'
        $events[0].RuleId | Should -Be 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
        $events[0].Time | Should -Be ([datetime]'2026-11-02T08:14:00')
        $events[0].Time.Kind | Should -Be 'Utc'
        $events[2].Mode | Should -Be 'Block'
    }

    It 'does not repeat a file name that is already in the folder column' {
        (Get-AsrEvent "$examples/hunting.csv")[4].Target | Should -Be 'C:\Users\alex\AppData\Local\Fabrikam\Sync.exe'
    }

    It 'knows ActionType <Type>' -ForEach @(
        @{ Type = 'AsrSafeModeRebootedAudited'; Mode = 'Audit' }
        @{ Type = 'AsrSafeModeRebootBlocked'; Mode = 'Block' }
        @{ Type = 'AsrSafeModeRebootWarnBypassed'; Mode = 'Warn' }
    ) {
        $csv = Join-Path $TestDrive "$Type.csv"
        (Get-Content "$examples/hunting.csv" -TotalCount 2) -replace 'AsrOfficeChildProcessAudited', $Type | Set-Content $csv
        $result = Get-AsrEvent $csv
        $result.RuleId | Should -Be '33ddedf1-c6e0-47cb-833e-de6133960387'
        $result.Mode | Should -Be $Mode
    }

    It 'names the missing columns' {
        $csv = Join-Path $TestDrive 'bad.csv'
        "Timestamp,DeviceName`n2026-11-01,pc-1" | Set-Content $csv
        { Get-AsrEvent $csv } | Should -Throw '*ActionType*'
    }

    It 'stops when the file does not exist' {
        { Get-AsrEvent (Join-Path $TestDrive 'nope.evtx') } | Should -Throw
    }

    It 'reads event <Id> as <Mode>' -ForEach @(
        @{ Id = 1121; Mode = 'Block' }, @{ Id = 1122; Mode = 'Audit' }, @{ Id = 1129; Mode = 'Warn' }
    ) {
        InModuleScope AsrReview -Parameters $_ {
            param($Id, $Mode)
            $xml = (Get-Content "$PSScriptRoot/../tests/event.xml" -Raw) -replace '>1122<', ">$Id<"
            $result = ConvertFrom-AsrEventXml $xml
            $result.Mode | Should -Be $Mode
            $result.Computer | Should -Be 'pc-001.example.com'
            $result.RuleId | Should -Be 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
            $result.Target | Should -Be 'C:\Program Files\Contoso & Co\LabelPrint.exe'
            $result.Process | Should -Be 'C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE'
            $result.PSObject.Properties.Name | Should -Not -Contain 'User'
        }
    }

    It 'returns nothing for a log without ASR events' {
        Mock Get-WinEvent -ModuleName AsrReview { Write-Error -Message 'none' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }
        Get-AsrEvent | Should -BeNullOrEmpty
    }

    It 'does not hide other event log errors' {
        Mock Get-WinEvent -ModuleName AsrReview { Write-Error -Message 'access denied' -ErrorAction Stop }
        { Get-AsrEvent } | Should -Throw '*access denied*'
    }
}

Describe 'Get-AsrExclusionCandidate' {
    It 'uses a wildcard only where version folders differ' {
        $same = (New-TestEvent 'C:\App\1.0.0\a.exe'), (New-TestEvent 'c:\app\1.0.0\A.EXE') | Get-AsrExclusionCandidate
        $same.Exclusion | Should -Be 'C:\App\1.0.0\a.exe'
        $same.Events | Should -Be 2
        $differ = (New-TestEvent 'C:\App\1.0.0\a.exe'), (New-TestEvent 'C:\App\1.1.0\a.exe') | Get-AsrExclusionCandidate
        $differ.Exclusion | Should -Be 'C:\App\*\a.exe'
    }

    It 'merges user profiles but keeps Public apart' {
        $result = 'alex', 'sam', 'Public' | ForEach-Object { New-TestEvent "C:\Users\$_\App\a.exe" } | Get-AsrExclusionCandidate
        $result.Exclusion | Sort-Object | Should -Be ('C:\Users\*\App\a.exe', 'C:\Users\Public\App\a.exe' | Sort-Object)
    }

    It 'keeps rules, folders and files apart' {
        $result = @(
            New-TestEvent 'C:\App\a.exe'
            New-TestEvent 'C:\App\b.exe'
            New-TestEvent 'C:\Other\a.exe'
            New-TestEvent 'C:\App\a.exe' -Rule '01443614-cd74-433a-b99e-2ecdc07bfc25'
        ) | Get-AsrExclusionCandidate
        $result.Count | Should -Be 4
    }

    It 'judges the calling app for the LSASS rule' {
        $lsass = New-TestEvent 'C:\Windows\System32\lsass.exe' -Process 'C:\App\agent.exe' -Rule '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
        ($lsass | Get-AsrExclusionCandidate).Exclusion | Should -Be 'C:\App\agent.exe'
    }

    It 'counts computers and blocks' {
        $result = (New-TestEvent 'C:\App\a.exe'), (New-TestEvent 'C:\App\a.exe' -Computer 'pc-2' -Mode 'Block') | Get-AsrExclusionCandidate
        $result.Computers | Should -Be 2
        $result.Blocked | Should -Be 1
    }
}

Describe 'Test-AsrExclusion' {
    It 'rates <Path> as <Risk>' -ForEach @(
        @{ Path = 'C:\Program Files\Contoso\app.exe'; Risk = 'Low' }
        @{ Path = 'C:\Program Files\Contoso\*\app.exe'; Risk = 'Low' }
        @{ Path = 'C:\Program Files\Contoso'; Risk = 'Medium' }
        @{ Path = 'C:\Program Files\Contoso\4.2.0'; Risk = 'Medium' }
        @{ Path = 'C:\Program Files\Contoso\app*.exe'; Risk = 'Medium' }
        @{ Path = '\\server\share\app.exe'; Risk = 'Medium' }
        @{ Path = 'C:\Windows\System32\conhost.exe'; Risk = 'Medium' }
        @{ Path = '%SystemRoot%\System32\whoami.exe'; Risk = 'Medium' }
        @{ Path = 'C:\Users\*\AppData\Local\App\app.exe'; Risk = 'Medium' }
        @{ Path = 'C:\Users\*\AppData\Local\App'; Risk = 'High' }
        @{ Path = 'C:\ProgramData\App\*.exe'; Risk = 'High' }
        @{ Path = '%windir%\Temp\setup'; Risk = 'High' }
        @{ Path = 'C:\'; Risk = 'High' }
        @{ Path = 'C:\*\*'; Risk = 'High' }
        @{ Path = 'C:\Windows\*'; Risk = 'High' }
        @{ Path = '%ProgramFiles%'; Risk = 'High' }
        @{ Path = '*:\App\app.exe'; Risk = 'High' }
        @{ Path = '%APPDATA%\App\app.exe'; Risk = 'High' }
        @{ Path = '"C:\App\app.exe"'; Risk = 'High' }
        @{ Path = ' C:\App\app.exe'; Risk = 'High' }
        @{ Path = '\Device\HarddiskVolume3\App\app.exe'; Risk = 'High' }
        @{ Path = 'C:\Windows\System32\cmd.exe'; Risk = 'High' }
    ) {
        (Test-AsrExclusion $Path).Risk | Should -Be $Risk
    }

    It 'finds duplicates once and folders that cover a file' {
        $result = 'C:\App', 'C:\App\a.exe', 'c:\app\', 'C:\Application\a.exe' | Test-AsrExclusion
        $result[0].CoveredBy | Should -BeNullOrEmpty
        $result[1].CoveredBy | Should -Be 'C:\App; c:\app\'
        $result[2].CoveredBy | Should -Be 'C:\App'
        $result[3].CoveredBy | Should -BeNullOrEmpty
    }

    It 'keeps one * inside one folder' {
        $result = 'C:\App\*\a.exe', 'C:\App\1.0\a.exe', 'C:\App\1.0\bin\a.exe' | Test-AsrExclusion
        $result[1].CoveredBy | Should -Be 'C:\App\*\a.exe'
        $result[2].CoveredBy | Should -BeNullOrEmpty
    }

    It 'lets a global exclusion cover a rule exclusion, but not the other way round' {
        $rule = [pscustomobject]@{ Exclusion = 'C:\App\a.exe'; RuleId = '{D4F940AB-401B-4EFC-AADC-AD5F3C50688A}' }
        $global = [pscustomobject]@{ Exclusion = 'C:\App\a.exe'; RuleId = '' }
        $result = $rule, $global | Test-AsrExclusion
        $result[0].CoveredBy | Should -Be 'C:\App\a.exe'
        $result[0].RuleName | Should -Be 'Block all Office applications from creating child processes'
        $result[1].CoveredBy | Should -BeNullOrEmpty
    }

    It 'stops when Defender hides the list from a normal prompt' {
        { 'N/A: Must be an administrator to view exclusions' | Test-AsrExclusion } | Should -Throw '*elevated*'
    }

    It 'returns nothing for an empty list' {
        $null | Test-AsrExclusion | Should -BeNullOrEmpty
        '' | Test-AsrExclusion | Should -BeNullOrEmpty
    }
}

Describe 'Export-AsrReport' {
    It 'writes the example report' {
        $candidates = Get-AsrEvent "$examples/hunting.csv" | Get-AsrExclusionCandidate
        $checks = Import-Csv "$examples/exclusions.csv" | Test-AsrExclusion
        $file = Export-AsrReport (Join-Path $TestDrive 'report.html') -Candidate $candidates -ExclusionCheck $checks
        $html = Get-Content $file.FullName -Raw
        $html | Should -BeLike '*C:\Program Files\Contoso\Labels\*\LabelPrint.exe*'
        $html | Should -BeLike '*Exclusions already in place*'
    }

    It 'encodes HTML in paths' {
        $candidate = New-TestEvent 'C:\App\<img src=x onerror=alert(1)>.exe' | Get-AsrExclusionCandidate
        $file = Export-AsrReport (Join-Path $TestDrive 'xss.html') -Candidate $candidate
        Get-Content $file.FullName -Raw | Should -Not -Match '<img'
    }

    It 'writes nothing with -WhatIf' {
        $path = Join-Path $TestDrive 'whatif.html'
        Export-AsrReport $path -WhatIf
        Test-Path $path | Should -BeFalse
    }
}
