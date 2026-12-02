#Requires -Version 7.4
[CmdletBinding()]
param([ValidateSet('Synthetic')][string]$Mode = 'Synthetic')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$timer = [Diagnostics.Stopwatch]::StartNew()
$results = [Collections.Generic.List[object]]::new()
$metrics = [ordered]@{}

function Assert-SamCase {
    param([bool]$Condition)
    if (!$Condition) { throw 'Asserção de homologação falhou.' }
}

function Invoke-HomologationCase {
    param([string]$Id, [scriptblock]$Body, [string]$SkipReason)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $status = 'PASS'
    $line = $null
    if ($SkipReason) { $status = 'SKIP' }
    else {
        try { & $Body }
        catch {
            $status = 'FAIL'
            $line = $_.InvocationInfo.ScriptLineNumber
            if ($_.ScriptStackTrace -match 'at <ScriptBlock>, [^\r\n]+: line (\d+)') { $line = [int]$Matches[1] }
        }
    }
    $results.Add([pscustomobject]@{ id=$Id; status=$status; durationMs=$clock.ElapsedMilliseconds; skipReason=$SkipReason; failureLine=$line })
    Write-Host "$status | $Id"
}

function New-HomologationConfig {
    param([string]$Name)
    $config = Get-SamConfig $PSScriptRoot -OutputPath (Join-Path $runPath $Name)
    $config.reserveDiskBytes = 0
    $config.pollMilliseconds = 250
    $config.maxSessionBytes = 4MB
    $config.maxFileBytes = 256KB
    $config
}

function New-SyntheticRecord {
    param([string]$Xml, [int]$Id, [int]$EventId, [string]$Utc)
    $xml = $Xml -replace '<EventRecordID>\d+</EventRecordID>', "<EventRecordID>$Id</EventRecordID>"
    $xml = $xml -replace '<EventID>\d+</EventID>', "<EventID>$EventId</EventID>"
    $xml = $xml -replace 'SystemTime="[^"]+"', ('SystemTime="{0}"' -f $Utc)
    [pscustomobject]@{ Xml=$xml; Header=(Get-SamEventHeader (Read-SamEventXml $xml)) }
}

function New-HomologationAdapter {
    param($State)
    @{
        Bounds = {
            param($source)
            if ($State.fail) { throw 'Indisponibilidade sintética.' }
            $rows = $State.rows[$source.Channel]
            if (!$rows.Count) { return @{ Oldest=$null; Newest=$null } }
            @{ Oldest=$rows[0].Header; Newest=$rows[-1].Header }
        }.GetNewClosure()
        Anchor = {
            param($source, $id)
            foreach ($row in $State.rows[$source.Channel]) {
                if ($row.Header.recordId -eq $id) { $row.Header; break }
            }
        }.GetNewClosure()
        Read = {
            param($source, $after, $through, $limit)
            $read = 0
            foreach ($row in $State.rows[$source.Channel]) {
                if ($row.Header.recordId -gt $after -and $row.Header.recordId -le $through -and
                    $row.Header.eventId -in $source.Ids) {
                    $row.Xml
                    $read++
                    if ($read -eq $limit) { break }
                }
            }
        }.GetNewClosure()
    }
}

function Read-HomologationJournal {
    param([string]$Folder, [string]$Track)
    Get-ChildItem -LiteralPath $Folder -File -Filter "$Track*.jsonl" |
        Sort-Object @{ Expression={ if ($_.Name -eq "$Track.jsonl") { 0 } else { 1 } } }, Name |
        ForEach-Object { Get-Content -LiteralPath $_.FullName } |
        ForEach-Object { ConvertFrom-Json -InputObject $_ }
}

function Read-HomologationSummary {
    param([string]$Folder)
    Get-Content -LiteralPath (Join-Path $Folder 'summary.json') -Raw | ConvertFrom-Json
}

try {
    if (!$IsWindows) { throw 'Windows necessário.' }
    foreach ($name in @('Configuration','Readiness','Telemetry','Health','Storage','Detection','Containment','Correlation','Monitor')) {
        Import-Module (Join-Path $PSScriptRoot "modules/$name.psm1")
    }
    $root = Resolve-SamLocalPath 'runtime/homologation' $PSScriptRoot
    Assert-SamDirectoryPath $root
    $runId = [guid]::NewGuid().ToString('D')
    $runPath = Join-Path $root $runId
    $null = [IO.Directory]::CreateDirectory($runPath)
    $profiles = Get-SamSources
    $fixtures = Join-Path $PSScriptRoot 'tests/fixtures'
    $securityXml = Get-Content -LiteralPath (Join-Path $fixtures 'Security.xml') -Raw
    $rules = @(Read-SamRules (Join-Path $PSScriptRoot 'rules/default.json'))
    $engine = Get-Module -Name Monitor
} catch {
    Write-Host 'FAIL | initialization'
    exit 1
}

Invoke-HomologationCase 'csv_journals_and_panel' {
    $config = New-HomologationConfig 'csv'
    $csv = @{ Path=(Join-Path $fixtures 'Procmon.csv'); Root=$PSScriptRoot; Date=[DateOnly]::new(2025,1,1); Offset=0 }
    $code = Invoke-SamMonitor $config $null $null $true $true $false 0 @{ Procmon=$csv; Rules=$rules } 6>&1
    $panel = $code -join ' '
    Assert-SamCase ($code[-1] -eq 0 -and $panel -match 'CSV OFFLINE' -and $panel -match 'Atividades de arquivo 10' -and $panel -notmatch 'app\.log')
    $folder = (Get-ChildItem -LiteralPath $config.outputPath -Directory).FullName
    $summary = Read-HomologationSummary $folder
    $events = @(Read-HomologationJournal $folder 'events')
    $files = @(Read-HomologationJournal $folder 'file-activity')
    $alerts = @(Read-HomologationJournal $folder 'alerts')
    $operations = @('file_created_reported','file_opened_reported','file_open_or_create_unknown',
        'file_write_reported','file_rename_reported','file_delete_mark_reported')
    foreach ($operation in $operations) { Assert-SamCase ($operation -in $files.operation) }
    Assert-SamCase ($summary.schemaVersion -eq 2 -and $summary.synthetic -and $summary.totalEvents -eq 10 -and
        $summary.fileActivity.observed -eq 10 -and $summary.fileActivity.unattributed -eq 10 -and
        $events.Count -eq 10 -and $files.Count -eq 10 -and $summary.containment.attempted -eq 0)
    foreach ($file in $files) {
        Assert-SamCase ($file.attributionConfidence -eq 'UNKNOWN' -and !$file.targetTags.Count -and
            $file.recordId -in $events.recordId -and $file.sessionId -eq $summary.sessionId)
    }
    $cache = @($alerts | Where-Object ruleId -eq 'SAM-FIL-003')
    Assert-SamCase ($cache.Count -eq 1 -and $cache[0].severity -eq 'INFO' -and 'CRITICAL' -notin $alerts.severity -and
        $summary.detection.attemptedEmissions -eq $alerts.Count)
}

Invoke-HomologationCase 'hybrid_file_attribution' {
    $config = New-HomologationConfig 'hybrid'
    $config.mode = 'Hybrid'
    $config.sources = @('Sysmon')
    $config.targets = @(@{ type='Path'; tag='synthetic'; value='C:\Synthetic\sample.exe' })
    $start = Get-Content -LiteralPath (Join-Path $fixtures 'Sysmon.xml') -Raw
    $file = (Get-Content -LiteralPath (Join-Path $fixtures 'SysmonFile.xml') -Raw).
        Replace('Temp\artifact.dll', 'Cache\app.log')
    $channel = $profiles.Sysmon.Channel
    $state = @{ fail=$false; polls=0; rows=@{} }
    $state.rows[$channel] = @()
    $records = @(
        (New-SyntheticRecord $start 1 1 '2025-01-01T01:00:00Z')
        (New-SyntheticRecord $file 2 11 '2025-01-01T01:00:01Z')
        (New-SyntheticRecord $file 3 26 '2025-01-01T01:00:02Z')
    )
    $adapter = New-HomologationAdapter $state
    $bounds = $adapter.Bounds
    $adapter.Bounds = {
        param($source)
        if (++$state.polls -ge 2) { $state.rows[$channel] = $records }
        & $bounds $source
    }.GetNewClosure()
    $options = @{ Rules=$rules; FileTargetTag='synthetic' }
    $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 2 $options
    $folder = (Get-ChildItem -LiteralPath $config.outputPath -Directory).FullName
    $summary = Read-HomologationSummary $folder
    $files = @(Read-HomologationJournal $folder 'file-activity')
    $alerts = @(Read-HomologationJournal $folder 'alerts')
    Assert-SamCase ($code -eq 0 -and $summary.totalEvents -eq 3 -and $summary.fileActivity.filterMatches -eq 2 -and
        $files.Count -eq 2 -and ($files.operation -join ',') -eq 'created_or_overwritten,file_delete_observed')
    foreach ($row in $files) {
        Assert-SamCase ($row.attributionConfidence -eq 'HIGH' -and $row.targetTags -contains 'synthetic')
    }
    Assert-SamCase ($alerts.Count -gt 0 -and 'CRITICAL' -notin $alerts.severity)
}

Invoke-HomologationCase 'offline_critical_journals' {
    $config = New-HomologationConfig 'offline-fixtures'
    $config.mode = 'OfflineCritical'
    $config.sources = @('Security','Defender')
    $config.offlineCriticalSources = $config.sources
    $object = $securityXml.Replace('</EventData>', '<Data Name="ObjectName">C:\Synthetic\TokenBroker\token.dat</Data><Data Name="ObjectType">File</Data><Data Name="AccessMask">0x2</Data></EventData>')
    $network = $securityXml.Replace('NewProcessId','ProcessID').Replace('NewProcessName','Application').
        Replace('</EventData>', '<Data Name="DestAddress">192.0.2.1</Data><Data Name="DestPort">443</Data></EventData>')
    $defender = $securityXml.Replace('Microsoft-Windows-Security-Auditing', $profiles.Defender.Provider).
        Replace('<Channel>Security</Channel>', "<Channel>$($profiles.Defender.Channel)</Channel>")
    $defenderChannel = $profiles.Defender.Channel
    $state = @{ fail=$false; polls=0; rows=@{ Security=@() } }
    $state.rows[$defenderChannel] = @()
    $data = @{
        Security=@(
            (New-SyntheticRecord $object 1 4663 '2025-01-01T01:00:00Z')
            (New-SyntheticRecord $network 2 5156 '2025-01-01T01:00:03Z')
        )
    }
    $data[$defenderChannel] = @(
        (New-SyntheticRecord $defender 1 1116 '2025-01-01T01:00:01Z')
        (New-SyntheticRecord $defender 2 1117 '2025-01-01T01:00:02Z')
    )
    $adapter = New-HomologationAdapter $state
    $bounds = $adapter.Bounds
    $adapter.Bounds = {
        param($source)
        if ($source.Channel -eq 'Security') { $state.polls++ }
        if ($state.polls -ge 2) { $state.rows = $data }
        & $bounds $source
    }.GetNewClosure()
    $health = {
        param($profiles, $sources)
        @{
            channels=@{ Security='AVAILABLE'; Defender='AVAILABLE' }
            network=@{ status='NO_ACTIVE_LINK_OR_ROUTE' }; defenderRealtime='ENABLED'; sysmonService='RUNNING'
            firewall=@{ Domain='ENABLED'; Private='ENABLED'; Public='ENABLED' }
        }
    }
    # Demo=false exercises the runtime gate. Both injected providers are synthetic and containment defaults to ALERTA.
    $code = Invoke-SamMonitor $config $adapter $health $false $true $true 2 @{ Rules=$rules }
    $folder = (Get-ChildItem -LiteralPath $config.outputPath -Directory).FullName
    $summary = Read-HomologationSummary $folder
    $events = @(Read-HomologationJournal $folder 'events')
    $files = @(Read-HomologationJournal $folder 'file-activity')
    $alerts = @(Read-HomologationJournal $folder 'alerts')
    $journal = @(Read-HomologationJournal $folder 'health')
    Assert-SamCase ($code -eq 0 -and $summary.exitCode -eq 0 -and $summary.reason -eq 'duration_elapsed' -and
        $summary.totalEvents -eq 4 -and $events.Count -eq 4 -and
        $summary.containment.attempted -eq 0 -and $summary.physicalIsolationVerifiedBySoftware -eq $false -and
        !$summary.blockers -and 'operational_alert' -notin $journal.kind)
    Assert-SamCase ($files.Count -eq 1 -and $files[0].classification -eq 'tokens' -and $files[0].recordId -eq 1)
    foreach ($ruleId in @('SAM-ACC-004','SAM-DEF-001','SAM-DEF-002','SAM-NET-005')) {
        $found = @($alerts | Where-Object ruleId -eq $ruleId)
        Assert-SamCase ($found.Count -eq 1 -and $found[0].attributionConfidence -eq 'UNKNOWN')
        if ($ruleId -eq 'SAM-DEF-002') { Assert-SamCase ($found[0].severity -eq 'INFO' -and !$found[0].isolationWarning) }
        elseif ($ruleId -eq 'SAM-NET-005') { Assert-SamCase ($found[0].severity -eq 'MEDIUM' -and !$found[0].isolationWarning) }
        else { Assert-SamCase ($found[0].severity -eq 'CRITICAL' -and $found[0].isolationWarning) }
    }
    Assert-SamCase ($summary.detection.attemptedEmissions -eq $alerts.Count -and
        ($summary.sources.events | Measure-Object -Sum).Sum -eq $events.Count -and 'SAM-ACC-001' -notin $alerts.ruleId -and
        'SAM-OPS-001' -notin $alerts.ruleId)
}

Invoke-HomologationCase 'offline_network_telemetry_does_not_stop_collection' {
    $config = New-HomologationConfig 'offline-network-fixtures'
    $config.mode = 'OfflineCritical'
    $config.sources = @('Security','Sysmon','DNS')
    $config.offlineCriticalSources = @('Security','Sysmon','DNS')
    $config.healthSeconds = 1
    $sysmonXml = Get-Content -LiteralPath (Join-Path $fixtures 'Sysmon.xml') -Raw
    $wfpXml = $securityXml.Replace('NewProcessId','ProcessID').Replace('NewProcessName','Application').
        Replace('</EventData>', '<Data Name="DestAddress">192.0.2.1</Data><Data Name="DestPort">443</Data></EventData>')
    $netXml = $sysmonXml.Replace('</EventData>', '<Data Name="DestinationIp">127.0.0.1</Data><Data Name="DestinationPort">443</Data><Data Name="Protocol">tcp</Data></EventData>')
    $dnsXml = $securityXml.Replace('Microsoft-Windows-Security-Auditing',$profiles.DNS.Provider).
        Replace('<Channel>Security</Channel>',"<Channel>$($profiles.DNS.Channel)</Channel>").
        Replace('</EventData>', '<Data Name="QueryName">example.invalid</Data><Data Name="QueryStatus">9003</Data></EventData>')
    $sysmonChannel=$profiles.Sysmon.Channel
    $dnsChannel=$profiles.DNS.Channel
    $state=@{ fail=$false; polls=0; rows=@{ Security=@() } }
    $state.rows[$sysmonChannel]=@()
    $state.rows[$dnsChannel]=@()
    $data=@{
        Security=@(
            (New-SyntheticRecord $wfpXml 1 5156 '2025-01-01T01:00:01Z')
            (New-SyntheticRecord $wfpXml 2 5157 '2025-01-01T01:00:02Z')
        )
    }
    $data[$sysmonChannel]=@(
        (New-SyntheticRecord $netXml 1 3 '2025-01-01T01:00:03Z')
        (New-SyntheticRecord $sysmonXml 2 22 '2025-01-01T01:00:04Z')
    )
    $data[$dnsChannel]=@((New-SyntheticRecord $dnsXml 1 3008 '2025-01-01T01:00:05Z'))
    $later=New-SyntheticRecord $securityXml 3 4688 '2025-01-01T01:00:06Z'
    $adapter=New-HomologationAdapter $state
    $bounds=$adapter.Bounds
    $adapter.Bounds={
        param($source)
        if($source.Channel -eq 'Security'){
            $state.polls++
            if($state.polls -eq 2){$state.rows=$data}
            if($state.polls -eq 3){$state.rows.Security+=@($later)}
        }
        & $bounds $source
    }.GetNewClosure()
    $health={
        param($profiles,$sources)
        @{
            channels=@{ Security='AVAILABLE'; Sysmon='AVAILABLE'; DNS='AVAILABLE' }
            network=@{ status='NO_ACTIVE_LINK_OR_ROUTE' }; defenderRealtime='ENABLED'; sysmonService='RUNNING'
            firewall=@{ Domain='ENABLED'; Private='ENABLED'; Public='ENABLED' }
        }
    }
    $code=Invoke-SamMonitor $config $adapter $health $false $true $true 3 @{ Rules=$rules }
    $folder=(Get-ChildItem -LiteralPath $config.outputPath -Directory).FullName
    $summary=Read-HomologationSummary $folder
    $events=@(Read-HomologationJournal $folder 'events')
    $alerts=@(Read-HomologationJournal $folder 'alerts')
    Assert-SamCase ($code -eq 0 -and $summary.exitCode -eq 0 -and $summary.reason -eq 'duration_elapsed' -and !$summary.blockers)
    Assert-SamCase ($events.Count -eq 6 -and $summary.totalEvents -eq 6)
    foreach($op in @('wfp_allowed','wfp_blocked','network_observed','dns_observed','dns_query_completed','process_start')){
        Assert-SamCase ($op -in $events.operation)
    }
    Assert-SamCase (@($events | Where-Object { $_.PSObject.Properties['networkEvidence'] }).Count -eq 5)
    Assert-SamCase (@($alerts | Where-Object ruleId -eq 'SAM-NET-005').Count -eq 5)
    Assert-SamCase ('SAM-OPS-001' -notin $alerts.ruleId)
}

Invoke-HomologationCase 'cursor_recovery_and_generations' {
    $session = [guid]::NewGuid().ToString('D')
    $head = New-SyntheticRecord $securityXml 1 4688 '2025-01-01T00:00:01Z'
    $rows = @(3..5 | ForEach-Object { New-SyntheticRecord $securityXml $_ 4688 "2025-01-01T00:00:0${_}Z" })
    $state = @{ fail=$false; rows=@{ Security=@($head) } }
    $adapter = New-HomologationAdapter $state
    $cursor = New-SamCursor
    Assert-SamCase (@(Read-SamBatch $adapter $profiles.Security Security $cursor 2 $session).Count -eq 0)
    $state.rows.Security = $rows
    $first = @(Read-SamBatch $adapter $profiles.Security Security $cursor 2 $session)
    Assert-SamCase (($first.recordId -join ',') -eq '3,4' -and $cursor.Backlog -and $cursor.Gaps -eq 1 -and $cursor.Generation -eq 1)
    $state.fail = $true
    Assert-SamCase (@(Read-SamBatch $adapter $profiles.Security Security $cursor 2 $session).Count -eq 0 -and
        $cursor.Status -eq 'UNKNOWN' -and $cursor.LastRecordId -eq 4 -and $cursor.Errors -eq 1)
    $state.fail = $false
    $rest = @(Read-SamBatch $adapter $profiles.Security Security $cursor 2 $session)
    Assert-SamCase ($rest.Count -eq 1 -and $rest[0].recordId -eq 5 -and !$cursor.Backlog -and $cursor.Status -eq 'DEGRADED')
    $state.rows.Security = @((New-SyntheticRecord $securityXml 1 4688 '2025-01-02T00:00:01Z'))
    $reset = @(Read-SamBatch $adapter $profiles.Security Security $cursor 2 $session)
    Assert-SamCase ($reset.Count -eq 1 -and $reset[0].generation -eq 2 -and $cursor.Resets -eq 1 -and $cursor.Gaps -eq 1)
}

Invoke-HomologationCase 'storage_quota_and_failure' {
    $config = New-HomologationConfig 'quota'
    $config.maxSessionBytes = 32768
    $config.maxFileBytes = 1024
    $storage = New-SamStorage $config ([guid]::NewGuid())
    try {
        $row = @{ payload=('x' * 900) }
        foreach ($index in 1..17) { Write-SamLine $storage events $row }
        $before = $storage.Bytes
        $rejected = $false
        try { Write-SamRecords $storage ([ordered]@{ 'file-activity'=$row; events=$row }) }
        catch { $rejected = $true }
        Assert-SamCase ($rejected -and $storage.Bytes -eq $before -and $null -eq $storage.Tracks['file-activity'].Stream)
    } finally { Close-SamStorage $storage }
    Assert-SamCase (@(Read-HomologationJournal $storage.Folder 'events').Count -eq 17)
    $blocked = New-HomologationConfig 'blocked'
    [IO.File]::WriteAllText($blocked.outputPath, 'synthetic')
    Assert-SamCase ((Invoke-SamMonitor $blocked $null $null $true $true $false 1 @{ Rules=$rules }) -eq 30)
}

Invoke-HomologationCase 'containment_fake_only' {
    $target = @{ tag='synthetic'; type='Path'; value='C:\Synthetic\sample.exe' }
    $config = @{ mode='Hybrid'; targets=@($target) }
    $probe = @{ calls=0 }
    $fake = @{ Execute={ param($plan) $probe.calls++; 'identity_mismatch' }.GetNewClosure() }
    $state = New-SamContainment $false $true 'synthetic' $config $fake
    $event = @{ source='Sysmon'; operation='remote_thread'; recordId=1; generation=0
        sessionId=[guid]::NewGuid().ToString('D'); image=$target.value; pid=4
        processGuid='11111111-2222-3333-4444-555555555555'; utc='2025-01-01T00:01:00Z' }
    $attr = @{ confidence='HIGH'; continuity=$true; outOfOrder=$false; tags=@('synthetic'); startUtc='2025-01-01T00:00:00Z' }
    $alert = @{ action='termination_review'; confidence='HIGH'; ruleId='SAM-EXE-001' }
    $protected = New-SamContainmentPlan $state $alert $event $attr $true
    Assert-SamCase ($protected.reason -eq 'actor_protected' -and $null -eq (Invoke-SamContainmentPlan $state $protected) -and $probe.calls -eq 0)
    $event.pid = 424242
    if ($PID -eq $event.pid) { $event.pid++ }
    $plan = New-SamContainmentPlan $state $alert $event $attr $true
    $result = Invoke-SamContainmentPlan $state $plan
    Assert-SamCase ($result.result -eq 'identity_mismatch' -and $probe.calls -eq 1 -and
        $state.planned -eq 2 -and $state.attempted -eq 1 -and $state.failed -eq 1 -and $state.succeeded -eq 0)
}

Invoke-HomologationCase 'readiness_matrix' {
    $config = New-HomologationConfig 'preflight'
    $diag = @{
        hostHealth=@{
            channels=@{ Sysmon='UNKNOWN'; Security='AVAILABLE'; System='AVAILABLE'; Defender='AVAILABLE'; DNS='DISABLED'; PowerShell='AVAILABLE' }
            network=@{ status='ACTIVE' }; sysmonService='NOT_FOUND_BY_STANDARD_NAME'; defenderRealtime='ENABLED'
            firewall=@{ Domain='ENABLED'; Private='ENABLED'; Public='ENABLED' }
        }
        audit=@{ processCreation='NONE'; processTermination='NONE'; filteringPlatformConnection='NONE'; fileSystem='NONE'
            registry='NONE'; securitySystemExtension='NONE'; otherObjectAccess='NONE' }
    }
    $report = Get-SamReadiness $diag $config
    Assert-SamCase ($report.modes.Global -eq 'DEGRADED' -and $report.modes.Hybrid -eq 'BLOCKED' -and $report.modes.OfflineCritical -eq 'BLOCKED')
    Assert-SamCase (($report.offlineCriticalBlockers -join ',') -eq 'network_active_or_unknown,critical_source:Sysmon,critical_source:Security' -and
        $report.evidence.sacl -eq 'NOT_VERIFIED' -and $report.evidence.sysmonConfig -eq 'NOT_VERIFIED' -and $report.evidence.physicalIsolation -eq 'NOT_VERIFIED')
    foreach ($name in @($diag.audit.Keys)) { $diag.audit[$name] = 'SUCCESS_AND_FAILURE' }
    $diag.hostHealth.channels.Sysmon = 'AVAILABLE'
    $diag.hostHealth.sysmonService = 'RUNNING'
    $config.sources = @('Sysmon','Security','System','Defender')
    $config.targets = @(@{ tag='synthetic'; type='PID'; value=42 })
    $diag.hostHealth.network.status = 'NO_ACTIVE_LINK_OR_ROUTE'
    Assert-SamCase ((Get-SamReadiness $diag $config).modes.OfflineCritical -eq 'DEGRADED')
    $ready = Get-SamReadiness $diag $config -SaclReviewed -SysmonConfigReviewed
    Assert-SamCase ($ready.modes.OfflineCritical -eq 'READY' -and $ready.evidence.liveEventDelivery -eq 'NOT_VERIFIED')
    $diag.audit.filteringPlatformConnection = 'SUCCESS'
    $limited = Get-SamReadiness $diag $config -SaclReviewed -SysmonConfigReviewed
    Assert-SamCase (($limited.offlineCriticalBlockers -join ',') -eq 'critical_source:Security')
    $diag.audit.filteringPlatformConnection = 'SUCCESS_AND_FAILURE'
    $diag.hostHealth.network.status = 'UNKNOWN'
    $diag.hostHealth.firewall.Public = 'UNKNOWN'
    $diag.hostHealth.defenderRealtime = 'DISABLED'
    $blocked = Get-SamReadiness $diag $config -SaclReviewed -SysmonConfigReviewed
    Assert-SamCase (($blocked.offlineCriticalBlockers -join ',') -eq 'network_active_or_unknown,firewall_profile_unhealthy:Public,critical_source:Defender')
}

Invoke-HomologationCase 'fixed_engine_load' {
    $config = New-HomologationConfig 'load'
    $volume = 1000
    $batchSize = 50
    $deadlineMs = 30000
    $epoch = [datetime]::new(2025,1,1,0,0,0,[DateTimeKind]::Utc)
    $records = @(0..$volume | ForEach-Object {
        New-SyntheticRecord $securityXml ($_ + 1) 4688 ($epoch.AddSeconds($_).ToString('o'))
    })
    $state = @{ fail=$false; rows=@{ Security=@($records[0]) } }
    $adapter = New-HomologationAdapter $state
    $cursor = New-SamCursor
    $id = [guid]::NewGuid()
    $session = $id.ToString('D')
    $correlation = New-SamCorrelation
    $detection = New-SamDetection $rules
    $containment = New-SamContainment $true $false '' $config $null
    $summary = @{ totalEvents=0; mode='Global'; synthetic=$true }
    $storage = New-SamStorage $config $id
    $latencies = [Collections.Generic.List[double]]::new()
    $metrics.load = [ordered]@{ expectedUnique=$volume; batchSize=$batchSize; durationBudgetMs=$deadlineMs
        sessionByteLimit=$config.maxSessionBytes; completed=$false }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $null = Read-SamBatch $adapter $profiles.Security Security $cursor $batchSize $session
        $state.rows.Security = $records
        for ($offset = 0; $offset -lt $volume; $offset += $batchSize) {
            Assert-SamCase ($clock.ElapsedMilliseconds -lt $deadlineMs)
            $start = $clock.Elapsed.TotalMilliseconds
            $events = @(Read-SamBatch $adapter $profiles.Security Security $cursor $batchSize $session)
            Assert-SamCase ($events.Count -eq $batchSize)
            & $engine {
                param($events,$storage,$summary,$correlation,$detection,$containment,$replay)
                foreach ($event in $events) {
                    $null = Write-SamObservation $storage $summary $correlation $detection $containment $event @() $event.recordId $false $null
                }
                if ($replay) {
                    $null = Write-SamObservation $storage $summary $correlation $detection $containment $events[-1] @() $events[-1].recordId $false $null
                }
            } $events $storage $summary $correlation $detection $containment ($offset -eq 0)
            $latencies.Add($clock.Elapsed.TotalMilliseconds - $start)
        }
    } finally {
        try { Close-SamStorage $storage }
        finally {
            $clock.Stop()
            $metrics.load.durationMs = $clock.ElapsedMilliseconds
            $metrics.load.logBytes = $storage.Bytes
        }
    }
    $expected = [Collections.Generic.HashSet[long]]::new()
    foreach ($number in 2..($volume + 1)) { $null = $expected.Add($number) }
    $seen = [Collections.Generic.HashSet[long]]::new()
    $duplicates = 0
    $unexpected = 0
    $count = 0
    foreach ($row in Read-HomologationJournal $storage.Folder 'events') {
        $count++
        if (!$seen.Add($row.recordId)) { $duplicates++ }
        elseif (!$expected.Remove($row.recordId)) { $unexpected++ }
    }
    $sorted = @($latencies | Sort-Object)
    $metrics.load.completed = $true
    $metrics.load.persisted = $count
    $metrics.load.missing = $expected.Count
    $metrics.load.duplicateRows = $duplicates
    $metrics.load.unexpectedRows = $unexpected
    $metrics.load.replaysRejected = $correlation.duplicates
    $metrics.load.eventsPerSecond = [math]::Round($count / $clock.Elapsed.TotalSeconds, 2)
    $metrics.load.batchLatencyMs = @{ p50=[math]::Round($sorted[9], 2); p95=[math]::Round($sorted[18], 2); max=[math]::Round($sorted[-1], 2) }
    $alerts = @(Read-HomologationJournal $storage.Folder 'alerts')
    $persistedBytes = (Get-ChildItem -LiteralPath $storage.Folder -File -Filter '*.jsonl' | Measure-Object Length -Sum).Sum
    Assert-SamCase ($clock.ElapsedMilliseconds -lt $deadlineMs -and $count -eq $volume -and $summary.totalEvents -eq $count -and
        $expected.Count -eq 0 -and $duplicates -eq 0 -and $unexpected -eq 0 -and $correlation.duplicates -eq 1 -and
        $cursor.Errors -eq 0 -and $cursor.Gaps -eq 0 -and $cursor.Resets -eq 0 -and !$cursor.Backlog -and
        $alerts.Count -eq 0 -and $persistedBytes -eq $storage.Bytes)
}

Invoke-HomologationCase 'windows_collection_and_operational_coverage' -SkipReason 'Requer fontes provisionadas e homologação externa em laboratório.'
Invoke-HomologationCase 'native_containment_and_physical_isolation' -SkipReason 'Escopo sintético, sem ação nativa ou verificação física.'

$failed = @($results | Where-Object status -eq 'FAIL').Count
$report = [ordered]@{
    reportVersion=1; runId=$runId; mode=$Mode; scope='SYNTHETIC_OFFLINE'; durationMs=$timer.ElapsedMilliseconds
    totals=@{ pass=@($results | Where-Object status -eq 'PASS').Count; fail=$failed; skip=@($results | Where-Object status -eq 'SKIP').Count }
    results=$results.ToArray(); metrics=$metrics
    limitations=@(
        'Fixtures sintéticas e adaptadores em memória. Sem consulta a canais reais, tráfego ou contenção nativa.'
        'offline-fixtures passa Demo=false para exercitar o gate. Os campos do monitor nessa pasta refletem o cenário injetado.'
        'Carga mede cursor, normalização, correlação, regras e armazenamento local, incluindo flush final na taxa. Exclui preparação e verificação dos diários.'
        'Orçamento de tempo cooperativo entre lotes. Chamadas síncronas de disco podem ultrapassar o limite. Sem SLA ou inferência de desempenho da coleta real.'
        'SKIP representa ausência de cobertura.'
    )
}
try {
    $temporary = Join-Path $runPath 'homologation.json.tmp'
    [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $report -Depth 10))
    [IO.File]::Move($temporary, (Join-Path $runPath 'homologation.json'))
} catch {
    Write-Host 'FAIL | report_write'
    exit 1
}
Write-Host "Audit Event | runtime/homologation/$runId/homologation.json"
if ($failed) { exit 1 }
exit 0
