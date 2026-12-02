Set-StrictMode -Version Latest
foreach ($module in @('Configuration','Telemetry','Health','Storage','Dashboard','Reporting','Correlation','Detection','Containment','FileTracking')) {
    Import-Module (Join-Path $PSScriptRoot "$module.psm1") -ErrorAction Stop
}

function Get-SamUtc {
    [DateTime]::UtcNow.ToString('o')
}

function Write-SamAlerts {
    param($Storage, $Summary, $Detection, $Containment, $Event, $File, $Attribution, [long]$Elapsed, [bool]$Healthy, $ActionHealth, [array]$Prepared)
    if (!$PSBoundParameters.ContainsKey('Prepared')) {
        $Prepared = @(Get-SamAlerts $Detection $Event $File $Attribution $Summary.mode $Elapsed $Summary.synthetic)
    }
    foreach ($alert in $Prepared) {
        if ($alert.isolationWarning) {
            $Summary.isolationWarning = $alert.isolationWarning
            Write-Host ('Audit Event | CRÍTICO | {0} | {1}' -f $alert.ruleId,$alert.isolationWarning)
        }
        Write-SamLine $Storage alerts $alert
        if ($Summary.mode -eq 'Targeted') { continue }
        $plan = New-SamContainmentPlan $Containment $alert $Event $Attribution $Healthy
        if ($null -eq $plan) { continue }
        if ($plan.decision -eq 'verify_and_terminate') {
            $stillHealthy = $false
            try {
                if ($ActionHealth) {
                    $now = & $ActionHealth.Provider $ActionHealth.Profiles $Storage.Config.sources
                    $stillHealthy = $now.sysmonService -eq 'RUNNING' -and $now.defenderRealtime -eq 'ENABLED' -and
                        $now.network.status -in @('ACTIVE','NO_ACTIVE_LINK_OR_ROUTE') -and
                        @(Get-SamFirewallFaults $now).Count -eq 0
                    foreach ($name in $Storage.Config.sources) {
                        if ($now.channels[$name] -ne 'AVAILABLE') { $stillHealthy = $false }
                    }
                    if ($Summary.mode -eq 'OfflineCritical' -and $now.network.status -ne 'NO_ACTIVE_LINK_OR_ROUTE') { $stillHealthy = $false }
                }
            } catch { $stillHealthy = $false }
            if (!$stillHealthy) {
                $plan.decision = 'manual_review'
                $plan.reason = 'monitor_state_recheck_failed'
                $Attribution.continuity = $false
                $Containment.blocked = $plan.reason
                $Summary.isolationWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
                Write-Host ('Audit Event | CRÍTICO | {0} | {1}' -f $plan.reason,$Summary.isolationWarning)
                Write-SamOperationalAlert $Storage $Summary $Detection $Containment monitor_health $plan.reason $Elapsed
            }
        }
        Write-SamLine $Storage containment $plan
        if ($plan.decision -eq 'verify_and_terminate') {
            $estimate = $Storage.Encoding.GetByteCount((ConvertTo-Json -InputObject $plan -Depth 12 -Compress)) + 128
            Assert-SamWriteCapacity $Storage $estimate $estimate
            Sync-SamStorage $Storage
        }
        $outcome = Invoke-SamContainmentPlan $Containment $plan
        if ($null -ne $outcome) { Write-SamLine $Storage containment $outcome }
        if ($plan.decision -eq 'manual_review' -or ($null -ne $outcome -and $outcome.result -ne 'terminated')) {
            Write-Host 'Audit Event | contenção indisponível para a evidência. Verifique a identidade e avalie o encerramento manual.'
        }
    }
}

function Test-SamTargetedUncertainty {
    param($Correlation, $Targets, $Event, $File, $Attribution)
    foreach ($field in 'processGuid','parentProcessGuid','targetProcessGuid') {
        $guid = Get-SamField $Event $field
        if ($guid -and (Get-SamField $Correlation.identities[$guid] tags)) { return $true }
    }
    $paths = @(foreach ($field in 'image','targetImage','parentImage') {
        Get-SamPathKey (Get-SamField $Event $field)
    })
    foreach ($target in $Targets) {
        switch ($target.type) {
            'Path' { if ($target.value -in $paths) { return $true } }
            'Directory' {
                foreach ($path in $paths) {
                    if ($path.StartsWith($target.value + '\',[StringComparison]::OrdinalIgnoreCase)) { return $true }
                }
            }
            'SHA256' {
                # Retention only: missing actor hashes cannot exclude a hash target.
                $actorHash = Get-SamField $Event sha256
                $hashRole = Get-SamField $Event hashRole
                if ($hashRole -eq 'actor_image' -and $actorHash -eq $target.value) { return $true }
                if ($Event.operation -eq 'process_start' -and ($hashRole -ne 'actor_image' -or !$actorHash)) { return $true }
                if ($Attribution.confidence -eq 'UNKNOWN' -or $Attribution.lineageUncertain -or !$Attribution.continuity) { return $true }
            }
            'PID' {
                if (!$Correlation.pidTargets.ContainsKey($target.tag) -and
                    $target.value -in @((Get-SamField $Event pid),(Get-SamField $Event targetPid),(Get-SamField $Event parentPid))) { return $true }
            }
        }
    }
    # DNS supplies an execution PID only. WFP may use the NT spelling of a DOS image path.
    # These are retention hints, so leave actor attribution unchanged.
    if ($Attribution.basis -ne 'cursor_continuity_boundary' -and
        $Event.operation -in @('wfp_allowed','wfp_blocked','dns_query_completed')) {
        $actorPid = Get-SamField $Event pid
        $actorImage = Get-SamField $Event image
        if ($actorPid -and $Correlation.pids.ContainsKey($actorPid)) {
            $time = [DateTimeOffset]::Parse($Event.utc).UtcDateTime
            $lifetimes = @(foreach ($key in $Correlation.pids[$actorPid]) {
                $item = $Correlation.identities[$key]
                if ($item.start -le $time) { $item }
            })
            $active = @($lifetimes | Where-Object { (!$_.end -or $time -lt $_.end) -and (!$_.pidEnd -or $time -lt $_.pidEnd) })
            $candidates = if ($active.Count) { $active } else {
                $lifetimes | Where-Object { $_.guidEnd -and $_.end -eq $_.guidEnd -and ($time - $_.end).TotalSeconds -le 3 } |
                    Sort-Object end -Descending | Select-Object -First 1
            }
            $suffix = if ($actorImage -match '^\\Device\\HarddiskVolume\d+(\\.+)$') { $Matches[1] }
            foreach ($item in $candidates) {
                if (!$item.tags.Count -or ($actorImage -and $actorImage -ne $item.image -and $suffix -ne $item.image.Substring(2))) { continue }
                if (!@($lifetimes | Where-Object { $_.start -gt $item.start -and
                    ($_.image -ne $item.image -or ($item.end -and $_.start -ge $item.end)) }).Count -and
                    ($item.guidEnd -or !$item.pidEnd -or $time -lt $item.pidEnd)) { return $true }
            }
        }
    }
    if ($File -and $File.classification -in @('credentials','keys','tokens','browser_profile')) { return $true }
    $Attribution.confidence -eq 'UNKNOWN' -and $File -and $File.classification -ne 'cache_or_log_compatible' -and
        $Event.operation -in @('created_or_overwritten','file_delete_observed','file_creation_time_changed','alternate_stream_observed')
}

function Write-SamObservation {
    param($Storage, $Summary, $Correlation, $Detection, $Containment, $Event, $Targets, [long]$Elapsed, [bool]$Healthy, $ActionHealth, [switch]$PriorEpoch, $Cursor)
    if (Test-SamDuplicate $Correlation $Event) { return }
    $epoch = $Correlation.epoch
    $attribution = Update-SamCorrelation $Correlation $Event $Targets -PriorEpoch:$PriorEpoch -Targeted:($Summary.mode -eq 'Targeted')
    if ($Correlation.epoch -ne $epoch) { $Detection.bursts.Clear() }
    $file = ConvertTo-SamFileActivity $Event $attribution $Summary.synthetic
    $actorEvidence = ($null -ne $file -or (Get-SamField $Event image) -or (Get-SamField $Event pid) -or
        (Get-SamField $Event processGuid) -or (Get-SamField $Event targetProcessGuid) -or
        (Get-SamField $Event targetImage) -or (Get-SamField $Event targetPid))
    $uncertain = $actorEvidence -and (!$attribution.continuity -or $attribution.lineageUncertain -or
        $attribution.pidLifetimeUncertain -or $attribution.confidence -eq 'UNKNOWN')
    $scope = if ($attribution.directTags.Count) { 'target' }
        elseif ($attribution.descendantTags.Count) { 'descendant' }
        elseif ($uncertain) { 'unknown' }
        else { 'global' }
    Add-Member -InputObject $Event -NotePropertyMembers @{
        attribution=$attribution; tags=$attribution.tags; synthetic=$Summary.synthetic; scope=$scope
    } -Force
    $networkEvidence = switch ($Event.operation) {
        'wfp_allowed' { 'traffic_authorized' }
        'wfp_blocked' { 'traffic_blocked' }
        'network_observed' { 'connection_observed' }
        'dns_observed' { 'dns_reported' }
        'dns_query_completed' { 'dns_reported' }
    }
    if ($networkEvidence) { $Event | Add-Member -NotePropertyName networkEvidence -NotePropertyValue $networkEvidence }
    $selection = Get-SamField $Summary targetSelection
    $retain = $true
    if ($selection) {
        $selection.globalEvents++
        if ($null -ne $file) { $selection.globalFiles++ }
        $retainForPersistence = $false
        $retainThrottled = $false
        $prepared = @(Get-SamAlerts $Detection $Event $file $attribution $Summary.mode $Elapsed $Summary.synthetic `
            -RetainForPersistence ([ref]$retainForPersistence) -RetainThrottledMatch ([ref]$retainThrottled))
        $retainForRule = $prepared.Count -gt 0 -or $retainThrottled -or $retainForPersistence -or
            $Event.operation -in @('sysmon_error','driver_load','defender_detection_reported','defender_action_reported')
        $uncertain = !$attribution.tags.Count -and ($uncertain -or (Get-SamField $Event targetProcessGuid) -or
            (Get-SamField $Event targetImage)) -and
            (Test-SamTargetedUncertainty $Correlation $Targets $Event $file $attribution)
        if ($uncertain -or !$attribution.continuity) { $selection.filterStatus = 'UNCERTAIN' }
        $retain = $attribution.tags.Count -gt 0 -or $retainForRule -or $uncertain
        if ($retain) {
            $Event | Add-Member -NotePropertyName retentionBasis -NotePropertyValue $(
                if ($attribution.tags.Count) { 'target' }
                elseif ($uncertain) { 'uncertain' }
                else { 'global_rule' }
            ) -Force
        } else {
            $selection.droppedEvents++
            if ($null -ne $file) { $selection.droppedFiles++ }
        }
    }
    if ($retain) {
        $records = [ordered]@{}
        if ($null -ne $file) { $records['file-activity'] = $file }
        $records['events'] = $Event
        Write-SamRecords $Storage $records
        $Summary.totalEvents++
        if ($Cursor) { $Cursor.Written++ }
        if ($null -ne $file) { Add-SamFileSummary $Summary.fileActivity $file }
        if ($null -ne $attribution.relation) { $Summary.fileActivity.linkedExecutions++ }
        if ($selection -and $Event.retentionBasis -eq 'uncertain') { $selection.uncertainRetained++ }
    }
    if ($null -ne $file) {
        Add-SamArtifactObservation $Correlation $file
    }
    $alertOptions = @{}
    if ($selection) { $alertOptions.Prepared = $prepared }
    Write-SamAlerts $Storage $Summary $Detection $Containment $Event $file $attribution $Elapsed $Healthy $ActionHealth @alertOptions
    if (!$attribution.continuity -and $Correlation.continuity) { Clear-SamCorrelation $Correlation }
    if ($retain) { [pscustomobject]@{ File=$file; Scope=$scope; Network=$networkEvidence } }
}

function Write-SamOperationalAlert {
    param($Storage, $Summary, $Detection, $Containment, [string]$Operation, [string]$Code, [long]$Elapsed)
    $event = [pscustomobject]@{
        sessionId=$Summary.sessionId; utc=Get-SamUtc; source='Monitor'; recordId=$null
        generation=0; operation=$Operation; code=$Code
    }
    $unknown = [pscustomobject]@{ confidence='UNKNOWN'; tags=@(); ancestry=@(); relation=$null }
    Write-SamAlerts $Storage $Summary $Detection $Containment $event $null $unknown $Elapsed $false
}

function Update-SamSelectionCounts {
    param($Selection, $Storage)
    $Selection.retainedEvents = $Storage.Tracks.events.Lines
    $Selection.retainedFiles = $Storage.Tracks['file-activity'].Lines
    $Selection.unwrittenEvents = $Selection.globalEvents - $Selection.droppedEvents - $Selection.retainedEvents
    $Selection.unwrittenFiles = $Selection.globalFiles - $Selection.droppedFiles - $Selection.retainedFiles
    $Selection.retainedAlerts = $Storage.Tracks.alerts.Lines
}

function New-SamDemoAdapter {
    param([string]$Fixtures)
    $entries = @{}
    $calls = @{}
    foreach ($name in @('Sysmon','Security')) {
        $fixture = Get-Content -LiteralPath (Join-Path $Fixtures "$name.xml") -Raw -Encoding UTF8 -ErrorAction Stop
        $header = Get-SamEventHeader (Read-SamEventXml $fixture)
        $entries[$header.channel] = @{ Header=$header; Xml=$fixture }
    }
    @{
        Bounds = {
            param($source)
            $channel = $source.Channel
            $head = $null
            if ($entries.ContainsKey($channel)) {
                if ($calls.ContainsKey($channel)) { $head = $entries[$channel].Header }
                else { $calls[$channel] = 1 }
            }
            [pscustomobject]@{ Oldest=$head; Newest=$head }
        }.GetNewClosure()
        Anchor = {
            param($source, $id)
            if ($id -eq 1 -and $entries.ContainsKey($source.Channel)) { $entries[$source.Channel].Header }
        }.GetNewClosure()
        Read = {
            param($source, $after, $through, $limit)
            if ($after -lt 1 -and $through -ge 1 -and $limit -gt 0 -and $entries.ContainsKey($source.Channel)) {
                $entries[$source.Channel].Xml
            }
        }.GetNewClosure()
    }
}

function Invoke-SamMonitor {
    param($Config, $Adapter, [scriptblock]$HealthProvider, [bool]$Demo, [bool]$Plain,
        [bool]$PhysicalConfirmation, [int]$DurationSeconds, $Options=@{})
    $profiles = Get-SamSources
    $session = [guid]::NewGuid()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $cursors = [ordered]@{}
    $import = $Options['Procmon']
    if (!$import) {
        foreach ($name in $Config.sources) {
            $cursors[$name] = New-SamCursor
            if (!$Demo -and $Config.mode -eq 'OfflineCritical') { $cursors[$name].Status = 'NOT_TESTED' }
        }
    }
    $health = Get-SamDemoHealth $profiles $Config.sources
    if (!$Demo) {
        foreach ($name in $Config.sources) { $health.channels[$name] = 'UNKNOWN' }
        $health.sysmonService = 'UNKNOWN'
        $health.defenderRealtime = 'UNKNOWN'
        foreach ($name in @('Domain','Private','Public')) { $health.firewall[$name] = 'UNKNOWN' }
        $health.network.status = 'UNKNOWN'
    }
    $rules = $Options['Rules']
    if (!$rules) { $rules = @(Read-SamRules (Join-Path $PSScriptRoot '../rules/default.json')) }
    $correlation = New-SamCorrelation
    $correlation.pinnedPid = $Options['PinnedPid']
    $detection = New-SamDetection $rules
    $containment = $Options['Containment']
    if (!$containment -or $Config.mode -eq 'Targeted') { $containment = New-SamContainment $Demo $false '' $Config $null }
    $summary = [pscustomobject][ordered]@{
        schemaVersion=2; sessionId=$session.ToString('D'); startedUtc=Get-SamUtc; endedUtc=$null
        mode=$Config.mode; synthetic=$Demo; physicalIsolationDeclared=(!$Demo -and $PhysicalConfirmation)
        physicalIsolationVerifiedBySoftware=$false; coverage='PARTIAL'; initialPosition='TAIL'
        procmon='MANUAL_ONLY_NOT_COLLECTED'; autoruns='MANUAL_ONLY_NOT_COLLECTED'
        reason='interrupted'; exitCode=130; totalEvents=[long]0; logBytes=[long]0
        sources=@(); hostHealth=$null; blockers=@(); isolationWarning=$null
        fileActivity=(New-SamFileSummary $Options['FileTargetTag']); detection=$null; correlation=$null; containment=$null
    }
    $storage = $null
    $stage = 'storage'
    $targets = @()
    if ($Config.mode -ne 'Global' -and !$import) { $targets = $Config.targets }
    $selection = $null
    if ($Config.mode -eq 'Targeted') {
        $selection = [ordered]@{
            filterStatus='SELECTIVE'; tailReady=$false; globalEvents=0L; retainedEvents=0L; droppedEvents=0L; unwrittenEvents=0L
            globalFiles=0L; retainedFiles=0L; droppedFiles=0L; unwrittenFiles=0L; uncertainRetained=0L; retainedAlerts=0L
        }
        $summary | Add-Member -NotePropertyName targetSelection -NotePropertyValue $selection
    }
    $sourceStates = @{}
    $sourceMisses = @{}
    $compromised = [Collections.Generic.HashSet[string]]::new()
    $hostFaults = @{}
    $lastPath = $null
    $activity = @{
        targets=@($targets | ForEach-Object tag); attributed=0L; network=0L; sensitive=0L
        starts=0L; recent=[Collections.Generic.Queue[object]]::new(); recentTargets=[Collections.Generic.Queue[object]]::new()
    }
    $pending = @()
    $pendingEpoch = $correlation.epoch
    # Armed and OfflineCritical sessions keep immediate poll and safety decisions.
    $armed = $containment.mode -eq 'ARMADA'
    $actionOrderingLost = $false
    $reorder = !$armed -and $Config.mode -ne 'OfflineCritical' -and $Config.pollMilliseconds -le 1000
    $canDrain = !$armed -and $Config.mode -ne 'OfflineCritical'
    $closingPass = 0
    $closingStarted = 0
    $closingBounds = @{}
    $actionHealth = @{ Provider=$HealthProvider; Profiles=$profiles }
    try {
        $storage = New-SamStorage $Config $session
        if ($import) {
            $summary.initialPosition = 'OFFLINE_CSV'
            $summary.procmon = 'IMPORT_STARTED'
            $stage = 'import'
            Read-SamProcmonCsv $import.Path $import.Root $import.Date $import.Offset $summary.sessionId | ForEach-Object {
                $stage = 'storage'
                $null = Write-SamObservation $storage $summary $correlation $detection $containment $_ @() ([long]$timer.Elapsed.TotalSeconds) $false
                $lastPath = Get-SamField $_ file
                $stage = 'import'
            }
            $summary.procmon = 'IMPORTED_WITH_LIMITS'
            $summary.exitCode = 0
            $summary.reason = 'procmon_import_completed'
            $stage = 'storage'
            Sync-SamStorage $storage
            Show-SamDashboard $Config.mode $Demo $Plain $timer.Elapsed @() $summary.totalEvents $storage $health 'CSV OFFLINE' $summary.fileActivity $detection $containment $summary.isolationWarning $lastPath ([bool]$Options['ShowFilePaths'])
        }
        $nextHealth = 0
        $nextDisplay = 0
        while (!$import) {
            $stage = 'runtime'
            if ($canDrain -and $DurationSeconds -and $timer.Elapsed.TotalSeconds -ge $DurationSeconds) {
                if (!$closingPass) { $closingStarted = $timer.Elapsed.TotalMilliseconds }
                $closingPass++
            }
            $healthDue = $timer.Elapsed.TotalSeconds -ge $nextHealth
            if ($healthDue) {
                $health = & $HealthProvider $profiles $Config.sources
                $nextHealth = $timer.Elapsed.TotalSeconds + $Config.healthSeconds
            }
            $offline = !$Demo -and $Config.mode -eq 'OfflineCritical'
            $blockers = @()
            $readIncident = $false
            $batch = [Collections.Generic.List[object]]::new()
            if ($offline) { $blockers = @(Get-SamOfflineBlockers $health $Config.offlineCriticalSources $PhysicalConfirmation $null) }
            if (!$blockers.Count) {
                foreach ($name in $Config.sources) {
                    $stage = 'runtime'
                    $cursor = $cursors[$name]
                    if ($closingPass -gt 1 -and (!$cursor.Backlog -or $cursor.Status -eq 'UNKNOWN')) { continue }
                    if ($health.channels[$name] -notin @('AVAILABLE','SIMULATED')) {
                        if (!$cursor.Initialized) { $cursor.StartupUnknown = $true }
                        $cursor.Status = 'UNKNOWN'
                        continue
                    }
                    if ($cursor.Status -eq 'NOT_TESTED') { $cursor.Status = 'UNKNOWN' }
                    $before = $cursor.Errors
                    $readOptions = @{}
                    if ($closingPass) {
                        $bounds = $closingBounds[$name]
                        $readOptions.ClosingBounds = [ref]$bounds
                    }
                    $events = @(Read-SamBatch $Adapter $profiles[$name] $name $cursor $Config.batchSize $summary.sessionId @readOptions)
                    if ($cursor.Errors -gt $before) {
                        if ($Demo) { throw 'Falha no adaptador sintético.' }
                        $readIncident = $true
                        $beforeRetry = $cursor.Errors
                        $events = @(Read-SamBatch $Adapter $profiles[$name] $name $cursor $Config.batchSize $summary.sessionId @readOptions)
                        if ($cursor.Errors -eq $beforeRetry) { $cursor.Recoveries++ }
                    }
                    if ($closingPass) { $closingBounds[$name] = $bounds }
                    foreach ($event in $events) { $batch.Add($event) }
                    if ($offline -and $name -in $Config.offlineCriticalSources -and $cursor.Status -ne 'READABLE') { break }
                }
                if ($offline) { $blockers = @(Get-SamOfflineBlockers $health $Config.offlineCriticalSources $PhysicalConfirmation $cursors) }
            }
            $stage = 'storage'
            $firewallFaults = @()
            if (!$Demo) { $firewallFaults = @(Get-SamFirewallFaults $health) }
            if ($healthDue -and !$Demo) {
                if ('Sysmon' -in $Config.sources -and 'Sysmon' -in $Config.offlineCriticalSources -and $health.sysmonService -eq 'NOT_RUNNING') {
                    $null = $compromised.Add('Sysmon')
                }
                $issues = @{
                    sysmon_service_unhealthy=('Sysmon' -in $Config.sources -and $health.sysmonService -ne 'RUNNING')
                    defender_realtime_unhealthy=('Defender' -in $Config.sources -and $health.defenderRealtime -ne 'ENABLED')
                }
                if (!$offline) {
                    foreach ($profileName in @('Domain','Private','Public')) {
                        $issue = "firewall_profile_unhealthy:$profileName"
                        $issues[$issue] = $issue -in $firewallFaults
                    }
                }
                foreach ($issue in $issues.Keys) {
                    if ($issues[$issue] -and !$hostFaults[$issue]) {
                        Clear-SamCorrelation $correlation
                        $detection.bursts.Clear()
                        Write-SamOperationalAlert $storage $summary $detection $containment monitor_health $issue ([long]$timer.Elapsed.TotalSeconds)
                    }
                    $hostFaults[$issue] = $issues[$issue]
                }
            }
            # Network telemetry is evidence for alerts, not proof of an operational
            # route or data transfer. The independent host-health gate still
            # blocks active/unknown network state and unhealthy critical controls.
            $healthy = !$blockers.Count -and 'Sysmon' -in $Config.sources -and $health.sysmonService -eq 'RUNNING' -and
                $health.defenderRealtime -eq 'ENABLED' -and $health.network.status -ne 'UNKNOWN' -and !$firewallFaults.Count
            if ($closingPass) { $healthy = $false }
            foreach ($name in $cursors.Keys) {
                $cursor = $cursors[$name]
                if ($cursor.Status -ne 'READABLE' -or $cursor.Errors) { $healthy = $false }
                if ($cursor.Status -eq 'UNKNOWN') { $sourceMisses[$name]++ }
                else { $sourceMisses.Remove($name) }
                $integrityLost = $cursor.Gaps -or $cursor.Resets -or $cursor.ClearEvents -or $cursor.SourceErrors -or
                    ($cursor.Initialized -and $cursor.StartupUnknown)
                if (!$Demo -and ($integrityLost -or ($name -in $Config.offlineCriticalSources -and $sourceMisses[$name] -ge 2))) {
                    $null = $compromised.Add($name)
                }
                $fault = $cursor.Status -eq 'UNKNOWN' -or $cursor.Gaps -or $cursor.Resets -or
                    $cursor.ClearEvents -or $cursor.SourceErrors -or $cursor.StartupUnknown -or ($cursor.Backlog -and ($offline -or $armed))
                if (!$fault) { $sourceStates.Remove($name); continue }
                if (!$Demo -or $cursor.Errors -or $cursor.Gaps -or $cursor.Resets -or $cursor.SourceErrors) {
                    $fingerprint = '{0}/{1}/{2}/{3}/{4}' -f $cursor.Status,$cursor.Gaps,$cursor.Resets,$cursor.ClearEvents,$cursor.SourceErrors
                    if ($sourceStates[$name] -ne $fingerprint) {
                        Clear-SamCorrelation $correlation
                        $detection.bursts.Clear()
                        Write-SamOperationalAlert $storage $summary $detection $containment monitor_health ('source_' + $name) ([long]$timer.Elapsed.TotalSeconds)
                    }
                    $sourceStates[$name] = $fingerprint
                }
            }
            # A risky row anywhere in this poll blocks all execution plans for this poll.
            if (@($batch | Where-Object { $_.operation -in @('sysmon_error','log_cleared','sysmon_service_state','sysmon_config_changed',
                'audit_policy_changed','defender_realtime_disabled','defender_config_changed') }).Count) {
                $healthy = $false
                Clear-SamCorrelation $correlation
                $detection.bursts.Clear()
            }
            $stale = $null
            if ($pending.Count -and $pendingEpoch -ne $correlation.epoch) {
                $stale = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($event in $pending) { $null = $stale.Add("$($event.source)/$($event.generation)/$($event.recordId)") }
            }
            $cutoff = if ($pending.Count) { $pending[-1].utc } else { '' }
            $orderedBatch = @(($pending + $batch.ToArray()) | Sort-Object -Property utc,
                @{ Expression={ if ($_.source -eq 'Sysmon') { 0 } else { 1 } } },source,recordId)
            $pending = @()
            $pendingEpoch = $correlation.epoch
            $hold = $reorder -and $null -eq $stale -and !$blockers.Count -and (!$DurationSeconds -or $timer.Elapsed.TotalSeconds -lt $DurationSeconds)
            if ($hold) {
                # Carry at most one poll. A second poll can fill in earlier events
                # before the previous poll's upper timestamp is published.
                $pending = @($orderedBatch | Where-Object utc -gt $cutoff)
                $orderedBatch = @($orderedBatch | Where-Object utc -le $cutoff)
            }
            if ($armed -and @($orderedBatch | Where-Object { [datetimeoffset]::Parse($_.utc).UtcDateTime -lt $correlation.watermark }).Count) {
                # Keep the existing containment restriction even when a reporting
                # identity survives ordinary cross-source interleaving.
                $actionOrderingLost = $true
            }
            if ($actionOrderingLost) { $healthy = $false }
            foreach ($event in $orderedBatch) {
                $priorEpoch = $null -ne $stale -and $stale.Contains("$($event.source)/$($event.generation)/$($event.recordId)")
                $observation = Write-SamObservation $storage $summary $correlation $detection $containment $event $targets ([long]$timer.Elapsed.TotalSeconds) $healthy $actionHealth -PriorEpoch:$priorEpoch -Cursor $cursors[$event.source]
                if ($observation) {
                    if ($observation.Scope -in @('target','descendant')) { $activity.attributed++ }
                    if ($observation.Network) { $activity.network++ }
                    if ($observation.File -and $observation.File.classification -in @('credentials','keys','tokens','browser_profile')) { $activity.sensitive++ }
                    if ($event.operation -eq 'process_start' -and $observation.Scope -in @('target','descendant')) { $activity.starts++ }
                    $queue = if ($observation.Scope -in @('target','descendant')) { ,$activity.recentTargets } else { ,$activity.recent }
                    if ($queue.Count -ge 8) { $null = $queue.Dequeue() }
                    $queue.Enqueue($event)
                }
                if ($null -ne $observation) {
                    $file = $observation.File
                    if ($null -ne $file -and (!$summary.fileActivity.filterTag -or $summary.fileActivity.filterTag -cin $file.targetTags)) {
                        $lastPath = $file.originPath
                        if (!$lastPath) { $lastPath = $file.reportedPath }
                    }
                }
            }
            if ($selection) {
                $selection.tailReady = @($cursors.Values | Where-Object { !$_.Initialized -or $_.StartupUnknown }).Count -eq 0
                if (!$correlation.continuity -or !$selection.tailReady -or 'Sysmon' -notin $Config.sources) { $selection.filterStatus = 'UNCERTAIN' }
                Update-SamSelectionCounts $selection $storage
            }
            if ($armed) {
                if (!$correlation.continuity) { $containment.blocked = 'correlation_continuity_lost' }
                elseif (!$healthy) { $containment.blocked = 'monitor_state_uncertain' }
                elseif ($containment.attempted -ge $containment.limit) { $containment.blocked = 'session_limit' }
                else { $containment.blocked = $null }
            }
            $rows = @(Get-SamSourceRows $profiles $cursors $health $Demo)
            if ($blockers.Count) {
                $summary.blockers = $blockers
                $summary.exitCode = 20
                $summary.reason = 'offline_critical_blocked'
            }
            if ($healthDue -or $readIncident -or $blockers.Count) {
                $stage = 'storage'
                $healthRecord = [ordered]@{
                    schemaVersion=2; utc=Get-SamUtc; sessionId=$summary.sessionId; synthetic=$Demo; kind='health'
                    physicalIsolationDeclared=$summary.physicalIsolationDeclared
                    hostHealth=$health; sources=$rows; blockers=$blockers
                }
                if ($selection) { $healthRecord.targetSelection = $selection }
                if ($blockers.Count) {
                    $healthRecord.kind = 'operational_alert'
                    foreach ($blocker in $blockers) {
                        Write-SamOperationalAlert $storage $summary $detection $containment offline_health $blocker ([long]$timer.Elapsed.TotalSeconds)
                    }
                }
                Write-SamLine $storage 'health' $healthRecord
                Sync-SamStorage $storage
            }
            $stage = 'runtime'
            if ($timer.Elapsed.TotalSeconds -ge $nextDisplay -or $blockers.Count) {
                $displayState = 'COLETA PARCIAL'
                if ($Demo) { $displayState = 'SIMULAÇÃO' }
                elseif ($blockers.Count) { $displayState = 'BLOQUEADO' }
                elseif ($compromised.Count) { $displayState = 'COBERTURA COMPROMETIDA' }
                Show-SamDashboard $Config.mode $Demo $Plain $timer.Elapsed $rows $summary.totalEvents $storage $health $displayState $summary.fileActivity $detection $containment $summary.isolationWarning $lastPath ([bool]$Options['ShowFilePaths']) -Selection $selection -Activity $activity
                $nextDisplay = $timer.Elapsed.TotalSeconds + 1
            }
            if ($blockers.Count) { break }
            $healthWait = [Math]::Max(1, [Math]::Ceiling(($nextHealth - $timer.Elapsed.TotalSeconds) * 1000))
            $sleep = [Math]::Min($Config.pollMilliseconds, $healthWait)
            if ($DurationSeconds) {
                $remaining = [Math]::Ceiling($DurationSeconds * 1000 - $timer.Elapsed.TotalMilliseconds)
                if ($remaining -le 0) {
                    if ($pending.Count) { continue }
                    if ($canDrain -and (!$closingPass -or ($closingPass -lt 3 -and
                        $timer.Elapsed.TotalMilliseconds - $closingStarted -lt 2000 -and
                        @($cursors.Values | Where-Object { $_.Backlog -and $_.Status -eq 'DEGRADED' }).Count))) { continue }
                    $summary.exitCode = 0
                    $summary.reason = 'duration_elapsed'
                    break
                }
                $sleep = [Math]::Min($sleep, $remaining)
            }
            Start-Sleep -Milliseconds $sleep
        }
    } catch [Management.Automation.PipelineStoppedException] {
        throw
    } catch {
        if ($stage -eq 'storage') {
            $summary.exitCode = 30
            $summary.reason = 'storage_failure'
        } elseif ($stage -eq 'import') {
            $summary.exitCode = 40
            $summary.reason = 'procmon_import_invalid_or_limit'
        } else {
            $summary.exitCode = 40
            $summary.reason = 'runtime_failure'
        }
        if ($import) { $summary.procmon = 'ABORTED_PARTIAL' }
        $summary.isolationWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
        Write-Host ('Audit Event | CRÍTICO | {0} | {1}' -f $summary.reason,$summary.isolationWarning)
        if ($null -ne $storage) {
            try { Write-SamOperationalAlert $storage $summary $detection $containment monitor_health $summary.reason ([long]$timer.Elapsed.TotalSeconds) }
            catch { Write-Host 'Audit Event | diário de alertas indisponível durante a falha.' }
        }
    } finally {
        if ($null -ne $storage) {
            if ($summary.exitCode -eq 130 -and $pending.Count) {
                # On cancellation, try to journal the already-read lookahead
                # before closing the streams. Never run containment in a drain.
                try {
                    $priorEpoch = $pendingEpoch -ne $correlation.epoch
                    foreach ($event in $pending) {
                        $null = Write-SamObservation $storage $summary $correlation $detection $containment $event $targets ([long]$timer.Elapsed.TotalSeconds) $false $null -PriorEpoch:$priorEpoch -Cursor $cursors[$event.source]
                    }
                } catch { $summary.reason = 'interrupted_drain_incomplete' }
            }
            try { Close-SamStorage $storage } catch {
                $summary.exitCode = 30
                $summary.reason = 'storage_failure'
                $summary.isolationWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
                Write-Host ('Audit Event | CRÍTICO | falha no flush | {0}' -f $summary.isolationWarning)
            }
            $summary.endedUtc = Get-SamUtc
            $summary.logBytes = $storage.Bytes
            $summary.hostHealth = $health
            $summary.sources = @(Get-SamSourceRows $profiles $cursors $health $Demo)
            foreach ($name in $cursors.Keys) {
                if (!$Demo -and $name -in $Config.offlineCriticalSources -and
                    ($cursors[$name].Status -eq 'UNKNOWN' -or $cursors[$name].Backlog)) {
                    $null = $compromised.Add($name)
                }
            }
            if ($summary.exitCode -in @(20,30,40) -or $compromised.Count) {
                $summary.coverage = 'COMPROMISED'
                if ($summary.exitCode -eq 0) {
                    $summary.exitCode = 21
                    $summary.reason = 'coverage_compromised'
                }
            }
            $summary | Add-Member -NotePropertyName compromisedSources -NotePropertyValue @($compromised | Sort-Object)
            $summary.detection = [ordered]@{ matched=$detection.matched; attemptedEmissions=$detection.emitted; throttled=$detection.throttled; byRule=$detection.counts }
            $summary.correlation = [ordered]@{ duplicates=$correlation.duplicates; outOfOrder=$correlation.late; interleaved=$correlation.interleaved; evictions=$correlation.evictions; continuity=$correlation.continuity }
            $summary.containment = [ordered]@{ state=$containment.mode; planned=$containment.planned; attempted=$containment.attempted; succeeded=$containment.succeeded; failed=$containment.failed; blocked=$containment.blocked }
            if ($selection) { Update-SamSelectionCounts $selection $storage }
            try { Write-SamSummary $storage $summary $Config.writeCsv } catch {
                $summary.exitCode = 30
                $summary.reason = 'storage_failure'
                Write-Host 'Audit Event | CRÍTICO | relatório indisponível. Mantenha o isolamento físico.'
            }
        }
    }
    Write-Host ('Audit Event | sessão {0} | saída {1} ({2}) | eventos {3}' -f $summary.sessionId,$summary.exitCode,$summary.reason,$summary.totalEvents)
    return $summary.exitCode
}

Export-ModuleMember -Function Invoke-SamMonitor,New-SamDemoAdapter
