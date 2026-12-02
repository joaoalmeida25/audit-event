$repoRoot = Split-Path -Parent $PSScriptRoot
$rulesPath = Join-Path $repoRoot 'rules/default.json'
$procmonFixture = Join-Path $fixtures 'Procmon.csv'
$fileXml = Get-Content -LiteralPath (Join-Path $fixtures 'SysmonFile.xml') -Raw -Encoding UTF8
$testGuid = '11111111-2222-3333-4444-555555555555'
$secondGuid = '11111111-2222-3333-4444-666666666666'
$testTarget = @{ type='Path'; tag='synthetic'; value='C:\Synthetic\sample.exe' }

function New-Phase2Event {
    param([string]$Operation, [int]$Second=1, [hashtable]$Metadata=@{})
    $record = @{
        sessionId=$session; source='Sysmon'; operation=$Operation; generation=0; recordId=[long]$Second
        utc=('2025-01-01T00:00:{0:D2}.0000000Z' -f $Second); pid=42042; image=$testTarget.value; processGuid=$testGuid
    }
    foreach ($key in $Metadata.Keys) { $record[$key] = $Metadata[$key] }
    [pscustomobject]$record
}

Invoke-Case 'Aceita config V1 e exige versão reconhecida quando declarada' {
    $configFile = Join-Path $testRoot 'legacy.local.json'
    $template = Get-Content -LiteralPath (Join-Path $repoRoot 'config/default.json') -Raw
    [IO.File]::WriteAllText($configFile, ($template -replace '(?m)^  "schemaVersion": 2,\r?\n',''))
    Assert-Test ((Get-SamConfig $repoRoot $configFile).schemaVersion -eq 2)
    [IO.File]::WriteAllText($configFile, $template.Replace('"schemaVersion": 2','"schemaVersion": "2"'))
    Assert-Throws { Get-SamConfig $repoRoot $configFile }
}

Invoke-Case 'JSON de regras rejeita chaves, tipos, IDs, ações e comentários inválidos' {
    $original = Get-Content -LiteralPath $rulesPath -Raw -Encoding UTF8
    $path = Join-Path $testRoot 'rules.local.json'
    foreach ($invalid in @(
        $original.Replace('"schemaVersion": 2','"schemaVersion": 2, "SchemaVersion": 2'),
        $original.Replace('"schemaVersion": 2','"schemaVersion": "2"'),
        $original.Replace('"selector":"dns"','"selector":"evil()"'),
        $original.Replace('"SAM-NET-002"','"SAM-NET-001"'),
        $original.Replace('"action":"alert"','"action":"termination_review"'),
        $original.Replace('"perMinute":20','"perMinute":0'),
        $original.Replace('"selector":"defender_action_reported","category":"health","severity":"INFO"','"selector":"defender_action_reported","category":"health","severity":"HIGH"'),
        $original.Replace('"selector":"offline_sensitive_object","category":"access","severity":"CRITICAL"','"selector":"offline_sensitive_object","category":"access","severity":"MEDIUM"'),
        ($original + '// comment')
    )) {
        [IO.File]::WriteAllText($path, $invalid)
        Assert-Throws { Read-SamRules $path }
    }
    Assert-Test (@(Read-SamRules $rulesPath).Count -eq 25)
}

Invoke-Case 'Sysmon distingue criação/sobrescrita, timestamp, stream, exclusão, bloqueios e PE' {
    $cases = @{
        2='file_creation_time_changed'; 11='created_or_overwritten'; 15='alternate_stream_observed'
        26='file_delete_observed'; 27='pe_creation_blocked'; 28='file_shredding_blocked'; 29='pe_creation_detected'
    }
    foreach ($eventId in $cases.Keys) {
        $event = Convert-SamEvent ($fileXml.Replace('<EventID>11</EventID>', "<EventID>$eventId</EventID>")) Sysmon $profiles.Sysmon $session 0
        $file = ConvertTo-SamFileActivity $event (Update-SamCorrelation (New-SamCorrelation) $event) $true
        Assert-Test ($event.operation -eq $cases[$eventId] -and $file.operation -eq $cases[$eventId] -and $file.synthetic)
        Assert-Test ($file.originPath -eq 'C:\Synthetic\Temp\artifact.dll' -and !$file.destinationPath -and $file.attributionConfidence -eq 'UNKNOWN')
        Assert-Test (((ConvertTo-Json $file -Depth 8) -notmatch 'SENTINELA_ADS|Contents') -and ((ConvertTo-Json $event) -notmatch 'SENTINELA_ADS|Contents'))
        if ($eventId -eq 15) { Assert-Test ($event.hashRole -eq 'base_file_unnamed_stream') }
    }
    Assert-Test (23 -notin $profiles.Sysmon.Ids)
}

Invoke-Case 'Imagem carregada e hash não se tornam identidade do ator' {
    $xml = $fileXml.Replace('<EventID>11</EventID>', '<EventID>7</EventID>').Replace('TargetFilename','ImageLoaded').Replace('"Hash"','"Hashes"')
    $event = Convert-SamEvent $xml Sysmon $profiles.Sysmon $session 0 @(@{ type='SHA256'; tag='hash'; value=('b' * 64) })
    $file = ConvertTo-SamFileActivity $event (Update-SamCorrelation (New-SamCorrelation) $event)
    Assert-Test ($event.hashRole -eq 'loaded_image' -and !(Get-SamField $event tags) -and $file.actorImage -ne $file.originPath)
}

Invoke-Case '4663 conserva máscara e tipo, 4657 não entra no diário de arquivos' {
    $xml = $security.Replace('<EventID>4688</EventID>', '<EventID>4663</EventID>').
        Replace('NewProcessId','ProcessId').Replace('NewProcessName','ProcessName').
        Replace('</EventData>', '<Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Synthetic\.ssh\known_hosts</Data><Data Name="AccessMask">0x1</Data></EventData>')
    $event = Convert-SamEvent $xml Security $profiles.Security $session 0
    $attr = Update-SamCorrelation (New-SamCorrelation) $event
    $file = ConvertTo-SamFileActivity $event $attr
    Assert-Test ($file.operation -eq 'audited_file_access' -and $file.result -eq 'access_audited' -and $file.classification -eq 'keys' -and $file.accessMask -eq 1)
    $unknown = Convert-SamEvent ($xml.Replace('>File<','>Formato desconhecido<')) Security $profiles.Security $session 0
    Assert-Test ((ConvertTo-SamFileActivity $unknown $attr).operation -eq 'audited_object_type_unknown')
    $registry = Convert-SamEvent ($xml.Replace('4663','4657')) Security $profiles.Security $session 0
    Assert-Test ($registry.operation -eq 'registry_value_modified' -and $null -eq (ConvertTo-SamFileActivity $registry $attr))
}

Invoke-Case 'Correlaciona descendência por GUID e mantém PID reutilizado separado' {
    $state = New-SamCorrelation
    $parent = New-Phase2Event process_start 1
    $pidTarget = @{ type='PID'; value=$parent.pid; tag='pid-once' }
    $child = New-Phase2Event process_start 2 @{ processGuid=$secondGuid; pid=42424; image='C:\Synthetic\worker.exe'; parentProcessGuid=$testGuid; parentPid=$parent.pid; parentImage=$parent.image }
    $null = Update-SamCorrelation $state $parent @($testTarget,$pidTarget)
    $childResult = Update-SamCorrelation $state $child @($testTarget)
    Assert-Test ($childResult.confidence -eq 'HIGH' -and $childResult.tags -contains 'synthetic' -and $childResult.ancestry[0].processGuid -eq $testGuid)
    $fallback = Update-SamCorrelation $state (New-Phase2Event audited_object_access 3 @{ source='Security'; processGuid=$null })
    Assert-Test ($fallback.confidence -eq 'MEDIUM' -and $fallback.tags -contains 'pid-once')
    $null = Update-SamCorrelation $state (New-Phase2Event process_end 4)
    $newGuid = [guid]::NewGuid().ToString('D')
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 5 @{ processGuid=$newGuid; image='C:\Synthetic\new.exe' }) @($testTarget,$pidTarget)
    $reused = Update-SamCorrelation $state (New-Phase2Event audited_object_access 6 @{ source='Security'; processGuid=$null; image='C:\Synthetic\new.exe' })
    $wrong = Update-SamCorrelation $state (New-Phase2Event audited_object_access 7 @{ source='Security'; processGuid=$null })
    Assert-Test ($reused.confidence -eq 'MEDIUM' -and !$reused.tags.Count -and $wrong.confidence -eq 'UNKNOWN')
    $orphan = New-Phase2Event process_start 8 @{ source='Security'; processGuid=$null; pid=44888; image='C:\Synthetic\orphan.exe'; parentPid=$parent.pid }
    Assert-Test (!(Update-SamCorrelation $state $orphan @($testTarget)).tags.Count)
}

Invoke-Case 'Dedup, janela, evento tardio, perda de fonte e limite conservam atividade global' {
    $state = New-SamCorrelation -Capacity 2 -WindowSeconds 2
    $start = New-Phase2Event process_start 1
    Assert-Test (!(Test-SamDuplicate $state $start))
    Assert-Test (Test-SamDuplicate $state $start)
    $null = Update-SamCorrelation $state $start @($testTarget)
    $guidMatch = Update-SamCorrelation $state (New-Phase2Event created_or_overwritten 4)
    Assert-Test ($guidMatch.confidence -eq 'HIGH' -and 'synthetic' -in $guidMatch.directTags)
    Assert-Test ((Update-SamCorrelation $state (New-Phase2Event created_or_overwritten 4 @{ processGuid=$null })).confidence -eq 'UNKNOWN')
    $late = Update-SamCorrelation $state (New-Phase2Event created_or_overwritten 2)
    Assert-Test ($late.outOfOrder -and !$late.continuity -and !$late.tags.Count)
    5..7 | ForEach-Object { $null = Update-SamCorrelation $state (New-Phase2Event process_start $_ @{ processGuid=[guid]::NewGuid().ToString('D'); pid=(45000 + $_) }) }
    Assert-Test ($state.identities.Count -eq 2 -and $state.evictions -gt 0 -and !$state.pidFallbackAvailable)
    Clear-SamCorrelation $state
    Assert-Test (!$state.identities.Count -and !$state.files.Count -and !$state.continuity)
}

Invoke-Case 'Vínculo com execução usa caminho e janela, exclusão invalida vínculo' {
    $state = New-SamCorrelation
    $path = 'C:\Synthetic\Temp\payload.dll'
    $write = New-Phase2Event created_or_overwritten 1 @{ file=$path }
    $file = ConvertTo-SamFileActivity $write (Update-SamCorrelation $state $write)
    Add-SamArtifactObservation $state $file
    $start = New-Phase2Event process_start 2 @{ image=$path; processGuid=$secondGuid }
    $attr = Update-SamCorrelation $state $start
    $linked = ConvertTo-SamFileActivity $start $attr
    Assert-Test ($attr.relation.confidence -eq 'MEDIUM' -and $attr.relation.fileRecordId -eq 1 -and $linked.operation -eq 'artifact_execution_correlated')
    $delete = New-Phase2Event file_delete_observed 3 @{ file=$path }
    Add-SamArtifactObservation $state (ConvertTo-SamFileActivity $delete (Update-SamCorrelation $state $delete))
    Assert-Test ($null -eq (Update-SamCorrelation $state (New-Phase2Event process_start 4 @{ image=$path; processGuid=[guid]::NewGuid().ToString('D') })).relation)
}

Invoke-Case 'CSV offline distingue resultado, criação, abertura e rename sem destino' {
    $events = @(Read-SamProcmonCsv $procmonFixture $repoRoot ([DateOnly]::new(2025,1,1)) -180 $session)
    Assert-Test ($events.Count -eq 10 -and $events[0].utc -ceq '2025-01-01T04:02:04.0000001Z')
    Assert-Test (($events.operation -join ',') -eq 'file_opened_reported,file_created_reported,file_open_or_create_unknown,file_created_inferred,file_write_reported,file_write_attempt,file_rename_reported,file_rename_reported,file_delete_mark_reported,file_disposition_attempt')
    Assert-Test ($events[5].result -eq 'failure' -and $events[6].destinationPath -eq 'C:\Synthetic\a,b.dll' -and !$events[7].destinationPath -and $events[9].result -eq 'pending')
    $attribution = Update-SamCorrelation (New-SamCorrelation) $events[0] @($testTarget)
    Assert-Test ($attribution.confidence -eq 'UNKNOWN' -and !$attribution.tags.Count -and (ConvertTo-Json -InputObject $events -Depth 8) -notmatch 'SENTINELA_DETAIL|Offset:|Length:')
}

Invoke-Case 'CSV rejeita UNC, traversal, estrutura malformada e limites' {
    $date = [DateOnly]::new(2025,1,1)
    $bad = Join-Path $testRoot 'invalid.csv'
    $header = (Get-Content -LiteralPath $procmonFixture -TotalCount 1)
    [IO.File]::WriteAllText($bad, $header + [Environment]::NewLine + '"unterminated')
    Assert-Throws { Read-SamProcmonCsv $bad $repoRoot $date 0 $session }
    Assert-Throws { Read-SamProcmonCsv '\\synthetic.invalid\share\file.csv' $repoRoot $date 0 $session }
    Assert-Throws { Read-SamProcmonCsv '..\synthetic.csv' $repoRoot $date 0 $session }
    Assert-Throws { Read-SamProcmonCsv $procmonFixture $repoRoot $date 0 $session -MaxBytes 128 }
    Assert-Throws { Read-SamProcmonCsv $procmonFixture $repoRoot $date 0 $session -MaxRows 2 }
    Assert-Throws { Read-SamProcmonCsv $procmonFixture $repoRoot $date 0 $session -MaxLineChars 128 }
}

Invoke-Case 'Regras padrão geram evidências e contagens para cada ID estável' {
    $rules = @(Read-SamRules $rulesPath)
    $state = New-SamDetection $rules
    $items = @(
        @('wfp_allowed','SAM-NET-001'), @('wfp_blocked','SAM-NET-002'), @('network_observed','SAM-NET-003'),
        @('dns_observed','SAM-NET-004'), @('dns_query_completed','SAM-NET-005',@{},'OfflineCritical'),
        @('offline_health','SAM-OPS-001'), @('audit_policy_changed','SAM-OPS-002'), @('monitor_health','SAM-OPS-003'),
        @('audited_object_access','SAM-ACC-001',@{ source='Security'; object='C:\Synthetic\TokenBroker\token.dat'; objectType='File'; accessMask=2 }),
        @('process_access','SAM-ACC-002',@{ targetImage='C:\Windows\System32\lsass.exe' }),
        @('raw_disk_access','SAM-ACC-003'), @('remote_thread','SAM-EXE-001'), @('process_tampering_reported','SAM-EXE-002'),
        @('driver_load','SAM-EXE-003'), @('process_start','SAM-EXE-004',@{ image='C:\Synthetic\pwsh.exe' }),
        @('powershell_log_metadata','SAM-EXE-005'), @('process_start','SAM-EXE-006',@{},'Global','relation'),
        @('registry_value_modified','SAM-PER-001',@{ registry='HKLM\Software\Microsoft\Windows\CurrentVersion\Run' }),
        @('created_or_overwritten','SAM-FIL-001',@{ file='C:\Synthetic\Start Menu\Programs\Startup\demo.dat' }),
        @('created_or_overwritten','SAM-FIL-002',@{ file='C:\Synthetic\Downloads\demo.dll' }),
        @('created_or_overwritten','SAM-FIL-003',@{ file='C:\Synthetic\Cache\app.log' })
    )
    $number = 0
    foreach ($item in $items) {
        $number++
        $operation,$id,$metadata,$mode,$link = $item
        if (!$metadata) { $metadata = @{} }
        if (!$mode) { $mode = 'Global' }
        $event = New-Phase2Event $operation $number $metadata
        $attr = [pscustomobject]@{ confidence='HIGH'; tags=@('synthetic'); ancestry=@('parent'); outOfOrder=$false; basis='synthetic'; continuity=$true; relation=$null }
        if ($link) { $attr.relation = @{ confidence='MEDIUM'; path='C:\Synthetic\sample.exe' } }
        $file = ConvertTo-SamFileActivity $event $attr $true
        $alerts = @(Get-SamAlerts $state $event $file $attr $mode ($number * 61) $true)
        $expected = @($alerts | Where-Object ruleId -eq $id)
        Assert-Test ($expected.Count -eq 1 -and $expected[0].evidence.recordId -eq $number)
        if ($expected[0].severity -eq 'CRITICAL') { Assert-Test ($expected[0].isolationWarning -match 'isolamento físico') }
    }
    $burstState = New-SamDetection $rules
    foreach ($index in 1..8) {
        $event = New-Phase2Event created_or_overwritten $index @{ file='C:\Synthetic\plain.txt' }
        $alerts = @(Get-SamAlerts $burstState $event (ConvertTo-SamFileActivity $event $attr) $attr Global $index $true)
        if ($index -lt 8) { Assert-Test (!$alerts.Count) }
    }
    Assert-Test ($alerts[0].ruleId -eq 'SAM-FIL-004' -and $burstState.counts['SAM-FIL-004'] -eq 1)

    $defenderXml = $security.Replace('Microsoft-Windows-Security-Auditing', $profiles.Defender.Provider).
        Replace('<Channel>Security</Channel>', "<Channel>$($profiles.Defender.Channel)</Channel>")
    foreach ($mode in @('Global','OfflineCritical')) {
        $state = New-SamDetection $rules
        foreach ($eventId in @(1116,1117)) {
            $event = Convert-SamEvent ($defenderXml.Replace('<EventID>4688</EventID>', "<EventID>$eventId</EventID>")) Defender $profiles.Defender $session 0
            $attr = Update-SamCorrelation (New-SamCorrelation) $event
            $alerts = @(Get-SamAlerts $state $event $null $attr $mode 0 $true)
            Assert-Test ($alerts.Count -eq 1)
            $alert = $alerts[0]
            Assert-Test ($alert.action -eq 'alert' -and $alert.confidence -eq 'HIGH' -and $alert.attributionConfidence -eq 'UNKNOWN')
            Assert-Test ($null -eq $alert.evidence.pid -and $null -eq $alert.evidence.processGuid)
            Assert-Test ((ConvertTo-Json $alert -Depth 8 -Compress) -notmatch 'SENTINELA_PRIVADA')
            if ($eventId -eq 1116) {
                Assert-Test ($alert.ruleId -eq 'SAM-DEF-001' -and $alert.severity -eq 'CRITICAL' -and $alert.isolationWarning -match 'isolamento físico')
                Assert-Test ($alert.reason -match 'confirmação de infecção.*indeterminadas')
            } else {
                Assert-Test ($alert.ruleId -eq 'SAM-DEF-002' -and $alert.severity -eq 'INFO' -and !$alert.isolationWarning)
                Assert-Test ($alert.reason -match 'resultado da ação permanece indeterminado' -and $alert.reason -notmatch 'removeu|removida|remediação|sucesso')
            }
        }
    }
    foreach ($mode in @('Global','Hybrid','OfflineCritical')) {
        $state = New-SamDetection $rules
        $event = New-Phase2Event audited_object_access 1 @{ source='Security'; eventId=4663; object='C:\Synthetic\TokenBroker\token.dat'; objectType='File'; accessMask=2 }
        $attr = Update-SamCorrelation (New-SamCorrelation) $event
        $file = ConvertTo-SamFileActivity $event $attr $true
        $alerts = @(Get-SamAlerts $state $event $file $attr $mode 0 $true)
        Assert-Test ($alerts.Count -eq 1 -and $alerts[0].action -eq 'alert')
        if ($mode -eq 'OfflineCritical') {
            Assert-Test ($alerts[0].ruleId -eq 'SAM-ACC-004' -and $alerts[0].severity -eq 'CRITICAL' -and $alerts[0].isolationWarning)
            Assert-Test ($state.counts['SAM-ACC-001'] -eq 0)
        } else {
            Assert-Test ($alerts[0].ruleId -eq 'SAM-ACC-001' -and $alerts[0].severity -eq 'MEDIUM')
        }
        Assert-Test (@(Get-SamAlerts $state $event $file $attr $mode 1 $true).Count -eq 0)
        Assert-Test ($state.matched -eq 2 -and $state.throttled -eq 1)
        $event.accessMask = 8
        $file = ConvertTo-SamFileActivity $event $attr $true
        Assert-Test (@(Get-SamAlerts $state $event $file $attr $mode 21 $true).Count -eq 0 -and $state.matched -eq 2)
    }
}

Invoke-Case 'SAM-PER-001 exclui somente as subárvores de atividade BAM e DAM' {
    $state = New-SamDetection @(Read-SamRules $rulesPath)
    $paths = @(
        'HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-1-2-3-1001\Device\HarddiskVolume3\Lab\sample.exe'
        'HKLM\SYSTEM\ControlSet002\Services\DAM\State\UserSettings'
        '\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\bam\UserSettings\S-1-5-21-1-2-3-1001'
        '\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\dam\UserSettings\S-1-5-21-1-2-3-1001'
    )
    foreach ($operation in @('registry_activity','registry_value_modified')) {
        foreach ($path in $paths) {
            $event = New-Phase2Event $operation 1 @{ registry=$path }
            $attr = Update-SamCorrelation (New-SamCorrelation) $event
            Assert-Test (@(Get-SamAlerts $state $event $null $attr Global 0 $true).Count -eq 0)
        }
    }
    Assert-Test ($state.counts['SAM-PER-001'] -eq 0)
}

Invoke-Case 'SAM-PER-001 mantém alertas de configuração e demais indicadores de persistência' {
    $rules = @(Read-SamRules $rulesPath)
    $services = 'HKLM\SYSTEM\CurrentControlSet\Services'
    $currentVersion = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'
    $cases = @(
        ,@('registry_activity', "$services\bam")
        ,@('registry_activity', "$services\bam\State")
        ,@('registry_activity', "$services\bam\ImagePath")
        ,@('registry_activity', "$services\dam\Start")
        ,@('registry_activity', "$services\bam\Parameters")
        ,@('registry_value_modified', '\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\dam\Parameters\ServiceDll')
        ,@('registry_activity', "$services\bam\State\UserSettingsExtra\Entry")
        ,@('registry_activity', "$services\Other\State\UserSettings\Entry")
        ,@('registry_activity', 'HKLM\SOFTWARE\CurrentControlSet\Services\bam\State\UserSettings\Entry')
        ,@('registry_activity', 'HKLM\SOFTWARE\HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\Entry')
        ,@('registry_activity', 'HKLM\SYSTEM\ControlSet01\Services\dam\State\UserSettings\Entry')
        ,@('registry_activity', "$currentVersion\Run\Entry")
        ,@('registry_value_modified', "$currentVersion\RunOnce\Entry")
        ,@('registry_activity', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sample.exe\Debugger')
        ,@('registry_activity', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Sample')
        ,@('service_installed', "$services\bam\State\UserSettings")
        ,@('task_created', $null)
        ,@('task_updated', $null)
        ,@('wmi_subscription', $null)
    )
    Assert-Test ($cases.Count -eq 19 -and @($cases | Where-Object { $_ -isnot [array] -or $_.Count -ne 2 }).Count -eq 0)
    foreach ($case in $cases) {
        $operation,$path = $case
        $event = New-Phase2Event $operation 1 @{ registry=$path }
        $attr = Update-SamCorrelation (New-SamCorrelation) $event
        $alerts = @(Get-SamAlerts (New-SamDetection $rules) $event $null $attr Global 0 $true)
        Assert-Test ($alerts.Count -eq 1 -and $alerts[0].ruleId -eq 'SAM-PER-001' -and $alerts[0].severity -eq 'HIGH')
    }
}

Invoke-Case 'Targeted grava o evento BAM original e alerta para a configuração de serviço' {
    $config = New-TestConfig 'bam-retention'
    $config.mode = 'Targeted'
    $config.targets = @($testTarget)
    $config.sources = @('Sysmon')
    $bamPath = 'HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-1-2-3-1001\Device\HarddiskVolume3\Lab\sample.exe'
    $servicePath = 'HKLM\System\CurrentControlSet\Services\bam\ImagePath'
    $index = 0
    $records = @(foreach ($path in @($bamPath,$servicePath)) {
        $index++
        $xml = $fileXml.Replace('<EventID>11</EventID>', '<EventID>13</EventID>').
            Replace('<EventRecordID>2</EventRecordID>', "<EventRecordID>$index</EventRecordID>").
            Replace('01:02:04.0000000Z', "01:02:0$index.0000000Z")
        $eventData = '<EventData><Data Name="TargetObject">{0}</Data></EventData>' -f $path
        $xml = $xml -replace '(?s)<EventData>.*</EventData>', $eventData
        [pscustomobject]@{ Xml=$xml; Header=(Get-SamEventHeader (Read-SamEventXml $xml)) }
    })
    $state = @{ items=@(); fail=$false; polls=0 }
    $adapter = New-TestAdapter $state
    $bounds = $adapter.Bounds
    $adapter.Bounds = {
        param($source)
        if (++$state.polls -ge 2) { $state.items = $records }
        & $bounds $source
    }.GetNewClosure()
    $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 2
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $events = @(Get-Content -LiteralPath (Join-Path $folder 'events.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
    $alerts = @(Get-Content -LiteralPath (Join-Path $folder 'alerts.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
    $original = @($events | Where-Object recordId -eq 1)
    $persistence = @($alerts | Where-Object ruleId -eq 'SAM-PER-001')
    Assert-Test ($code -eq 0 -and $events.Count -eq 2 -and $original.Count -eq 1 -and $original[0].synthetic)
    Assert-Test ($original[0].operation -eq 'registry_activity' -and $original[0].registry -ceq $bamPath -and
        $original[0].scope -eq 'global' -and $original[0].retentionBasis -eq 'global_rule')
    Assert-Test ($persistence.Count -eq 1 -and $persistence[0].evidence.recordId -eq 2)
}

Invoke-Case 'Dedup e rate limit retêm contagem e extensões ambíguas não são prova' {
    $state = New-SamDetection @(Read-SamRules $rulesPath)
    $attr = [pscustomobject]@{ confidence='UNKNOWN'; tags=@(); ancestry=@(); outOfOrder=$false; basis='synthetic'; continuity=$true; relation=$null }
    $event = New-Phase2Event wfp_allowed 1
    $null = Get-SamAlerts $state $event $null $attr Global 1 $true
    $null = Get-SamAlerts $state $event $null $attr Global 2 $true
    foreach ($index in 3..23) {
        $event = New-Phase2Event wfp_allowed $index @{ processGuid=[guid]::NewGuid().ToString('D') }
        $null = Get-SamAlerts $state $event $null $attr Global $index $true
    }
    Assert-Test ($state.counts['SAM-NET-001'] -eq 23 -and $state.emitted -eq 20 -and $state.throttled -eq 3)
    $legit = New-Phase2Event created_or_overwritten 24 @{ file='C:\Synthetic\Cache\legit.log' }
    $notExe = New-Phase2Event created_or_overwritten 25 @{ file='C:\Synthetic\Downloads\archive.exe.txt' }
    Assert-Test ((Get-SamAlerts $state $legit (ConvertTo-SamFileActivity $legit $attr) $attr Global 60 $true).severity -eq 'INFO')
    Assert-Test (@(Get-SamAlerts $state $notExe (ConvertTo-SamFileActivity $notExe $attr) $attr Global 60 $true).Count -eq 0)
}

Invoke-Case 'Contenção fake trata Global, dry run, alvo, proteção, corrida PID, falha e limite' {
    $config = @{ mode='Global'; targets=@($testTarget) }
    $probe = @{ calls=0; result='identity_mismatch' }
    $fake = @{ Execute={ param($plan) $probe.calls++; if ($probe.result -eq 'throw') { throw 'synthetic' }; $probe.result }.GetNewClosure() }
    $event = New-Phase2Event remote_thread 3
    $attr = [pscustomobject]@{ confidence='HIGH'; continuity=$true; outOfOrder=$false; tags=@('synthetic'); startUtc='2025-01-01T00:00:01.0000000Z' }
    $alert = @{ action='termination_review'; confidence='HIGH'; ruleId='SAM-EXE-001' }
    Assert-Throws { New-SamContainment $false $true 'synthetic' $config $fake }
    $global = New-SamContainment $false $false '' $config $fake
    $sim = New-SamContainment $true $false '' $config $fake
    $globalPlan = New-SamContainmentPlan $global $alert $event $attr $true
    $simPlan = New-SamContainmentPlan $sim $alert $event $attr $true
    $null = Invoke-SamContainmentPlan $global $globalPlan
    $null = Invoke-SamContainmentPlan $sim $simPlan
    Assert-Test ($globalPlan.decision -eq 'manual_review' -and $simPlan.decision -eq 'simulated' -and !$probe.calls)
    $config.mode = 'Hybrid'
    Assert-Throws { New-SamContainment $false $true 'other' $config $fake }
    $armed = New-SamContainment $false $true 'synthetic' $config $fake -Limit 3
    Assert-Test ((New-SamContainmentPlan $armed $alert $event $attr $false).reason -eq 'monitor_state_uncertain')
    $descendant = New-Phase2Event remote_thread 4 @{ image='C:\Synthetic\other.exe' }
    Assert-Test ((New-SamContainmentPlan $armed $alert $descendant $attr $true).reason -eq 'actor_not_individually_authorized')
    $protected = New-Phase2Event remote_thread 5 @{ pid=$PID }
    Assert-Test ((New-SamContainmentPlan $armed $alert $protected $attr $true).reason -eq 'actor_protected')
    foreach ($result in @('identity_mismatch','throw','terminated')) {
        $probe.result = $result
        $plan = New-SamContainmentPlan $armed $alert $event $attr $true
        $actual = Invoke-SamContainmentPlan $armed $plan
        if ($result -eq 'throw') { $result = 'adapter_failure' }
        Assert-Test ($actual.result -eq $result -and $plan.result -eq 'planned')
    }
    Assert-Test ($probe.calls -eq 3 -and $armed.failed -eq 2 -and $armed.succeeded -eq 1 -and
        (New-SamContainmentPlan $armed $alert $event $attr $true).reason -eq 'session_limit')
}

Invoke-Case 'Painel identifica qualidade, filtro, falha e mantém paths opcionais' {
    $config = New-TestConfig 'panel'
    $storage = New-SamStorage $config ([guid]::NewGuid())
    try {
        $state = New-SamDetection @(Read-SamRules $rulesPath)
        $fileSummary = New-SamFileSummary 'synthetic'
        $containment = New-SamContainment $true $false '' $config $null
        $rows = @(@{ source='Sysmon'; channelStatus='UNKNOWN'; status='DEGRADED'; backlog=$true; errors=1; gaps=1; resets=0 })
        $lines = @(Get-SamDashboardLines Global $true ([TimeSpan]::Zero) $rows 4 $storage (New-TestHealth) TESTE $fileSummary $state $containment 'Mantenha o isolamento físico.' 'C:\Synthetic\private.txt' $false) -join ' '
        Assert-Test ($lines -match 'SIMULADA|DEMO' -and $lines -match 'DEGRADED' -and $lines -match 'isolamento físico' -and $lines -match 'Filtro synthetic' -and $lines -notmatch 'private.txt')
    } finally { Close-SamStorage $storage }
}

Invoke-Case 'Integração CSV grava trilha, alerta, resumo e preserva entrada privada' {
    $config = New-TestConfig 'file-import'
    $options = @{ Procmon=@{ Path=$procmonFixture; Root=$repoRoot; Date=[DateOnly]::new(2025,1,1); Offset=0 } }
    $code = Invoke-SamMonitor $config $null $null $true $true $false 0 $options
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $files = @(Get-Content -LiteralPath (Join-Path $folder 'file-activity.jsonl'))
    Assert-Test ($code -eq 0 -and $summary.procmon -eq 'IMPORTED_WITH_LIMITS' -and $summary.fileActivity.observed -eq 10 -and $files.Count -eq 10)
    Assert-Test ($summary.containment.state -eq 'SIMULADA' -and $summary.fileActivity.unattributed -eq 10 -and ($files -join '') -notmatch 'SENTINELA|Offset:')
    Assert-Test (Test-Path -LiteralPath (Join-Path $folder 'alerts.jsonl'))
}

Invoke-Case 'Integração sintética mantém arquivo global, tags e execução posterior no diário' {
    $config = New-TestConfig 'file-source'
    $config.mode = 'Hybrid'
    $config.targets = @($testTarget)
    $config.sources = @('Sysmon')
    $generated = @(
        $sysmon.Replace('01:02:03.1234567Z','01:02:02.1234567Z'),
        $sysmon.Replace('<EventRecordID>1</EventRecordID>', '<EventRecordID>2</EventRecordID>'),
        $fileXml.Replace('<EventRecordID>2</EventRecordID>', '<EventRecordID>3</EventRecordID>'),
        $sysmon.Replace('<EventRecordID>1</EventRecordID>', '<EventRecordID>4</EventRecordID>').
            Replace('01:02:03.1234567Z','01:02:05.1234567Z').Replace($testGuid, $secondGuid).
            Replace('C:\Synthetic\sample.exe','C:\Synthetic\Temp\artifact.dll')
    )
    $records = @($generated | ForEach-Object { [pscustomobject]@{ Xml=$_; Header=(Get-SamEventHeader (Read-SamEventXml $_)) } })
    $state = @{ items=@($records[0]); fail=$false; health=(Get-SamDemoHealth $profiles $config.sources); calls=0 }
    $healthProvider = {
        param($profiles, $names)
        $state.calls++
        if ($state.calls -gt 1) { $state.items = $records }
        $state.health
    }.GetNewClosure()
    $code = Invoke-SamMonitor $config (New-TestAdapter $state) $healthProvider $true $true $false 2 @{ FileTargetTag='synthetic' }
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $files = @(Get-Content -LiteralPath (Join-Path $folder 'file-activity.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
    Assert-Test ($code -eq 0 -and $summary.totalEvents -eq 3 -and $summary.fileActivity.filterMatches -eq 1 -and $files.Count -eq 2)
    Assert-Test ($files[0].targetTags -contains 'synthetic' -and $files[1].operation -eq 'artifact_execution_correlated' -and $files[1].relation.fileRecordId -eq 3)
}

Invoke-Case 'Perda de fonte extrapola saúde, registra aviso crítico e invalida correlação' {
    $config = New-TestConfig 'source-loss'
    $config.sources = @('Sysmon')
    $state = @{ items=@(); fail=$false; health=(New-TestHealth); calls=0 }
    $healthProvider = {
        param($profiles, $names)
        $state.calls++
        if ($state.calls -gt 1) {
            $state.health.channels.Sysmon = 'INACCESSIBLE'
            $state.health.firewall.Private = 'DISABLED'
        }
        $state.health
    }.GetNewClosure()
    $code = Invoke-SamMonitor $config (New-TestAdapter $state) $healthProvider $false $true $false 2
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $alerts = @(Get-Content -LiteralPath (Join-Path $folder 'alerts.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
    Assert-Test ($code -eq 21 -and $summary.coverage -eq 'COMPROMISED' -and 'Sysmon' -in $summary.compromisedSources -and
        !$summary.correlation.continuity -and !$summary.containment.attempted)
    Assert-Test (@($alerts | Where-Object { $_.ruleId -eq 'SAM-OPS-003' -and $_.severity -eq 'CRITICAL' -and $_.evidence.code -eq 'source_Sysmon' }).Count -eq 1)
    $firewallAlerts = @($alerts | Where-Object { $_.evidence.code -eq 'firewall_profile_unhealthy:Private' })
    Assert-Test ($firewallAlerts.Count -eq 1 -and $firewallAlerts[0].ruleId -eq 'SAM-OPS-003' -and $firewallAlerts[0].severity -eq 'CRITICAL')
    Assert-Test ($firewallAlerts[0].attributionConfidence -eq 'UNKNOWN' -and $summary.isolationWarning)
}

Invoke-Case 'Cota compartilhada recusa lote sem gravar metade e preserva segmentos' {
    $config = New-TestConfig 'quota-file'
    $config.maxSessionBytes = 32768
    $config.maxFileBytes = 1024
    $storage = New-SamStorage $config ([guid]::NewGuid())
    try {
        $row = @{ payload=('x' * 770) }
        foreach ($index in 1..20) { Write-SamLine $storage alerts $row }
        $before = $storage.Bytes
        Assert-Throws { Write-SamRecords $storage ([ordered]@{ 'file-activity'=$row; events=$row }) }
        Assert-Test ($storage.Bytes -eq $before -and $null -eq $storage.Tracks['file-activity'].Stream)
    } finally { Close-SamStorage $storage }
    Assert-Test (@(Get-ChildItem -LiteralPath $storage.Folder -Filter 'alerts*.jsonl').Count -eq 20)
}
