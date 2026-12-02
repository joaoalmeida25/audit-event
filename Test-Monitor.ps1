#Requires -Version 7.4
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { Write-Host 'Os testes requerem Windows.'; exit 1 }
foreach ($module in @('Configuration','Telemetry','Health','Storage','Dashboard','Monitor','Correlation','Detection','Containment','FileTracking')) {
    Import-Module (Join-Path $PSScriptRoot "modules/$module.psm1")
}

$testRoot = Join-Path $PSScriptRoot ("runtime/test-" + [guid]::NewGuid().ToString('D'))
Assert-SamDirectoryPath $testRoot
$null = [IO.Directory]::CreateDirectory($testRoot)
$fixtures = Join-Path $PSScriptRoot 'tests/fixtures'
$profiles = Get-SamSources
$session = [guid]::NewGuid().ToString('D')
$security = Get-Content -LiteralPath (Join-Path $fixtures 'Security.xml') -Raw -Encoding UTF8
$sysmon = Get-Content -LiteralPath (Join-Path $fixtures 'Sysmon.xml') -Raw -Encoding UTF8
$counts = @{ passed=0; failed=0 }

function Assert-Test {
    param([bool]$Condition)
    if (!$Condition) { throw 'Condição do teste não atendida.' }
}

function Assert-Throws {
    param([scriptblock]$Body)
    try { $null = & $Body } catch { return }
    throw 'A operação deveria falhar.'
}

function Invoke-Case {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $counts.passed++
        Write-Host "OK | $Name"
    } catch {
        $counts.failed++
        Write-Host ('FALHA | {0} | linha {1} | {2}' -f $Name,$_.InvocationInfo.ScriptLineNumber,$_.Exception.GetType().Name)
    }
}

function New-TestConfig {
    param([string]$Name)
    $config = Get-SamConfig $PSScriptRoot -OutputPath (Join-Path $testRoot $Name)
    $config.reserveDiskBytes = 0
    $config.pollMilliseconds = 250
    $config.healthSeconds = 1
    $config
}

function New-TestRecord {
    param([long]$Id, [int]$EventId = 4688, [string]$Year = '2025')
    $xml = $security.Replace('<EventRecordID>1</EventRecordID>', "<EventRecordID>$Id</EventRecordID>").
        Replace('<EventID>4688</EventID>', "<EventID>$EventId</EventID>").Replace('2025-01-01', "$Year-01-01")
    [pscustomobject]@{ Xml=$xml; Header=(Get-SamEventHeader (Read-SamEventXml $xml)) }
}

function New-TestAdapter {
    param($State)
    @{
        Bounds = {
            param($source)
            if ($State.fail) { throw 'Falha de acesso sintética.' }
            if (!$State.items.Count) { return [pscustomobject]@{ Oldest=$null; Newest=$null } }
            [pscustomobject]@{ Oldest=$State.items[0].Header; Newest=$State.items[-1].Header }
        }.GetNewClosure()
        Anchor = {
            param($source, $id)
            foreach ($item in $State.items) {
                if ($item.Header.recordId -eq $id) { $item.Header; break }
            }
        }.GetNewClosure()
        Read = {
            param($source, $after, $through, $limit)
            $selected = 0
            foreach ($item in $State.items) {
                if ($selected -ge $limit) { break }
                if ($item.Header.recordId -gt $after -and $item.Header.recordId -le $through -and $item.Header.eventId -in $source.Ids) {
                    $item.Xml
                    $selected++
                }
            }
        }.GetNewClosure()
    }
}

function New-TestHealth {
    [pscustomobject]@{
        channels=[ordered]@{ Security='AVAILABLE'; Sysmon='AVAILABLE'; System='AVAILABLE'; Defender='AVAILABLE' }
        sysmonService='RUNNING'; defenderRealtime='ENABLED'
        firewall=[ordered]@{ Domain='ENABLED'; Private='ENABLED'; Public='ENABLED' }
        network=[pscustomobject]@{ status='NO_ACTIVE_LINK_OR_ROUTE'; activeAdapters=0; ipv4Routes=0; ipv6Routes=0 }
    }
}

$healthModule = Get-Module -Name Health
$auditGuid = [guid]'0cce922b-69ae-11d9-bed3-505054503030'
$auditHeaderEn = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
$auditHeaderPt = 'Nome do computador,Destino da Política,Subcategoria,GUID de Subcategoria,Configuração de Inclusão,Configuração de Exclusão'
$auditHeaderPtReal = 'Nome do Computador,Destino da Política,Subcategoria,GUID de Subcategoria,Configuração de Inclusão,Configuração de Exclusão'

Invoke-Case 'Auditpol mapeia inclusões sintéticas em PT-BR e EN-US' {
    $cases = @(
        @{ Header=$auditHeaderPt; Target='Sistema'; Values=@{
            'Sem Auditoria'='NONE'; 'Êxito'='SUCCESS'; 'Falha'='FAILURE'; 'Êxito e Falha'='SUCCESS_AND_FAILURE'
            'Sucesso'='SUCCESS'; 'Sucesso e Falha'='SUCCESS_AND_FAILURE'
        } }
        @{ Header=$auditHeaderPtReal; Target='Sistema'; Values=@{ 'Êxito'='SUCCESS' } }
        @{ Header=$auditHeaderEn; Target='System'; Values=@{
            'No Auditing'='NONE'; 'Success'='SUCCESS'; 'Failure'='FAILURE'; 'Success and Failure'='SUCCESS_AND_FAILURE'
        } }
    )
    foreach ($case in $cases) {
        foreach ($setting in $case.Values.Keys) {
            $row = 'HOST-SINTETICO,{0},Subcategoria sintética,{1:B},{2},' -f $case.Target,$auditGuid,$setting
            $status = & $healthModule { param($csv, $guid) ConvertFrom-SamAuditPolicyCsv $csv $guid } (
                @($case.Header, $row) -join "`r`n"
            ) $auditGuid
            Assert-Test ($status -ceq $case.Values[$setting])
        }
    }
}
Invoke-Case 'Auditpol lê vírgulas e aspas no nome e seleciona pelo campo GUID' {
    $otherGuid = [guid]'0cce922c-69ae-11d9-bed3-505054503030'
    $otherRow = 'HOST-SINTETICO,System,"Referência a {0:B}",{1:B},Failure,' -f $auditGuid,$otherGuid
    $targetRow = 'HOST-SINTETICO,System,"Criação, com ""aspas""","{0}",Success,""' -f $auditGuid.ToString('D').ToUpperInvariant()
    $status = & $healthModule { param($csv, $guid) ConvertFrom-SamAuditPolicyCsv $csv $guid } (
        @($auditHeaderEn, $otherRow, $targetRow) -join "`n"
    ) $auditGuid
    Assert-Test ($status -ceq 'SUCCESS')
    $status = & $healthModule { param($csv, $guid) ConvertFrom-SamAuditPolicyCsv $csv $guid } (
        @($auditHeaderEn, $otherRow) -join "`n"
    ) $auditGuid
    Assert-Test ($status -ceq 'UNKNOWN')
}
Invoke-Case 'Auditpol retorna UNKNOWN para inclusão ausente, desconhecida ou com exclusão' {
    foreach ($settings in @(',', 'Unknown,', '2,', 'Sucesso ou Falha,', ',Success', 'Success,Failure', 'No Auditing,No Auditing')) {
        $row = 'HOST-SINTETICO,System,Process Creation,{0:B},{1}' -f $auditGuid,$settings
        $status = & $healthModule { param($csv, $guid) ConvertFrom-SamAuditPolicyCsv $csv $guid } (
            @($auditHeaderEn, $row) -join "`n"
        ) $auditGuid
        Assert-Test ($status -ceq 'UNKNOWN')
    }
}
Invoke-Case 'Auditpol rejeita esquema divergente, CSV inconsistente e GUID duplicado' {
    $row = 'HOST-SINTETICO,System,Process Creation,{0:B},Success,' -f $auditGuid
    $malformedRow = 'HOST-SINTETICO,System,"Process Creation,{0:B},Success,' -f $auditGuid
    foreach ($lines in @(
        @($auditHeaderEn.Replace('Inclusion Setting,Exclusion Setting', 'Exclusion Setting,Inclusion Setting'), $row),
        @($auditHeaderPtReal.Replace('Política', 'Politica'), ('HOST-SINTETICO,Sistema,Subcategoria sintética,{0:B},Êxito,' -f $auditGuid)),
        @(($auditHeaderEn + ',Setting Value'), ($row + '1')),
        @($auditHeaderEn, $row.TrimEnd(',')),
        @($auditHeaderEn, $row, $malformedRow),
        @($auditHeaderEn, $row, $row)
    )) {
        $status = & $healthModule { param($csv, $guid) ConvertFrom-SamAuditPolicyCsv $csv $guid } ($lines -join "`n") $auditGuid
        Assert-Test ($status -ceq 'UNKNOWN')
    }
}

Invoke-Case 'Configuração padrão' {
    $config = Get-SamConfig $PSScriptRoot
    Assert-Test ($config.mode -ceq 'Global' -and $config.sources.Count -eq 6 -and $config.maxSessionBytes -eq 100MB)
}
Invoke-Case 'Configuração inválida, duplicada e caminho UNC' {
    $template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config/default.json') -Raw -Encoding UTF8
    $path = Join-Path $testRoot 'invalid.local.json'
    foreach ($json in @(
        $template.Replace('"batchSize": 128','"batchSize": "128"'),
        $template.Replace('"batchSize": 128','"batchSize": 0'),
        $template.Replace('"batchSize": 128','"batchSize": 128, "batchSize": 129'),
        $template.Replace('"DNS"','"Unsupported"'),
        $template.Replace('"targets": []','"targets": [{"tag":"synthetic","type":"PID","value":0}]')
    )) {
        [IO.File]::WriteAllText($path, $json)
        Assert-Throws { Get-SamConfig $PSScriptRoot -ConfigPath $path }
    }
    Assert-Throws { Get-SamConfig $PSScriptRoot -OutputPath '\\synthetic.invalid\share' }
    Assert-Throws { Get-SamConfig $PSScriptRoot -Mode Hybrid }
    Assert-Throws { Get-SamConfig $PSScriptRoot -OutputPath '..\synthetic' }
}
Invoke-Case 'EventData invariante em PT e EN, PID hexadecimal e horário UTC' {
    $pt = Convert-SamEvent $security Security $profiles.Security $session 0
    $enXml = $security.Replace('pt-BR','en-US').Replace('Processo criado','Process created')
    $en = Convert-SamEvent $enXml Security $profiles.Security $session 0
    $offsetXml = $security.Replace('01:02:03.123456700Z','04:02:03.123456700+03:00')
    $offset = Convert-SamEvent $offsetXml Security $profiles.Security $session 0
    Assert-Test ((ConvertTo-Json $pt -Compress) -ceq (ConvertTo-Json $en -Compress))
    Assert-Test ($pt.pid -eq 42 -and $pt.parentPid -eq 16 -and $pt.utc -ceq '2025-01-01T01:02:03.1234567Z' -and $offset.utc -ceq $pt.utc)
    Assert-Test ((ConvertTo-Json $pt) -notmatch 'SENTINELA|CommandLine|RenderingInfo|SubjectUserName|<Event')
}
Invoke-Case 'Sysmon GUID, PID decimal e tags Hybrid' {
    $targets = @(
        @{ type='PID'; value=42; tag='pid' }, @{ type='SHA256'; value=('a' * 64); tag='hash' },
        @{ type='Path'; value='C:\Synthetic\sample.exe'; tag='path' }, @{ type='PID'; value=10; tag='parent' }
    )
    $event = Convert-SamEvent $sysmon Sysmon $profiles.Sysmon $session 0 $targets
    Assert-Test ($event.processGuid -eq '11111111-2222-3333-4444-555555555555' -and $event.parentPid -eq 10)
    Assert-Test (($event.tags -join ',') -eq 'pid,hash,path')
    Assert-Test ((ConvertTo-Json $event) -notmatch 'SENTINELA|CommandLine|HOST-SINTETICO')
}
Invoke-Case 'PowerShell somente metadados permitidos' {
    $xml = Get-Content -LiteralPath (Join-Path $fixtures 'PowerShell.xml') -Raw -Encoding UTF8
    $target = @{ type='PID'; value=42; tag='test' }
    $event = Convert-SamEvent $xml PowerShell $profiles.PowerShell $session 0 @($target)
    Assert-Test ($event.operation -eq 'powershell_log_metadata' -and !(($event | ConvertTo-Json) -match 'SENTINELA|ScriptBlock|tags'))
}
Invoke-Case 'Rejeita DTD, XML malformado e perfil incompatível' {
    Assert-Throws { Convert-SamEvent '<Event>' Security $profiles.Security $session 0 }
    Assert-Throws { Convert-SamEvent ('<!DOCTYPE Event []>' + $security) Security $profiles.Security $session 0 }
    Assert-Throws { Convert-SamEvent $sysmon Security $profiles.Security $session 0 }
}
Invoke-Case 'WFP distingue permitido e bloqueado' {
    $xml = $security.Replace('<EventID>4688</EventID>', '<EventID>5156</EventID>').
        Replace('NewProcessId','ProcessID').Replace('NewProcessName','Application').
        Replace('</EventData>', '<Data Name="DestAddress">192.0.2.1</Data><Data Name="DestPort">443</Data></EventData>')
    $allowed = Convert-SamEvent $xml Security $profiles.Security $session 0
    $blocked = Convert-SamEvent ($xml.Replace('5156','5157')) Security $profiles.Security $session 0
    Assert-Test ($allowed.operation -eq 'wfp_allowed' -and $blocked.operation -eq 'wfp_blocked' -and $blocked.destinationPort -eq 443)
}
Invoke-Case 'WFP normaliza ProcessId e ProcessID nos eventos 5156 e 5157' {
    foreach ($field in 'ProcessId','ProcessID') {
        foreach ($id in 5156,5157) {
            $xml = $security.Replace('<EventID>4688</EventID>', "<EventID>$id</EventID>").
                Replace('<Data Name="ProcessId">','<Data Name="ParentProcessId">').
                Replace('NewProcessId',$field).Replace('NewProcessName','Application').
                Replace('</EventData>', '<Data Name="DestAddress">127.0.0.1</Data><Data Name="DestPort">443</Data></EventData>')
            $e = Convert-SamEvent $xml Security $profiles.Security $session 0
            $start = Convert-SamEvent $security Security $profiles.Security $session 0
            Assert-Test ($e.pid -eq $start.pid -and $e.pid -gt 0 -and $e.destinationIp -eq '127.0.0.1')
            Assert-Test ($e.operation -eq $(if($id -eq 5156){'wfp_allowed'}else{'wfp_blocked'}))
        }
    }
}

Invoke-Case 'Cursor inicia na cauda e drena backlog oldest-first' {
    $state = @{ items=@((New-TestRecord 1)); fail=$false }
    $adapter = New-TestAdapter $state
    $cursor = New-SamCursor
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 1 $session).Count -eq 0)
    $state.items += @((New-TestRecord 2 999), (New-TestRecord 3), (New-TestRecord 4), (New-TestRecord 5 999))
    $first = @(Read-SamBatch $adapter $profiles.Security Security $cursor 1 $session)
    Assert-Test ($first.Count -eq 1 -and $first[0].recordId -eq 3 -and $cursor.Backlog -and $cursor.LastRecordId -eq 3)
    $next = @(Read-SamBatch $adapter $profiles.Security Security $cursor 1 $session)
    Assert-Test ($next.Count -eq 1 -and $next[0].recordId -eq 4 -and !$cursor.Backlog -and $cursor.LastRecordId -eq 5)
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 1 $session).Count -eq 0)
}
Invoke-Case 'Deduplicação dentro do lote e entre leituras' {
    $state = @{ items=@((New-TestRecord 1)); fail=$false }
    $adapter = New-TestAdapter $state
    $cursor = New-SamCursor
    $null = Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session
    $record = New-TestRecord 2
    $state.items += @($record,$record)
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session).Count -eq 1)
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session).Count -eq 0)
}
Invoke-Case 'Rollover e reset com IDs reutilizados' {
    $state = @{ items=@((New-TestRecord 1)); fail=$false }
    $adapter = New-TestAdapter $state
    $cursor = New-SamCursor
    $null = Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session
    $state.items = @((New-TestRecord 3),(New-TestRecord 4))
    $events = @(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session)
    Assert-Test ($events.Count -eq 2 -and $events[0].recordId -eq 3 -and $cursor.Gaps -eq 1 -and $cursor.Status -eq 'DEGRADED')
    $state.items = @((New-TestRecord 1 1102 '2026'),(New-TestRecord 4 4688 '2026'))
    $events = @(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session)
    Assert-Test ($events.Count -eq 2 -and $events[0].generation -eq 2 -and $cursor.Resets -eq 1 -and $cursor.ClearEvents -eq 1)
}
Invoke-Case 'Fonte indisponível e recuperação com lacuna inicial desconhecida' {
    $state = @{ items=@((New-TestRecord 1)); fail=$true }
    $adapter = New-TestAdapter $state
    $cursor = New-SamCursor
    $null = Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session
    Assert-Test (!$cursor.Initialized -and $cursor.Errors -eq 1 -and $cursor.Status -eq 'UNKNOWN')
    $state.fail = $false
    $null = Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session
    Assert-Test ($cursor.Initialized -and $cursor.Status -eq 'DEGRADED' -and $cursor.StartupUnknown)
}
Invoke-Case 'Lote inválido mantém a âncora para nova tentativa' {
    $state = @{ items=@((New-TestRecord 1)); fail=$false }
    $adapter = New-TestAdapter $state
    $cursor = New-SamCursor
    $null = Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session
    $bad = New-TestRecord 3
    $bad.Xml = '<Event>'
    $state.items += @((New-TestRecord 2), $bad)
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session).Count -eq 0)
    Assert-Test ($cursor.LastRecordId -eq 1 -and $cursor.Errors -eq 1 -and $cursor.Status -eq 'UNKNOWN')
    $state.items[-1] = New-TestRecord 3
    Assert-Test (@(Read-SamBatch $adapter $profiles.Security Security $cursor 4 $session).Count -eq 2)
}
Invoke-Case 'OfflineCritical exige evidência independente para descartar rotas residuais' {
    & $healthModule {
        $localRoute = [pscustomobject]@{ InterfaceIndex=8; AddressFamily='IPv4'; DestinationPrefix='192.0.2.0/24' }
        $ipv6Route = [pscustomobject]@{ InterfaceIndex=8; AddressFamily='IPv6'; DestinationPrefix='fe80::/64' }
        $adapter = [pscustomobject]@{ ifIndex=8; Status='Disconnected'; Name='Synthetic Ethernet' }
        $ip = [pscustomobject]@{ InterfaceIndex=8; AddressFamily='IPv4'; ConnectionState='Disconnected' }
        $residual = @(Get-SamResidualRoutes @($localRoute,$ipv6Route) @($adapter) @($ip))
        if ($residual.Count -ne 1 -or $residual[0] -ne $localRoute) { throw 'Rota residual ou família incorreta.' }
        foreach ($state in @('Connected','Unknown')) {
            $ip.ConnectionState = $state
            if (@(Get-SamResidualRoutes @($localRoute) @($adapter) @($ip)).Count) { throw 'Estado IP sem confirmação.' }
        }
        $ip.ConnectionState = 'Disconnected'
        if (@(Get-SamResidualRoutes @($localRoute) @() @($ip)).Count -or
            @(Get-SamResidualRoutes @($localRoute) @($adapter) @($ip,$ip)).Count) { throw 'Identidade de interface ambígua.' }
        $adapter.Name = 'Synthetic WAN Miniport'
        $adapter.Status = 'Up'
        if (@(Get-SamResidualRoutes @($localRoute) @($adapter) @($ip)).Count) { throw 'Link virtual ativo descartado.' }
        $adapter.Status = 'Unknown'
        if (@(Get-SamResidualRoutes @($localRoute) @($adapter) @($ip)).Count) { throw 'Estado do adaptador desconhecido.' }
    }
}
Invoke-Case 'OfflineCritical distinguishes internal NDISWAN plumbing from a usable or ambiguous interface' {
    & $healthModule {
        $a = [pscustomobject]@{
            Name='WAN synthetic'; ifIndex=24; Status='Up'; ComponentID='ms_ndiswanip'
            PnPDeviceID='SWD\MSRRAS\MS_NDISWANIP'; HardwareInterface=$false
            Virtual=$true; ConnectorPresent=$false; DriverName='\SystemRoot\System32\drivers\ndiswan.sys'; InterfaceGuid='{test-guid}'; InterfaceDescription='WAN Miniport (IP)'
        }
        if (!(Test-SamInternalWanMiniport $a @($a) @() @() @())) { throw 'Internal plumbing not recognized.' }
        if (Test-SamInternalWanMiniport $a @($a,$a) @() @() @()) { throw 'Duplicate adapter accepted.' }
        $ip = [pscustomobject]@{ InterfaceIndex=24; InterfaceAlias='WAN synthetic'; ConnectionState='Disconnected' }
        if (Test-SamInternalWanMiniport $a @($a) @($ip) @() @()) { throw 'IP-bound miniport excluded.' }
        $route = [pscustomobject]@{ InterfaceIndex=24; DestinationPrefix='192.0.2.0/24' }
        if (Test-SamInternalWanMiniport $a @($a) @() @($route) @()) { throw 'Routed miniport excluded.' }
        $dot = [pscustomobject]@{ Name='other name'; Id='{other-guid}'; Indexes=@(24); HasIP=$true; OperationalStatus='Up' }
        if (Test-SamInternalWanMiniport $a @($a) @() @() @($dot)) { throw 'IP-capable miniport excluded.' }
        $dot.Name=$a.Name; $dot.Id=$a.InterfaceGuid; $dot.Indexes=@(); $dot.HasIP=$false
        if (!(Test-SamInternalWanMiniport $a @($a) @() @() @($dot))) { throw 'Corroborated DotNet plumbing not recognized.' }
        $dot.HasIP=$true
        if (Test-SamInternalWanMiniport $a @($a) @() @() @($dot)) { throw 'IP support ignored.' }
        $filter=[pscustomobject]@{ Name='WAN synthetic-QoS Packet Scheduler-0000'; Description='WAN Miniport (IP)-QoS Packet Scheduler-0000'; Id='{filter-guid}'; HasIP=$false; Indexes=@() }
        $binding=[pscustomobject]@{ Name=$a.Name; ComponentID='ms_pacer'; Enabled=$true }
        if (!(Test-SamBoundNdisFilter $filter @($a) @($binding) @() @())) { throw 'Bound non-IP filter not recognized.' }
        if (Test-SamBoundNdisFilter $filter @($a) @() @() @()) { throw 'Unverified filter excluded.' }
        $filter.HasIP=$true
        if (Test-SamBoundNdisFilter $filter @($a) @($binding) @() @()) { throw 'IP-capable filter excluded.' }
        $filter.HasIP=$false
        if (Test-SamBoundNdisFilter $filter @() @($binding) @() @()) { throw 'Orphan filter excluded.' }
        $a.HardwareInterface=$true
        if (Test-SamInternalWanMiniport $a @($a) @() @() @()) { throw 'Physical adapter excluded.' }
        $a.HardwareInterface=$false
        $a.ComponentID='virtualbox'
        if (Test-SamInternalWanMiniport $a @($a) @() @() @()) { throw 'Other virtual adapter excluded.' }
        $a.ComponentID='ms_ndiswanip'
        $a.PnPDeviceID='unexpected'
        if (Test-SamInternalWanMiniport $a @($a) @() @() @()) { throw 'Conflicting hardware identity accepted.' }
    }
}

Invoke-Case 'OfflineCritical exige confirmação, rede conhecida e canais críticos' {
    $health = New-TestHealth
    Assert-Test (@(Get-SamOfflineBlockers $health @('Sysmon','Defender') $true $null).Count -eq 0)
    foreach ($profileName in @('Domain','Private','Public')) {
        foreach ($status in @('DISABLED','UNKNOWN')) {
            $health.firewall[$profileName] = $status
            $blockers = @(Get-SamOfflineBlockers $health @('Security') $true $null)
            Assert-Test ($blockers.Count -eq 1 -and $blockers[0] -eq "firewall_profile_unhealthy:$profileName")
        }
        $health.firewall[$profileName] = 'ENABLED'
    }
    Assert-Test (@(Get-SamOfflineBlockers $health @('Security') $false $null).Count -eq 1)
    $health.network.status = 'UNKNOWN'
    $health.channels.Security = 'DISABLED'
    Assert-Test (@(Get-SamOfflineBlockers $health @('Security') $true $null).Count -eq 2)
    $health.network.status = 'ACTIVE'
    Assert-Test (@(Get-SamOfflineBlockers $health @('Security') $false $null).Count -eq 3)
}
Invoke-Case 'OfflineCritical distingue cursor bloqueado de falha de leitura' {
    foreach ($startupBlocked in @($true,$false)) {
        $config = New-TestConfig "offline-startup-$startupBlocked"
        $config.mode = 'OfflineCritical'
        $config.sources = @('Security','Sysmon')
        $config.offlineCriticalSources = @('Security','Sysmon')
        $health = New-TestHealth
        if ($startupBlocked) { $health.network.status = 'ACTIVE' }
        $provider = { param($profiles, $names) $health }.GetNewClosure()
        $adapter = New-TestAdapter @{ items=@(); fail=$true }
        $code = Invoke-SamMonitor $config $adapter $provider $false $true $true 1
        $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
        $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
        $alerts = @(Get-Content -LiteralPath (Join-Path $folder 'alerts.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        $codes = @($alerts | ForEach-Object { $_.evidence.code })
        Assert-Test ($code -eq 20 -and 'source_Sysmon' -notin $codes)
        if ($startupBlocked) {
            Assert-Test ('network_active_or_unknown' -in $summary.blockers -and 'source_Security' -notin $codes)
        } else {
            Assert-Test ('cursor_unhealthy:Security' -in $summary.blockers -and 'source_Security' -in $codes)
            Assert-Test ('cursor_not_tested:Sysmon' -in $summary.blockers)
        }
    }
}
Invoke-Case 'OfflineCritical interrompe ao deteriorar e registra alerta' {
    $config = New-TestConfig 'offline'
    $config.mode = 'OfflineCritical'
    $config.sources = @('Security')
    $config.offlineCriticalSources = @('Security')
    $health = New-TestHealth
    $probe = @{ calls=0; health=$health }
    $healthProvider = {
        param($profiles, $names)
        $probe.calls++
        if ($probe.calls -gt 1) {
            $probe.health.network.status = 'ACTIVE'
            $probe.health.firewall.Public = 'UNKNOWN'
        }
        $probe.health
    }.GetNewClosure()
    $adapter = New-TestAdapter @{ items=@(); fail=$false }
    $code = Invoke-SamMonitor $config $adapter $healthProvider $false $true $true 3
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $journal = Get-Content -LiteralPath (Join-Path $folder 'health.jsonl') -Raw
    Assert-Test ($code -eq 20 -and $summary.blockers -contains 'network_active_or_unknown' -and $journal -match 'operational_alert')
    $alerts = @(Get-Content -LiteralPath (Join-Path $folder 'alerts.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
    $firewallAlerts = @($alerts | Where-Object { $_.evidence.code -eq 'firewall_profile_unhealthy:Public' })
    Assert-Test ($summary.blockers -contains 'firewall_profile_unhealthy:Public' -and $summary.isolationWarning)
    Assert-Test ($firewallAlerts.Count -eq 1 -and $firewallAlerts[0].ruleId -eq 'SAM-OPS-001' -and $firewallAlerts[0].severity -eq 'CRITICAL')
    Assert-Test ($firewallAlerts[0].attributionConfidence -eq 'UNKNOWN' -and $firewallAlerts[0].isolationWarning)
}
Invoke-Case 'Quota, rotação, flush e preservação de arquivos' {
    $config = New-TestConfig 'quota'
    $config.maxSessionBytes = 32768
    $config.maxFileBytes = 1024
    $storage = New-SamStorage $config ([guid]::NewGuid())
    $line = @{ note=('a' * 700) }
    try {
        for ($index = 0; $index -lt 23; $index++) { Write-SamLine $storage events $line }
        Assert-Throws { Write-SamLine $storage events $line }
        Assert-Throws { Write-SamLine $storage health @{ note=('a' * 1024) } }
    } finally { Close-SamStorage $storage }
    $files = @(Get-ChildItem -LiteralPath $storage.Folder -Filter '*.jsonl')
    Assert-Test ($files.Count -eq 23 -and @($files | Where-Object Length -gt 1024).Count -eq 0)
}
Invoke-Case 'Falha de gravação e saída operacional não zero' {
    $config = New-TestConfig 'write-error'
    $storage = New-SamStorage $config ([guid]::NewGuid())
    $null = [IO.Directory]::CreateDirectory((Join-Path $storage.Folder 'events.jsonl'))
    try { Assert-Throws { Write-SamLine $storage events @{ synthetic=$true } } }
    finally { Close-SamStorage $storage }
    $config.outputPath = Join-Path $testRoot 'blocked-output'
    [IO.File]::WriteAllText($config.outputPath, 'sentinela')
    $adapter = New-SamDemoAdapter $fixtures
    $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 1
    Assert-Test ($code -eq 30)
}
Invoke-Case 'Demo finita gera JSONL privado e resumo JSON/CSV' {
    $config = New-TestConfig 'demo'
    $config.writeCsv = $true
    $adapter = New-SamDemoAdapter $fixtures
    $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 2
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $events = @(Get-Content -LiteralPath (Join-Path $folder 'events.jsonl'))
    Assert-Test ($code -eq 0 -and $summary.synthetic -and $summary.totalEvents -eq 2 -and $events.Count -eq 2)
    Assert-Test ($summary.reason -eq 'duration_elapsed' -and $summary.hostHealth.network.status -eq 'SIMULATED')
    Assert-Test ((Test-Path -LiteralPath (Join-Path $folder 'summary.csv')) -and ($events -join '') -notmatch 'SENTINELA|<Event|CommandLine')
}

. (Join-Path $PSScriptRoot 'tests/Phase2.Tests.ps1')

Invoke-Case 'Targeted exige alvos e valida caminhos de diretório' {
    Assert-Throws { Get-SamConfig $PSScriptRoot -Mode Targeted }
    $config = New-TestConfig 'targeted-config'
    $config.mode = 'Targeted'
    $directory = Join-Path $testRoot 'Lab'
    $config.targets = @(
        @{ type='Path'; tag='one'; value=(Join-Path $directory 'one.exe') }
        @{ type='Path'; tag='two'; value=(Join-Path $directory 'two.exe') }
        @{ type='Directory'; tag='lab'; value=($directory.Replace('\','/') + '/') }
    )
    $path = Join-Path $testRoot 'targeted.local.json'
    [IO.File]::WriteAllText($path, (ConvertTo-Json $config -Depth 6))
    $parsed = Get-SamConfig $PSScriptRoot $path
    Assert-Test ($parsed.mode -eq 'Targeted' -and $parsed.targets.Count -eq 3 -and $parsed.targets[2].value -ceq $directory)
    $adapter = @{ Execute={ throw 'O adaptador não pode ser chamado.' } }
    Assert-Throws { New-SamContainment $false $true 'one' $parsed $adapter }
    foreach ($invalid in @('C:\','C:Lab','..\Lab','\\host\share\Lab','\\?\C:\Lab','C:\Lab*','C:\X\..\Lab','C:\Lab:ads','C:\Labs\con.txt','C:\LABS~1','C:\Lab.')) {
        $config.targets[2].value = $invalid
        [IO.File]::WriteAllText($path, (ConvertTo-Json $config -Depth 6))
        Assert-Throws { Get-SamConfig $PSScriptRoot $path }
    }
}

Invoke-Case 'Intercala fontes sem perder GUID e encerra fallback por PID no tempo do evento' {
    $state = New-SamCorrelation
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 1) @($testTarget)
    $null = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 8)
    $auditData = @{ source='Security'; processGuid=$null }
    $before = Update-SamCorrelation $state (New-Phase2Event audited_object_access 3 $auditData)
    Assert-Test ($before.confidence -eq 'MEDIUM' -and !$before.outOfOrder -and $before.continuity -and $before.tags -contains 'synthetic')
    $end = Update-SamCorrelation $state (New-Phase2Event process_end 5 @{ source='Security'; processGuid=$null; image=$null })
    $after = Update-SamCorrelation $state (New-Phase2Event audited_object_access 6 $auditData)
    $guidResult = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 9)
    Assert-Test ($end.confidence -eq 'UNKNOWN' -and $after.confidence -eq 'UNKNOWN' -and $guidResult.confidence -eq 'HIGH' -and
        $guidResult.pidLifetimeUncertain -and $state.interleaved -eq 3)
    $null = Update-SamCorrelation $state (New-Phase2Event process_end 10)
    Assert-Test ((Update-SamCorrelation $state (New-Phase2Event file_delete_observed 11)).confidence -eq 'UNKNOWN')
    $late = Update-SamCorrelation $state (New-Phase2Event process_start 9 @{ processGuid=$secondGuid }) @($testTarget)
    Assert-Test ($late.outOfOrder -and !$late.continuity -and !$late.tags.Count)
}

Invoke-Case 'Targeted correlaciona GUID e descendência próximos de uma saída confirmada' {
    $state = New-SamCorrelation
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 1) @($testTarget) -Targeted
    $null = Update-SamCorrelation $state (New-Phase2Event process_end 10) -Targeted
    $delayed = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 9) -Targeted
    Assert-Test ($delayed.outOfOrder -and $delayed.continuity -and $delayed.tags -contains 'synthetic')
    $recent = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 11) -Targeted
    Assert-Test ($recent.basis -eq 'process_guid_recent_exit' -and $recent.confidence -eq 'MEDIUM' -and $recent.directTags -contains 'synthetic')
    $child = Update-SamCorrelation $state (New-Phase2Event process_start 12 @{
        pid=42043; image='C:\Synthetic\worker.exe'; processGuid=$secondGuid; parentProcessGuid=$testGuid; parentPid=42042
    }) -Targeted
    Assert-Test ($child.descendantTags -contains 'synthetic' -and $child.ancestry[0].processGuid -eq $testGuid)
    $noGuid = Update-SamCorrelation $state (New-Phase2Event audited_object_access 12 @{ source='Security'; processGuid=$null }) -Targeted
    Assert-Test (!$noGuid.tags.Count)
    $outside = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 14) -Targeted
    Assert-Test (!$outside.tags.Count)

    $state = New-SamCorrelation
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 1) @($testTarget) -Targeted
    $null = Update-SamCorrelation $state (New-Phase2Event process_end 10) -Targeted
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 11 @{ processGuid=$secondGuid }) -Targeted
    $reuse = Update-SamCorrelation $state (New-Phase2Event file_delete_observed 12) -Targeted
    Assert-Test (!$reuse.tags.Count)
}

Invoke-Case 'Mesmo PID com inícios sobrepostos e limite exato seguem sem atribuição' {
    $state = New-SamCorrelation -Capacity 3
    $parent = New-Phase2Event process_start 1
    $null = Update-SamCorrelation $state $parent @($testTarget)
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 2 @{ source='Security'; processGuid=$null })
    $ambiguous = New-Phase2Event audited_object_access 3 @{ source='Security'; processGuid=$null }
    Assert-Test (!(Test-SamDuplicate $state $ambiguous))
    Assert-Test (Test-SamDuplicate $state $ambiguous)
    Assert-Test ((Update-SamCorrelation $state $ambiguous).confidence -eq 'UNKNOWN')
    $reused = New-Phase2Event process_start 4 @{ processGuid=$secondGuid; pid=42043 }
    $null = Update-SamCorrelation $state $reused
    $boundary = New-Phase2Event audited_object_access 4 @{ source='Security'; processGuid=$null; pid=42043 }
    Assert-Test ((Update-SamCorrelation $state $boundary).confidence -eq 'UNKNOWN')
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 5 @{ processGuid=[guid]::NewGuid().ToString('D'); pid=42044 })
    Assert-Test ($state.identities.Count -eq 3 -and !$state.pidFallbackAvailable -and !$state.continuity)
    $state = New-SamCorrelation
    $selector = @{ type='PID'; value=42042; tag='pid-once' }
    $missing = Update-SamCorrelation $state (New-Phase2Event process_start 1 @{ image=$null }) @($selector)
    $next = Update-SamCorrelation $state (New-Phase2Event process_start 2 @{ processGuid=$secondGuid }) @($selector)
    Assert-Test ($missing.confidence -eq 'UNKNOWN' -and !$next.tags.Count -and $next.lineageUncertain)
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 3 @{ processGuid=$null; image=$null }) @($selector)
    Assert-Test ((Update-SamCorrelation $state (New-Phase2Event audited_object_access 4 @{ source='Security'; processGuid=$null })).confidence -eq 'UNKNOWN')
}

Invoke-Case 'Intercalação entre canais preserva a janela de rajadas de arquivo' {
    $config = New-TestConfig 'sam04-burst'
    $storage = New-SamStorage $config ([guid]::NewGuid())
    $state = New-SamCorrelation
    $detection = New-SamDetection @(Read-SamRules $rulesPath)
    $containment = New-SamContainment $true $false '' $config $null
    $summary = @{ totalEvents=0; mode='Global'; synthetic=$true; fileActivity=(New-SamFileSummary '') }
    $events = @(
        foreach ($second in 2..9) {
            New-Phase2Event created_or_overwritten $second @{ file='C:\Synthetic\data.dat' }
            if ($second -eq 5) { New-Phase2Event wfp_allowed 3 @{ source='Security'; processGuid=$null } }
        }
    )
    try {
        & (Get-Module Monitor) {
            param($events,$storage,$summary,$state,$detection,$containment)
            foreach ($event in $events) {
                $null = Write-SamObservation $storage $summary $state $detection $containment $event @() 1 $false
            }
        } $events $storage $summary $state $detection $containment
        $burstRule = $detection.rules | Where-Object selector -eq 'file_burst'
        Assert-Test ($state.interleaved -eq 1 -and $state.continuity -and $detection.counts[$burstRule.id] -eq 1)
    } finally { Close-SamStorage $storage }
}

function New-Sam04Record {
    param([string]$Xml, [int]$RecordId, [int]$EventId, [int]$Second)
    $Xml = $Xml -replace '<EventRecordID>\d+</EventRecordID>', "<EventRecordID>$RecordId</EventRecordID>" -replace
        '<EventID>\d+</EventID>', "<EventID>$EventId</EventID>" -replace
        'SystemTime="[^"]+"', ('SystemTime="2025-01-01T00:00:{0:D2}Z"' -f $Second)
    [pscustomobject]@{ Xml=$Xml; Header=(Get-SamEventHeader (Read-SamEventXml $Xml)) }
}

Invoke-Case 'Targeted retém descendência e evidência global, filtra não alvos e drena a sessão' {
    $parentImage = 'C:\Synthetic\Lab\sample.exe'
    $childImage = 'C:\Synthetic\Workers\worker.exe'
    $otherImage = 'C:\Synthetic\LabTools\other.exe'
    $otherGuid = '11111111-2222-3333-4444-777777777777'
    $orphanGuid = '11111111-2222-3333-4444-888888888888'
    $parentXml = ($sysmon -replace '(?m)^ +<Data Name="ParentProcess(?:Id|Guid)">.*\r?\n', '').Replace('C:\Synthetic\sample.exe', $parentImage)
    $childXml = $sysmon.Replace($testGuid,$secondGuid).Replace('55555555-4444-3333-2222-111111111111',$testGuid).
        Replace('>42<','>43<').Replace('>10<','>42<').Replace('C:\Synthetic\sample.exe',$childImage)
    $otherXml = $parentXml.Replace($testGuid,$otherGuid).Replace('>42<','>44<').Replace($parentImage,$otherImage)
    $childFile = $fileXml.Replace($testGuid,$secondGuid).Replace('>42<','>43<').Replace('C:\Synthetic\sample.exe',$childImage).
        Replace('C:\Synthetic\Temp\artifact.dll','C:\Synthetic\data.dat')
    $otherFile = $childFile.Replace($secondGuid,$otherGuid).Replace('>43<','>44<').Replace($childImage,$otherImage).
        Replace('C:\Synthetic\data.dat','C:\Synthetic\Lab\coincidence.dat')
    $unknownFile = $childFile.Replace($secondGuid,$orphanGuid).Replace('>43<','>45<')
    $audited = ($security -replace '(?m)^ +<Data Name="ProcessId">.*\r?\n', '').
        Replace('NewProcessId','ProcessId').Replace('NewProcessName','ProcessName').
        Replace('C:\Synthetic\sample.exe',$parentImage).
        Replace('</EventData>', '<Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Synthetic\audit.dat</Data><Data Name="AccessMask">0x6</Data></EventData>')
    $defender = $security.Replace('Microsoft-Windows-Security-Auditing',$profiles.Defender.Provider).
        Replace('<Channel>Security</Channel>',"<Channel>$($profiles.Defender.Channel)</Channel>")
    $records = @(
        (New-Sam04Record $childXml 1 1 5)
        (New-Sam04Record $parentXml 2 1 4)
        (New-Sam04Record $otherXml 3 1 6)
        (New-Sam04Record $childFile 4 11 8)
        (New-Sam04Record $otherFile 5 11 9)
        (New-Sam04Record $unknownFile 6 11 10)
        (New-Sam04Record $otherFile 7 25 11)
        (New-Sam04Record $childFile 8 26 12)
        (New-Sam04Record $childFile 9 11 13)
    )
    $gap = @(New-Sam04Record $childFile 20 11 14)
    $securityRows = @(New-Sam04Record $audited 1 4663 7)
    $defenderRows = @(New-Sam04Record $defender 1 1116 15)
    $routineSecurity = $audited.Replace($parentImage,$otherImage).Replace('>0x2a<','>0x91<')
    $securityRows += New-Sam04Record $routineSecurity 2 4663 8
    $sysmonChannel = $profiles.Sysmon.Channel
    foreach ($mode in @('Targeted','Hybrid','Global')) {
        $config = New-TestConfig "sam04-$mode"
        $config.mode = $mode
        $config.sources = @('Sysmon','Security','Defender')
        $config.targets = @(@{ type='Directory'; tag='lab'; value='C:\Synthetic\LAB' })
        $inputs = @{}
        $adapters = @{}
        foreach ($name in $config.sources) {
            $channel = $profiles[$name].Channel
            $inputs[$channel] = @{ items=@(); fail=$false }
            $adapters[$channel] = New-TestAdapter $inputs[$channel]
        }
        $securityChannel = $profiles.Security.Channel
        $defenderChannel = $profiles.Defender.Channel
        $schedule = @{ poll=0 }
        $adapter = @{
            Bounds={
                param($source)
                if ($source.Channel -eq $sysmonChannel) {
                    switch (++$schedule.poll) {
                        2 { $inputs[$sysmonChannel].items = @($records[0]) }
                        3 {
                            $inputs[$sysmonChannel].items = @($records[0..7])
                            $inputs[$securityChannel].items = $securityRows
                            $inputs[$defenderChannel].items = $defenderRows
                        }
                        5 { if ($mode -eq 'Targeted') { $inputs[$sysmonChannel].items = $records } }
                        6 { if ($mode -eq 'Targeted') { $inputs[$sysmonChannel].items = $gap } }
                    }
                }
                & $adapters[$source.Channel].Bounds $source
            }.GetNewClosure()
            Anchor={ param($source,$id) & $adapters[$source.Channel].Anchor $source $id }.GetNewClosure()
            Read={ param($source,$after,$through,$limit) & $adapters[$source.Channel].Read $source $after $through $limit }.GetNewClosure()
        }
        $probe = @{ calls=0 }
        $fakeExecute = { $probe.calls++; 'terminated' }.GetNewClosure()
        $injected = if ($mode -eq 'Targeted') { @{ mode='ARMADA'; adapter=@{ Execute=$fakeExecute } } }
        $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 2 @{ Containment=$injected }
        $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
        $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
        $events = @(Get-Content -LiteralPath (Join-Path $folder 'events.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        $files = @(Get-Content -LiteralPath (Join-Path $folder 'file-activity.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        $alerts = @(Get-Content -LiteralPath (Join-Path $folder 'alerts.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        $snapshots = @(Get-Content -LiteralPath (Join-Path $folder 'health.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        Assert-Test ($code -eq 0 -and $snapshots.Count -gt 0 -and !$summary.correlation.outOfOrder)
        $child = $events | Where-Object { $_.source -eq 'Sysmon' -and $_.recordId -eq 1 }
        Assert-Test ($child.attribution.confidence -eq 'HIGH' -and $child.attribution.ancestry[0].processGuid -eq $testGuid)
        if ($mode -ne 'Global') {
            Assert-Test ($child.scope -eq 'descendant' -and 'lab' -in $child.attribution.descendantTags -and !$child.attribution.directTags)
            Assert-Test (($events | Where-Object { $_.source -eq 'Sysmon' -and $_.recordId -eq 2 }).scope -eq 'target')
            Assert-Test (($events | Where-Object { $_.source -eq 'Sysmon' -and $_.recordId -eq 6 }).scope -eq 'unknown')
        }
        $audit = $files | Where-Object { $_.source -eq 'Security' -and $_.recordId -eq 1 }
        Assert-Test ($audit.operation -eq 'audited_file_access' -and $audit.result -eq 'access_audited' -and $audit.accessMask -eq 6 -and
            !$audit.destinationPath -and $audit.attributionConfidence -eq 'MEDIUM')
        Assert-Test ('SAM-DEF-001' -in $alerts.ruleId -and 'SAM-EXE-002' -in $alerts.ruleId -and 'file_delete_observed' -in $files.operation)
        if ($mode -eq 'Targeted') {
            $selection = $summary.targetSelection
            Assert-Test ($selection.globalEvents -eq 13 -and $selection.retainedEvents -eq 10 -and $selection.droppedEvents -eq 3 -and !$selection.unwrittenEvents)
            Assert-Test ($selection.globalFiles -eq 8 -and $selection.retainedFiles -eq 6 -and $selection.droppedFiles -eq 2 -and !$selection.unwrittenFiles)
            Assert-Test (!@($events | Where-Object { $_.source -eq 'Security' -and $_.recordId -eq 2 }).Count)
            Assert-Test ('C:\Synthetic\Lab\coincidence.dat' -notin $files.originPath -and $child.tags -contains 'lab' -and $audit.targetTags -contains 'lab')
            Assert-Test ($selection.filterStatus -eq 'UNCERTAIN' -and $selection.uncertainRetained -ge 3 -and $selection.retainedAlerts -eq $alerts.Count)
            Assert-Test (($events | Where-Object { $_.source -eq 'Sysmon' -and $_.recordId -eq 6 }).attribution.confidence -eq 'UNKNOWN')
            Assert-Test (($events | Where-Object { $_.source -eq 'Sysmon' -and $_.recordId -eq 9 }).attribution.basis -eq 'cursor_continuity_boundary')
            Assert-Test (!$summary.correlation.continuity -and 'SAM-OPS-003' -in $alerts.ruleId -and
                ($events | Where-Object source -eq Defender).retentionBasis -eq 'global_rule')
            Assert-Test ($selection.tailReady -and $snapshots[0].targetSelection.tailReady -and $summary.containment.state -eq 'ALERTA' -and
                !$summary.containment.planned -and !$probe.calls -and !(Test-Path -LiteralPath (Join-Path $folder 'containment.jsonl')))
        } else {
            Assert-Test ($events.Count -eq 11 -and $files.Count -eq 6 -and 'C:\Synthetic\Lab\coincidence.dat' -in $files.originPath)
            Assert-Test (($child.tags -contains 'lab') -eq ($mode -eq 'Hybrid'))
        }
    }
}

Invoke-Case 'Targeted filtra repetição informativa e mantém alertas e evidências críticas' {
    $config = New-TestConfig 'sam04-alert-evidence'
    $config.mode = 'Targeted'
    $storage = New-SamStorage $config ([guid]::NewGuid())
    $state = New-SamCorrelation
    $detection = New-SamDetection @(Read-SamRules $rulesPath)
    $containment = New-SamContainment $true $false '' $config $null
    $selection = @{ globalEvents=0; globalFiles=0; droppedEvents=0; droppedFiles=0; uncertainRetained=0; filterStatus='SELECTIVE' }
    $summary = @{ mode='Targeted'; synthetic=$true; totalEvents=0; fileActivity=(New-SamFileSummary ''); targetSelection=$selection }
    $dnsXml = $security.Replace('Microsoft-Windows-Security-Auditing',$profiles.DNS.Provider).
        Replace('<Channel>Security</Channel>',"<Channel>$($profiles.DNS.Channel)</Channel>").
        Replace('</System>', '<Execution ProcessID="42042" /></System>').
        Replace('</EventData>', '<Data Name="QueryName">localhost</Data></EventData>')
    $events = @(
        New-Phase2Event wfp_allowed 1 @{ source='Security'; processGuid=$null; image='C:\Synthetic\unrelated.exe' }
        New-Phase2Event wfp_allowed 2 @{ source='Security'; processGuid=$null; image='C:\Synthetic\unrelated.exe' }
        New-Phase2Event defender_detection_reported 3 @{ source='Defender'; eventId=1116 }
        New-Phase2Event defender_detection_reported 4 @{ source='Defender'; eventId=1116 }
        New-Phase2Event process_start 5
        New-Phase2Event wfp_allowed 6 @{ source='Security'; processGuid=$null; image='\Device\HarddiskVolume3\Synthetic\sample.exe' }
        New-Phase2Event wfp_allowed 7 @{ source='Security'; processGuid=$null; image='\Device\HarddiskVolume3\Synthetic\sample.exe' }
        New-Phase2Event process_end 8
        foreach ($second in 9,10,11) {
            (Convert-SamEvent (New-Sam04Record $dnsXml $second 3008 $second).Xml 'DNS' $profiles.DNS $session 0)
        }
        New-Phase2Event wfp_allowed 11 @{ source='Security'; processGuid=$null; image='\Device\HarddiskVolume3\Synthetic\sample.exe' }
        Convert-SamEvent (New-Sam04Record $dnsXml 12 3008 12).Xml 'DNS' $profiles.DNS $session 0
    )
    Assert-Test ($events[8].pid -eq 42042 -and $events[8].dnsName -eq 'localhost')
    foreach ($event in $events) { $event.pid = [uint32]$event.pid }
    try {
        & (Get-Module Monitor) {
            param($events,$storage,$summary,$state,$detection,$containment,$target)
            foreach ($event in $events) {
                $null = Write-SamObservation $storage $summary $state $detection $containment $event @($target) 1 $false
            }
        } $events $storage $summary $state $detection $containment $testTarget
        Assert-Test ($selection.globalEvents -eq 13 -and $selection.droppedEvents -eq 2 -and $summary.totalEvents -eq 11)
        Assert-Test ($detection.emitted -eq 4 -and $detection.throttled -eq 7)
        Assert-Test ($events[0].retentionBasis -eq 'global_rule' -and !$events[1].PSObject.Properties['retentionBasis'] -and
            $null -ne $events[3].PSObject.Properties['retentionBasis'])
        Assert-Test ($events[6].retentionBasis -eq 'uncertain' -and $events[6].scope -eq 'unknown' -and !$events[6].tags.Count)
        foreach ($index in 8..11) {
            Assert-Test ($events[$index].retentionBasis -eq 'uncertain' -and $events[$index].scope -eq 'unknown' -and !$events[$index].tags.Count)
        }
        Assert-Test (!$events[12].PSObject.Properties['retentionBasis'])
    } finally { Close-SamStorage $storage }
}

Invoke-Case 'Targeted preserva GUID conhecido fora da janela e seletor SHA256 sem evidencia conclusiva' {
    $state = New-SamCorrelation
    $null = Update-SamCorrelation $state (New-Phase2Event process_start 1) @($testTarget) -Targeted
    $null = Update-SamCorrelation $state (New-Phase2Event process_end 10) @($testTarget) -Targeted
    $event = New-Phase2Event network_observed 14 @{ image=$null }
    $attribution = Update-SamCorrelation $state $event @($testTarget) -Targeted
    Assert-Test (!$attribution.tags.Count -and $attribution.confidence -eq 'UNKNOWN')
    $keep = & (Get-Module Monitor) { param($s,$t,$e,$a) Test-SamTargetedUncertainty $s @($t) $e $null $a } $state $testTarget $event $attribution
    Assert-Test $keep
    $hashTarget = @{type='SHA256';tag='hash';value=('a' * 64)}
    $state = New-SamCorrelation
    $start = New-Phase2Event process_start 1
    $a = Update-SamCorrelation $state $start @($hashTarget) -Targeted
    Assert-Test (!$a.tags.Count -and $a.lineageUncertain)
    $keep = & (Get-Module Monitor) { param($s,$t,$e,$a) Test-SamTargetedUncertainty $s @($t) $e $null $a } $state $hashTarget $start $a
    Assert-Test $keep
    $follow = New-Phase2Event network_observed 2
    $a = Update-SamCorrelation $state $follow @($hashTarget) -Targeted
    $keep = & (Get-Module Monitor) { param($s,$t,$e,$a) Test-SamTargetedUncertainty $s @($t) $e $null $a } $state $hashTarget $follow $a
    Assert-Test ($keep -and !$a.tags.Count)
    $other = New-Phase2Event process_start 3 @{processGuid=$secondGuid;pid=42043;hashRole='actor_image';sha256=('b' * 64)}
    $a = Update-SamCorrelation $state $other @($hashTarget) -Targeted
    $keep = & (Get-Module Monitor) { param($s,$t,$e,$a) Test-SamTargetedUncertainty $s @($t) $e $null $a } $state $hashTarget $other $a
    Assert-Test (!$keep -and !$a.tags.Count)
}

Invoke-Case 'Targeted distingue registros filtrados de evidência sem gravação por cota' {
    $config = New-TestConfig 'sam04-cap'
    $config.mode = 'Targeted'
    $config.sources = @('Sysmon')
    $config.targets = @(@{ type='Path'; tag='sample'; value='C:\Synthetic\sample.exe' })
    $config.maxFileBytes = 2048
    $longPath = 'C:\Synthetic\' + ((@('x' * 190) * 10) -join '\') + '\test.dat'
    $xml = $fileXml.Replace('C:\Synthetic\Temp\artifact.dll',$longPath)
    $record = New-Sam04Record $xml 1 11 1
    $state = @{ fail=$false; items=@(); polls=0 }
    $adapter = New-TestAdapter $state
    $bounds = $adapter.Bounds
    $adapter.Bounds = {
        param($source)
        if (++$state.polls -ge 2) { $state.items = @($record) }
        & $bounds $source
    }.GetNewClosure()
    $code = Invoke-SamMonitor $config $adapter ${function:Get-SamDemoHealth} $true $true $false 2
    $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
    $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
    $selection = $summary.targetSelection
    Assert-Test ($code -eq 30 -and $summary.reason -eq 'storage_failure' -and $selection.globalEvents -eq 1 -and $selection.globalFiles -eq 1)
    Assert-Test (!$selection.retainedEvents -and !$selection.retainedFiles -and !$selection.droppedEvents -and !$selection.droppedFiles -and
        $selection.unwrittenEvents -eq 1 -and $selection.unwrittenFiles -eq 1)
}

Invoke-Case 'Encerramento drena uma janela fixa e preserva backlog além do limite' {
    foreach ($total in 2,4) {
        $config = New-TestConfig "final-drain-$total"
        $config.sources = @('Security')
        $config.batchSize = 1
        $closingRecords = @(1..$total | ForEach-Object { New-Sam04Record $security $_ 4688 $_ })
        $later = New-Sam04Record $security ($total + 1) 4688 ($total + 1)
        $state = @{ items=@(); fail=$false; snapshots=0; laterAdded=$false }
        $adapter = New-TestAdapter $state
        $bounds = $adapter.Bounds
        $read = $adapter.Read
        $adapter.Bounds = {
            param($source)
            if (++$state.snapshots -eq 1) { Start-Sleep -Milliseconds 1050 }
            elseif (!$state.items.Count) { $state.items = $closingRecords }
            & $bounds $source
        }.GetNewClosure()
        $adapter.Read = {
            param($source,$after,$through,$limit)
            if (!$state.laterAdded) { $state.items += $later; $state.laterAdded = $true }
            & $read $source $after $through $limit
        }.GetNewClosure()
        $health = New-TestHealth
        $code = Invoke-SamMonitor $config $adapter ({ $health }.GetNewClosure()) $false $true $false 1
        $sessionFolder = (Get-ChildItem -LiteralPath $config.outputPath -Directory | Select-Object -First 1).FullName
        $summary = Get-Content -LiteralPath (Join-Path $sessionFolder 'summary.json') -Raw | ConvertFrom-Json
        Assert-Test ($state.snapshots -eq 2 -and $state.laterAdded -and $summary.totalEvents -eq [Math]::Min($total,3))
        if ($total -eq 2) {
            Assert-Test ($code -eq 0 -and !$summary.sources[0].backlog -and $summary.sources[0].lastFailure -eq $null)
        } else {
            Assert-Test ($code -eq 21 -and $summary.sources[0].backlog -and 'Security' -in $summary.compromisedSources)
        }
    }
}

Invoke-Case 'OfflineCritical recupera leitura transiente e preserva evidência em falha persistente' {
    foreach ($persistent in @($false,$true)) {
        $config = New-TestConfig "retry-$persistent"
        $config.mode = 'OfflineCritical'
        $config.sources = @('Sysmon')
        $config.offlineCriticalSources = @('Sysmon')
        $rows = @(1..3 | ForEach-Object { New-Sam04Record $sysmon $_ 1 $_ })
        $inputState = @{ items=@($rows[0]); fail=$false }
        $probe = @{ calls=0; health=(New-TestHealth) }
        $base = New-TestAdapter $inputState
        $adapter = $base.Clone()
        $adapter.Bounds = {
            param($source)
            $probe.calls++
            if ($probe.calls -eq 2) { $inputState.items = @($rows[0..1]) }
            if ($probe.calls -ge 3) { $inputState.items = $rows }
            if ($probe.calls -eq 3 -or ($probe.calls -gt 3 -and $persistent)) {
                throw [TimeoutException]::new('Teste de timeout')
            }
            & $base.Bounds $source
        }.GetNewClosure()
        $healthProvider = { param($profiles,$names) $probe.health }.GetNewClosure()
        $code = Invoke-SamMonitor $config $adapter $healthProvider $false $true $true 1
        $folder = @(Get-ChildItem -LiteralPath $config.outputPath -Directory)[0].FullName
        $summary = Get-Content -LiteralPath (Join-Path $folder 'summary.json') -Raw | ConvertFrom-Json
        $events = @(Get-Content -LiteralPath (Join-Path $folder 'events.jsonl') | ForEach-Object { ConvertFrom-Json $_ })
        Assert-Test ($summary.sources[0].lastFailure.exception -eq 'TimeoutException' -and $summary.sources[0].lastFailure.stage -eq 'bounds')
        if ($persistent) {
            Assert-Test ($code -eq 20 -and $summary.coverage -eq 'COMPROMISED' -and ($events.recordId -join ',') -eq '2')
        } else {
            Assert-Test ($code -eq 0 -and ($events.recordId -join ',') -eq '2,3' -and $summary.sources[0].recoveries -eq 1)
        }
    }
}

Invoke-Case 'CSV distingue leitura reportada de tentativa e preserva classificação sensível' {
    $path = Join-Path $testRoot 'reads.csv'
    @(
        Get-Content -LiteralPath $procmonFixture -TotalCount 1
        '"10:00:01","sample.exe","42","ReadFile","C:\Synthetic\TokenBroker\sample.dat","SUCCESS","Length: 1"'
        '"10:00:02","sample.exe","42","ReadFile","C:\Synthetic\TokenBroker\sample.dat","ACCESS DENIED","Length: 1"'
    ) | Set-Content -LiteralPath $path -Encoding utf8
    $records = @(Read-SamProcmonCsv $path $repoRoot ([DateOnly]::new(2025,1,1)) 0 $session)
    Assert-Test (($records.operation -join ',') -eq 'file_read_reported,file_read_attempt')
    $file = ConvertTo-SamFileActivity $records[0] (Update-SamCorrelation (New-SamCorrelation) $records[0])
    Assert-Test ($file.classification -eq 'tokens' -and $file.result -eq 'success')
}

Invoke-Case 'PID fixado exige a identidade original mesmo com a mesma imagem' {
    $identity = Get-SamRunningIdentity $PID
    Assert-Test ($null -ne $identity)
    $event = New-Phase2Event network_observed 1 @{ pid=$PID; image=$identity.image; processGuid=$null }
    $event.utc = Get-Date -AsUTC -Format o
    $state = New-SamCorrelation
    $state.pinnedPid = $identity
    $match = Update-SamCorrelation $state $event
    Assert-Test ($match.confidence -eq 'MEDIUM' -and $match.basis -eq 'running_pid_image_and_start' -and 'cli-pid' -in $match.directTags)
    $identity.start = $identity.start.AddSeconds(-1)
    $reused = Update-SamCorrelation $state $event
    Assert-Test ($reused.confidence -eq 'UNKNOWN' -and !$reused.tags.Count)
}

Write-Host ('Testes | {0} passaram | {1} falharam' -f $counts.passed,$counts.failed)
if ($counts.failed) { exit 1 }
exit 0
