Set-StrictMode -Version Latest

function Convert-SamNumber {
    param([string]$Value, [uint32]$Maximum = [uint32]::MaxValue)
    [uint32]$number = 0
    $style = [Globalization.NumberStyles]::None
    if ($Value -match '^0x[0-9a-f]+$') {
        $Value = $Value.Substring(2)
        $style = [Globalization.NumberStyles]::AllowHexSpecifier
    }
    if ([uint32]::TryParse($Value, $style, [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -and $number -le $Maximum) { $number }
}

function Get-SamEventHeader {
    param([xml]$Xml)
    $system = $Xml.DocumentElement.SelectSingleNode("*[local-name()='System']")
    $provider = $system.SelectSingleNode("*[local-name()='Provider']").GetAttribute('Name')
    $time = $system.SelectSingleNode("*[local-name()='TimeCreated']").GetAttribute('SystemTime')
    if ($time -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$') {
        throw 'Carimbo UTC de origem inválido.'
    }
    $time = $time -replace '(\.\d{7})\d+(?=Z|[+-])', '$1'
    $utc = [DateTimeOffset]::Parse($time, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime.ToString('o')
    $record = [long]$system.SelectSingleNode("*[local-name()='EventRecordID']").InnerText
    $id = [int]$system.SelectSingleNode("*[local-name()='EventID']").InnerText
    $channel = $system.SelectSingleNode("*[local-name()='Channel']").InnerText
    if ($record -lt 1 -or [string]::IsNullOrWhiteSpace($provider) -or [string]::IsNullOrWhiteSpace($channel)) { throw 'Cabeçalho de evento inválido.' }
    [pscustomobject]@{ utc = $utc; provider = $provider; channel = $channel; recordId = $record; eventId = $id }
}

function Read-SamEventXml {
    param([string]$Text)
    if ($Text.Length -gt 4194304) { throw 'XML de evento acima do limite.' }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 4194304
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    try {
        $xml = [Xml.XmlDocument]::new()
        $xml.XmlResolver = $null
        $xml.Load($reader)
        return ,$xml
    } finally { $reader.Dispose() }
}

function Convert-SamEvent {
    param([string]$Text, [string]$Name, $Source, [string]$SessionId, [long]$Generation, [array]$Targets = @())
    $xml = Read-SamEventXml $Text
    $header = Get-SamEventHeader $xml
    if ($header.channel -cne $Source.Channel -or $header.provider -cnotin @($Source.Provider) -or $header.eventId -notin $Source.Ids) {
        throw 'Evento fora do perfil da fonte.'
    }
    $event = [ordered]@{ schemaVersion = 2; sessionId = $SessionId; generation = $Generation; source = $Name }
    foreach ($property in $header.PSObject.Properties) { $event[$property.Name] = $property.Value }
    $fields = @{}
    $operation = $null
    switch ("$Name/$($header.eventId)") {
        'Sysmon/1' { $operation = 'process_start'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; parentProcessGuid='ParentProcessGuid'; parentPid='ParentProcessId'; image='Image'; parentImage='ParentImage'; hashes='Hashes' } }
        'Sysmon/2' { $operation = 'file_creation_time_changed'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename' } }
        'Sysmon/3' { $operation = 'network_observed'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; sourceIp='SourceIp'; sourcePort='SourcePort'; destinationIp='DestinationIp'; destinationPort='DestinationPort'; protocol='Protocol' } }
        'Sysmon/4' { $operation = 'sysmon_service_state' }
        'Sysmon/5' { $operation = 'process_end'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image' } }
        'Sysmon/6' { $operation = 'driver_load'; $fields = @{ file='ImageLoaded'; hashes='Hashes' } }
        'Sysmon/7' { $operation = 'image_load'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='ImageLoaded'; hashes='Hashes' } }
        'Sysmon/8' { $operation = 'remote_thread'; $fields = @{ pid='SourceProcessId'; processGuid='SourceProcessGuid'; image='SourceImage'; targetPid='TargetProcessId'; targetProcessGuid='TargetProcessGuid'; targetImage='TargetImage' } }
        'Sysmon/9' { $operation = 'raw_disk_access'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; device='Device' } }
        'Sysmon/10' { $operation = 'process_access'; $fields = @{ pid='SourceProcessId'; processGuid=@('SourceProcessGUID','SourceProcessGuid'); image='SourceImage'; targetPid='TargetProcessId'; targetProcessGuid=@('TargetProcessGUID','TargetProcessGuid'); targetImage='TargetImage'; accessMask='GrantedAccess' } }
        'Sysmon/11' { $operation = 'created_or_overwritten'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename' } }
        { $_ -in @('Sysmon/12','Sysmon/13','Sysmon/14') } { $operation = 'registry_activity'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; registry='TargetObject'; registryNewName='NewName' } }
        'Sysmon/15' { $operation = 'alternate_stream_observed'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename'; hashes='Hash' } }
        'Sysmon/16' { $operation = 'sysmon_config_changed' }
        { $_ -in @('Sysmon/17','Sysmon/18') } { $operation = 'pipe_activity'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; pipe='PipeName' } }
        { $_ -in @('Sysmon/19','Sysmon/20','Sysmon/21') } { $operation = 'wmi_subscription' }
        'Sysmon/22' { $operation = 'dns_observed'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; dnsName='QueryName'; status='QueryStatus' } }
        'Sysmon/25' { $operation = 'process_tampering_reported'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image' } }
        'Sysmon/26' { $operation = 'file_delete_observed'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename' } }
        'Sysmon/27' { $operation = 'pe_creation_blocked'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename'; hashes='Hashes' } }
        'Sysmon/28' { $operation = 'file_shredding_blocked'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename' } }
        'Sysmon/29' { $operation = 'pe_creation_detected'; $fields = @{ pid='ProcessId'; processGuid='ProcessGuid'; image='Image'; file='TargetFilename'; hashes='Hashes' } }
        'Sysmon/255' { $operation = 'sysmon_error' }
        'Security/4688' { $operation = 'process_start'; $fields = @{ pid='NewProcessId'; parentPid='ProcessId'; image='NewProcessName'; parentImage='ParentProcessName' } }
        'Security/4689' { $operation = 'process_end'; $fields = @{ pid='ProcessId'; image='ProcessName' } }
        'Security/4697' { $operation = 'service_installed' }
        'Security/4698' { $operation = 'task_created' }
        'Security/4702' { $operation = 'task_updated' }
        'Security/4719' { $operation = 'audit_policy_changed' }
        'Security/1102' { $operation = 'log_cleared' }
        { $_ -in @('Security/5156','Security/5157') } {
            $operation = 'wfp_allowed'
            if ($header.eventId -eq 5157) { $operation = 'wfp_blocked' }
            $fields = @{ pid=@('ProcessID','ProcessId'); image='Application'; sourceIp='SourceAddress'; sourcePort='SourcePort'; destinationIp='DestAddress'; destinationPort='DestPort'; protocol='Protocol' }
        }
        'Security/4657' { $operation = 'registry_value_modified'; $fields = @{ pid='ProcessId'; image='ProcessName'; registry='ObjectName' } }
        'Security/4663' { $operation = 'audited_object_access'; $fields = @{ pid='ProcessId'; image='ProcessName'; object='ObjectName'; objectType='ObjectType'; accessMask='AccessMask' } }
        'System/7045' { $operation = 'service_installed' }
        'System/7036' { $operation = 'service_state' }
        'System/104' { $operation = 'log_cleared' }
        'Defender/1116' { $operation = 'defender_detection_reported' }
        'Defender/1117' { $operation = 'defender_action_reported' }
        'Defender/5001' { $operation = 'defender_realtime_disabled' }
        'Defender/5007' { $operation = 'defender_config_changed' }
        'DNS/3008' { $operation = 'dns_query_completed'; $fields = @{ dnsName='QueryName'; status='QueryStatus' } }
        default { $operation = 'powershell_log_metadata' }
    }
    $event.operation = $operation
    if ($operation -eq 'dns_query_completed') {
        # The provider's execution PID is a retention hint, not proof of who requested DNS.
        $execution = $xml.DocumentElement.SelectSingleNode("*[local-name()='System']/*[local-name()='Execution']")
        if ($execution) {
            $executionPid = Convert-SamNumber $execution.GetAttribute('ProcessID')
            if ($executionPid) { $event.pid = $executionPid }
        }
    }
    $nodes = $xml.DocumentElement.SelectNodes("*[local-name()='EventData']/*[local-name()='Data']")
    if ($Name -eq 'System' -and $header.eventId -eq 104) {
        $affected = $xml.DocumentElement.SelectSingleNode("*[local-name()='UserData']/*[local-name()='LogFileCleared']/*[local-name()='Channel']")
        if ($null -ne $affected -and $affected.InnerText -match '^[A-Za-z0-9_./ -]{1,256}$') { $event.affectedChannel = $affected.InnerText }
    }
    foreach ($key in $fields.Keys) {
        foreach ($node in $nodes) {
            if ($node.GetAttribute('Name') -cnotin @($fields[$key])) { continue }
            $value = $node.InnerText
            if (!$value -or $value -eq '-' -or $value.Length -gt 2048 -or $value -match '[\x00-\x1f]') { break }
            switch -Regex -CaseSensitive ($key) {
                '(^pid$|Pid$|^status$|^accessMask$)' { $value = Convert-SamNumber $value; break }
                'Port$' { $value = Convert-SamNumber $value 65535; break }
                'Guid$' {
                    $guid = [guid]::Empty
                    if ([guid]::TryParse($value, [ref]$guid) -and $guid -ne [guid]::Empty) { $value = $guid.ToString('D') }
                    else { $value = $null }
                    break
                }
                'Ip$' {
                    $ip = $null
                    if ([Net.IPAddress]::TryParse($value, [ref]$ip)) { $value = $ip.ToString() }
                    else { $value = $null }
                    break
                }
                '^hashes$' {
                    if ($value -match '(?:^|,)SHA256=([a-f0-9]{64})(?:,|$)') {
                        $event.sha256 = $Matches[1].ToLowerInvariant()
                        $event.hashRole = switch ($operation) {
                            'process_start' { 'actor_image' }
                            'alternate_stream_observed' { 'base_file_unnamed_stream' }
                            { $_ -in @('pe_creation_detected','pe_creation_blocked') } { 'file_artifact' }
                            default { 'loaded_image' }
                        }
                    }
                    $value = $null
                    break
                }
            }
            if ($null -ne $value) { $event[$key] = $value }
            break
        }
    }
    # An image-load hash belongs to the loaded file, not to the acting process.
    $tags = foreach ($target in $Targets) {
        switch ($target.type) {
            'Path' { if ($event['image'] -eq $target.value) { $target.tag } }
            'SHA256' { if ($event['hashRole'] -eq 'actor_image' -and $event['sha256'] -eq $target.value) { $target.tag } }
            'PID' { if ($event['pid'] -eq $target.value) { $target.tag } }
        }
    }
    if (@($tags).Count -and $null -ne $tags) { $event.tags = @($tags) }
    [pscustomobject]$event
}

function Read-SamLogQuery {
    param([string]$Channel, [string]$XPath, [int]$Limit, [switch]$Reverse, [switch]$Headers)
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($Channel, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $XPath)
    $query.ReverseDirection = $Reverse.IsPresent
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $reader.BatchSize = [Math]::Min($Limit, 64)
        for ($index = 0; $index -lt $Limit; $index++) {
            $record = $reader.ReadEvent([TimeSpan]::FromSeconds(2))
            if ($null -eq $record) { break }
            try {
                if ($Headers) {
                    [pscustomobject]@{
                        utc = $record.TimeCreated.ToUniversalTime().ToString('o'); provider = $record.ProviderName
                        channel = $record.LogName; recordId = [long]$record.RecordId; eventId = $record.Id
                    }
                } else { $record.ToXml() }
            } finally { $record.Dispose() }
        }
    } finally { $reader.Dispose() }
}

function New-SamEventAdapter {
    @{
        Bounds = {
            param($source)
            $newest = Read-SamLogQuery $source.Channel '*' 1 -Reverse -Headers
            $oldest = $null
            if ($null -ne $newest) {
                $oldest = Read-SamLogQuery $source.Channel ("*[System[EventRecordID <= {0}]]" -f $newest.recordId) 1 -Headers
                if ($null -eq $oldest) { throw 'A janela do canal mudou durante a leitura.' }
            }
            [pscustomobject]@{ Oldest = $oldest; Newest = $newest }
        }
        Anchor = {
            param($source, $id)
            Read-SamLogQuery $source.Channel ("*[System[EventRecordID = {0}]]" -f $id) 1 -Headers
        }
        Read = {
            param($source, $after, $through, $limit)
            $providers = ($source.Provider | ForEach-Object { "Provider[@Name='$_']" }) -join ' or '
            $range = "EventRecordID > $after and EventRecordID <= $through"
            $selects = for ($start = 0; $start -lt $source.Ids.Count; $start += 8) {
                $end = [Math]::Min($start + 7, $source.Ids.Count - 1)
                $ids = ($source.Ids[$start..$end] | ForEach-Object { "EventID=$_" }) -join ' or '
                $selector = [Security.SecurityElement]::Escape("*[System[($range) and ($ids) and ($providers)]]")
                "<Select Path='$($source.Channel)'>$selector</Select>"
            }
            $query = "<QueryList><Query Id='0' Path='$($source.Channel)'>$($selects -join '')</Query></QueryList>"
            Read-SamLogQuery $source.Channel $query $limit
        }
    }
}

function New-SamCursor {
    [pscustomobject]@{
        Initialized = $false; Anchor = $null; Generation = [long]0
        Status = 'UNKNOWN'; Backlog = $false; Errors = [long]0; Gaps = [long]0
        Resets = [long]0; ClearEvents = [long]0; SourceErrors = [long]0
        StartupUnknown = $false; Written = [long]0; LastRecordId = [long]0
        Recoveries = [long]0; LastFailure = $null
    }
}

function Test-SamAnchor {
    param($Expected, $Actual)
    $null -ne $Actual -and $Expected.recordId -eq $Actual.recordId -and $Expected.utc -ceq $Actual.utc -and
        $Expected.provider -ceq $Actual.provider -and $Expected.eventId -eq $Actual.eventId -and $Expected.channel -ceq $Actual.channel
}

function Read-SamBatch {
    param($Adapter, $Source, [string]$Name, $Cursor, [int]$Limit, [string]$SessionId, [array]$Targets = @(), [ref]$ClosingBounds)
    $Cursor.Status = 'UNKNOWN'
    $events = [Collections.Generic.List[object]]::new()
    $stage = 'bounds'
    try {
        $bounds = if ($null -ne $ClosingBounds -and $ClosingBounds.Value) { $ClosingBounds.Value }
            else { & $Adapter.Bounds $Source }
        $prior = $Cursor.Anchor
        $after = [long]0
        $generation = $Cursor.Generation
        $reset = $false
        $gap = $false
        $startupUnknown = $Cursor.StartupUnknown -or (!$Cursor.Initialized -and $Cursor.Errors -gt 0)
        $stage = 'anchor'
        if ($null -ne $prior) {
            if ($null -eq $bounds.Newest -or $bounds.Newest.recordId -lt $prior.recordId) { $reset = $true }
            elseif ($bounds.Oldest.recordId -gt $prior.recordId) { $gap = $true; $after = $prior.recordId }
            elseif (!(Test-SamAnchor $prior (& $Adapter.Anchor $Source $prior.recordId))) { $reset = $true }
            else { $after = $prior.recordId }
        } elseif ($Cursor.Initialized -and $null -ne $bounds.Oldest -and $bounds.Oldest.recordId -gt 1) {
            $gap = $true
        }
        if ($reset -or $gap) { $generation++ }
        $next = $bounds.Newest
        $backlog = $false
        if ($Cursor.Initialized -and $null -ne $next -and $next.recordId -gt $after) {
            $stage = 'read_or_normalize'
            $last = $after
            $received = 0
            & $Adapter.Read $Source $after $next.recordId ($Limit + 1) | ForEach-Object {
                $received++
                if ($received -gt ($Limit + 1)) { throw 'Adaptador excedeu o limite da leitura.' }
                $event = Convert-SamEvent $_ $Name $Source $SessionId $generation $Targets
                if ($event.recordId -lt $last -or $event.recordId -gt $next.recordId) { throw 'Leitura fora de ordem ou da janela.' }
                if ($event.recordId -ne $last) {
                    if ($events.Count -eq $Limit) { $backlog = $true }
                    else { $events.Add($event); $last = $event.recordId }
                }
            }
            if ($received -eq ($Limit + 1)) { $backlog = $true }
            if ($backlog) {
                $stage = 'batch_boundary'
                if (!$events.Count) { throw 'O lote não avançou.' }
                $next = & $Adapter.Anchor $Source $last
                if (!(Test-SamAnchor $events[$events.Count - 1] $next)) { throw 'A fronteira do lote foi perdida.' }
            }
        }
        $stage = 'snapshot_validation'
        # Rotation of data already behind the cursor does not invalidate this window.
        $firstNeeded = $Cursor.Initialized -and $null -ne $bounds.Oldest -and $bounds.Oldest.recordId -gt $after
        if ($null -ne $bounds.Newest -and (!(Test-SamAnchor $bounds.Newest (& $Adapter.Anchor $Source $bounds.Newest.recordId)) -or
            ($firstNeeded -and !(Test-SamAnchor $bounds.Oldest (& $Adapter.Anchor $Source $bounds.Oldest.recordId))) -or
            ($null -ne $prior -and !$reset -and !$gap -and !(Test-SamAnchor $prior (& $Adapter.Anchor $Source $prior.recordId))))) {
            throw 'O canal mudou durante a leitura.'
        }
        $Cursor.Initialized = $true
        $Cursor.StartupUnknown = $startupUnknown
        $Cursor.Anchor = $next
        $Cursor.LastRecordId = 0
        if ($null -ne $next) { $Cursor.LastRecordId = $next.recordId }
        $Cursor.Generation = $generation
        if ($reset) { $Cursor.Resets++ }
        if ($gap) { $Cursor.Gaps++ }
        foreach ($event in $events) {
            if ($event.operation -eq 'log_cleared') { $Cursor.ClearEvents++ }
            if ($event.operation -eq 'sysmon_error') { $Cursor.SourceErrors++ }
        }
        $Cursor.Backlog = $backlog
        $Cursor.Status = 'READABLE'
        if ($Cursor.Gaps -or $Cursor.Resets -or $Cursor.ClearEvents -or $Cursor.SourceErrors -or $backlog -or $startupUnknown) {
            $Cursor.Status = 'DEGRADED'
        }
        if ($null -ne $ClosingBounds) { $ClosingBounds.Value = $bounds }
        $events.ToArray()
    } catch [Management.Automation.PipelineStoppedException] {
        throw
    } catch {
        $Cursor.Errors++
        $failure = $_.Exception.GetBaseException()
        $Cursor.LastFailure = [pscustomobject]@{
            utc=[DateTime]::UtcNow.ToString('o'); stage=$stage
            exception=$failure.GetType().Name; hresult=$failure.HResult
        }
    }
}

Export-ModuleMember -Function New-SamEventAdapter,New-SamCursor,Read-SamBatch,Convert-SamEvent,Get-SamEventHeader,Read-SamEventXml
