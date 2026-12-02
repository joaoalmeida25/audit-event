Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Correlation.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'Configuration.psm1') -ErrorAction Stop

function Get-SamRuleSelectors {
    @(
        'network_allowed','network_blocked','network_sysmon','dns','offline_network','offline_health',
        'sensitive_object','offline_sensitive_object','sensitive_process','raw_disk','remote_thread','tampering','driver',
        'defender_detection_reported','defender_action_reported',
        'script_host','powershell_metadata','monitor_changes','persistence','startup_file','unexpected_artifact',
        'cache_or_log','file_burst','artifact_execution','monitor_health'
    )
}

function Assert-SamJsonFields {
    param([System.Text.Json.JsonElement]$Object, [string[]]$Keys)
    if ($Object.ValueKind -ne 'Object') { throw 'Objeto JSON de regras esperado.' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($property in $Object.EnumerateObject()) {
        if ($property.Name -cnotin $Keys -or !$seen.Add($property.Name)) { throw 'Chave inesperada ou duplicada nas regras.' }
    }
    if ($seen.Count -ne $Keys.Count) { throw 'Campos obrigatórios de regra ausentes.' }
}

function Read-SamRules {
    param([string]$Path)
    $file = [IO.FileInfo]::new($Path)
    Assert-SamDirectoryPath $file.DirectoryName
    if (!$file.Exists -or $file.Length -gt 32768 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Arquivo de regras ausente, redirecionado ou acima do tamanho máximo.'
    }
    $reader = [IO.StreamReader]::new($file.FullName, [Text.UTF8Encoding]::new($false,$true), $false)
    try {
        $buffer = [char[]]::new(32769)
        $length = $reader.ReadBlock($buffer, 0, $buffer.Length)
        if ($length -gt 32768) { throw 'Arquivo de regras acima do limite.' }
        $json = [string]::new($buffer,0,$length)
    } finally { $reader.Dispose() }
    $doc = [System.Text.Json.JsonDocument]::Parse($json, [System.Text.Json.JsonDocumentOptions]::new())
    try {
        $root = $doc.RootElement
        Assert-SamJsonFields $root @('schemaVersion','rules')
        if ($root.GetProperty('schemaVersion').GetInt32() -ne 2) { throw 'Versão de regras inválida.' }
        $items = $root.GetProperty('rules')
        if ($items.ValueKind -ne 'Array' -or $items.GetArrayLength() -notin 1..32) { throw 'Quantidade de regras inválida.' }
        $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $selectors = Get-SamRuleSelectors
        foreach ($item in $items.EnumerateArray()) {
            Assert-SamJsonFields $item @('id','selector','category','severity','confidence','reason','action','dedupSeconds','perMinute')
            $id = $item.GetProperty('id').GetString()
            $selector = $item.GetProperty('selector').GetString()
            $severity = $item.GetProperty('severity').GetString()
            $confidence = $item.GetProperty('confidence').GetString()
            $category = $item.GetProperty('category').GetString()
            $reason = $item.GetProperty('reason').GetString()
            $action = $item.GetProperty('action').GetString()
            $dedup = $item.GetProperty('dedupSeconds').GetInt32()
            $rate = $item.GetProperty('perMinute').GetInt32()
            if ($id -cnotmatch '^SAM-[A-Z]+-[0-9]{3}$' -or $id.Length -gt 24 -or !$ids.Add($id) -or $selector -cnotin $selectors -or
                $severity -cnotin @('INFO','LOW','MEDIUM','HIGH','CRITICAL') -or
                $confidence -cnotin @('LOW','MEDIUM','HIGH') -or $category -cnotin @('network','access','execution','persistence','file','health') -or
                [string]::IsNullOrWhiteSpace($reason) -or $reason.Length -gt 240 -or $reason -match '[\x00-\x1f]' -or
                $action -cnotin @('alert','termination_review') -or $dedup -notin 0..300 -or $rate -notin 1..120) {
                throw 'Regra com valores inválidos.'
            }
            if ($action -ceq 'termination_review' -and ($selector -cnotin @('remote_thread','tampering') -or
                $severity -cnotin @('HIGH','CRITICAL') -or $confidence -cne 'HIGH')) { throw 'Regra inelegível para contenção.' }
            if ($selector -cin @('offline_health','monitor_health') -and $severity -cne 'CRITICAL') {
                throw 'Falha operacional exige severidade crítica.'
            }
            if (($selector -cin @('defender_detection_reported','offline_sensitive_object') -and $severity -cne 'CRITICAL') -or
                ($selector -ceq 'defender_action_reported' -and $severity -cnotin @('INFO','MEDIUM'))) {
                throw 'Severidade inválida para o seletor.'
            }
            [pscustomobject]@{
                id=$id; selector=$selector; category=$category; severity=$severity; confidence=$confidence
                reason=$reason; action=$action; dedupSeconds=$dedup; perMinute=$rate
            }
        }
    } finally { $doc.Dispose() }
}

function New-SamDetection {
    param([array]$Rules)
    $counts = [ordered]@{}
    $rates = @{}
    foreach ($rule in $Rules) {
        $counts[$rule.id] = 0L
        $rates[$rule.id] = @{ started=[long]-1; count=0 }
    }
    @{
        rules=$Rules; counts=$counts; rates=$rates; matched=[long]0; emitted=[long]0; throttled=[long]0
        recent=[Collections.Generic.Queue[object]]::new()
        keys=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
        bursts=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
    }
}

function Add-SamBurstSample {
    param($State, $Event, $File, $Attribution)
    $guid = Get-SamField $Event processGuid
    if (!$guid -or $null -eq $File -or $Attribution.outOfOrder -or $File.operation -notin
        @('created_or_overwritten','file_delete_observed')) { return 0 }
    $queue = $State.bursts[$guid]
    if ($null -eq $queue) {
        if ($State.bursts.Count -ge 512) { $State.bursts.RemoveAt(0) }
        $queue = [Collections.Generic.Queue[datetime]]::new()
        $State.bursts.Add($guid,$queue)
    }
    $utc = [datetimeoffset]::Parse($Event.utc).UtcDateTime
    while ($queue.Count -and (($utc - $queue.Peek()).TotalSeconds -gt 10 -or $queue.Count -ge 8)) { $null = $queue.Dequeue() }
    $queue.Enqueue($utc)
    $queue.Count
}

function Get-SamRuleMatches {
    param($Event, $File, $Attribution, [string]$Mode, [int]$Burst, [bool]$HasOfflineSensitiveRule)
    $op = $Event.operation
    $image = Get-SamField $Event image
    $targetImage = Get-SamField $Event targetImage
    $registry = Get-SamField $Event registry
    $network = $op -in @('wfp_allowed','wfp_blocked','network_observed','dns_observed','dns_query_completed')
    if ($network -and $Mode -eq 'OfflineCritical') { 'offline_network' }
    switch ($op) {
        'wfp_allowed' { 'network_allowed' }
        'wfp_blocked' { 'network_blocked' }
        'network_observed' { 'network_sysmon' }
        { $_ -in @('dns_observed','dns_query_completed') } { 'dns' }
        'offline_health' { 'offline_health' }
        'monitor_health' { 'monitor_health' }
        'defender_detection_reported' {
            if ($Event.source -eq 'Defender' -and (Get-SamField $Event eventId) -eq 1116) { 'defender_detection_reported' }
        }
        'defender_action_reported' {
            if ($Event.source -eq 'Defender' -and (Get-SamField $Event eventId) -eq 1117) { 'defender_action_reported' }
        }
        'process_access' {
            if (Test-SamPattern $targetImage '\\(?:lsass|csrss|winlogon|lsaiso|MsMpEng|MsSense)\.exe$') { 'sensitive_process' }
        }
        'raw_disk_access' { 'raw_disk' }
        'remote_thread' { 'remote_thread' }
        'process_tampering_reported' { 'tampering' }
        'driver_load' { 'driver' }
        'process_start' {
            if (@($Attribution.ancestry).Count -and @($Attribution.tags).Count -and
                (Test-SamPattern $image '\\(?:powershell|pwsh|wscript|cscript|mshta|cmd|rundll32|regsvr32)\.exe$|\\(?:Temp|Downloads)\\.+\.exe$')) { 'script_host' }
            if ($null -ne $Attribution.relation) { 'artifact_execution' }
        }
        'powershell_log_metadata' { 'powershell_metadata' }
        { $_ -in @('sysmon_service_state','sysmon_config_changed','audit_policy_changed','log_cleared','defender_realtime_disabled','defender_config_changed','service_state') } { 'monitor_changes' }
        { $_ -in @('service_installed','task_created','task_updated','wmi_subscription') } { 'persistence' }
        { $_ -in @('registry_activity','registry_value_modified') } {
            if (Test-SamPattern $registry '\A(?:HKLM|\\REGISTRY\\MACHINE)\\SYSTEM\\(?:CurrentControlSet|ControlSet[0-9]{3})\\Services\\(?:bam|dam)\\(?:State\\)?UserSettings(?:\\|\z)') {
                'persistence_bookkeeping'
            } elseif (Test-SamPattern $registry '\\(?:Run|RunOnce|Winlogon|Services|Image File Execution Options|TaskCache)(?:\\|$)') {
                'persistence'
            }
            if (Test-SamPattern $registry '\\(?:Windows Defender|EventLog|Sysmon|Sysmon64)(?:\\|$)') { 'monitor_changes' }
        }
        'sysmon_error' { 'monitor_health' }
    }
    if ($null -eq $File) { return }
    $mask = $File.accessMask
    if ($File.operation -eq 'audited_file_access' -and $File.classification -in @('credentials','keys','browser_profile','tokens') -and
        $null -ne $mask -and ($mask -band 0x00010007)) {
        if ($Mode -eq 'OfflineCritical' -and $HasOfflineSensitiveRule) { 'offline_sensitive_object' }
        else { 'sensitive_object' }
    }
    if ($File.classification -eq 'cache_or_log_compatible') { 'cache_or_log' }
    if ($Burst -ge 8) { 'file_burst' }
    if ($File.operation -notin @('created_or_overwritten','pe_creation_detected','file_created_reported','file_overwritten_reported','file_created_inferred','file_overwritten_inferred',
        'file_superseded_reported','file_write_reported','file_rename_reported')) { return }
    $path = $File.originPath
    if ($File.operation -eq 'file_rename_reported') { $path = $File.destinationPath }
    if (Test-SamPattern $path '\\Start Menu\\Programs\\Startup\\') { 'startup_file' }
    if ((Test-SamPattern $path '\\(?:Temp|Downloads|Desktop|AppData|Public|ProgramData)\\') -and
        ($File.operation -eq 'pe_creation_detected' -or (Test-SamPattern $path '\.(?:exe|dll|sys|com|scr|ps1|bat|cmd|vbs|js|hta)$'))) { 'unexpected_artifact' }
}

function Get-SamAlerts {
    param($State, $Event, $File, $Attribution, [string]$Mode, [long]$ElapsedSeconds, [bool]$Synthetic,
        [ref]$RetainForPersistence, [ref]$RetainThrottledMatch)
    $burst = Add-SamBurstSample $State $Event $File $Attribution
    $selectors = @(Get-SamRuleMatches $Event $File $Attribution $Mode $burst ('offline_sensitive_object' -cin $State.rules.selector))
    if ($null -ne $RetainForPersistence) {
        # Preserve Targeted retention for events previously covered by the configured persistence selector.
        $RetainForPersistence.Value = 'persistence_bookkeeping' -cin $selectors -and 'persistence' -cin $State.rules.selector
    }
    foreach ($rule in $State.rules) {
        if ($rule.selector -cnotin $selectors) { continue }
        if ($null -ne $RetainThrottledMatch -and ($rule.severity -ne 'INFO' -or
            $rule.selector -notin @('network_allowed','network_sysmon','dns','powershell_metadata','cache_or_log'))) {
            $RetainThrottledMatch.Value = $true
        }
        $State.counts[$rule.id]++
        $State.matched++
        $actor = Get-SamField $Event processGuid
        if (!$actor) { $actor = '{0}/{1}/{2}' -f $Event.source,(Get-SamField $Event pid),(Get-SamField $Event image) }
        # Preserve channel-wide throttling for DNS completion events. The emitter PID is only a retention hint.
        if ($Event.operation -eq 'dns_query_completed') { $actor = "$($Event.source)//" }
        $key = '{0}/{1}/{2}/{3}' -f $rule.id,$actor,$Event.operation,(Get-SamField $Event code)
        $rate = $State.rates[$rule.id]
        if ($rate.started -lt 0 -or $ElapsedSeconds - $rate.started -ge 60) { $rate.started=$ElapsedSeconds; $rate.count=0 }
        if (($State.keys.Contains($key) -and $ElapsedSeconds - $State.keys[$key] -lt $rule.dedupSeconds) -or
            $rate.count -ge $rule.perMinute) { $State.throttled++; continue }
        $State.keys.Remove($key)
        if ($State.keys.Count -ge 2048) { $State.keys.RemoveAt(0) }
        $State.keys.Add($key,$ElapsedSeconds)
        $rate.count++
        $State.emitted++
        $evidence = [ordered]@{
            source=$Event.source; recordId=$Event.recordId; generation=$Event.generation; operation=$Event.operation
            processGuid=(Get-SamField $Event processGuid); pid=(Get-SamField $Event pid); code=(Get-SamField $Event code)
            result=(Get-SamField $File result); classification=(Get-SamField $File classification)
            accessMask=(Get-SamField $Event accessMask); relation=$Attribution.relation
        }
        $isolation = $null
        if ($rule.severity -eq 'CRITICAL') { $isolation = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.' }
        $alert = [pscustomobject][ordered]@{
            schemaVersion=2; sessionId=$Event.sessionId; utc=$Event.utc; synthetic=$Synthetic
            ruleId=$rule.id; category=$rule.category; severity=$rule.severity; confidence=$rule.confidence
            attributionConfidence=$Attribution.confidence; targetTags=$Attribution.tags; action=$rule.action
            reason=$rule.reason; evidence=$evidence; isolationWarning=$isolation
        }
        if ($State.recent.Count -ge 5) { $null = $State.recent.Dequeue() }
        $State.recent.Enqueue($alert)
        $alert
    }
}

Export-ModuleMember -Function Read-SamRules,New-SamDetection,Get-SamAlerts,Get-SamRuleSelectors
