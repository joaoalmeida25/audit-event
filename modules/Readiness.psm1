Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Configuration.psm1') -ErrorAction Stop

function Get-SamReadiness {
    param([Collections.IDictionary]$Diagnostic, $Config,
        [switch]$SaclReviewed, [switch]$SysmonConfigReviewed)

    $health = $Diagnostic['hostHealth']
    $audit = $Diagnostic['audit']
    if ($health -isnot [Collections.IDictionary] -or $audit -isnot [Collections.IDictionary]) {
        throw 'Diagnóstico incompatível com a saída JSON de Setup.ps1.'
    }
    $channels = $health['channels']
    $network = $health['network']
    $firewall = $health['firewall']
    if ($channels -isnot [Collections.IDictionary]) { $channels = @{} }
    if ($network -isnot [Collections.IDictionary]) { $network = @{} }
    if ($firewall -isnot [Collections.IDictionary]) { $firewall = @{} }

    $auditChecks = [ordered]@{}
    foreach ($name in @('processCreation','processTermination','filteringPlatformConnection','fileSystem',
            'registry','securitySystemExtension','otherObjectAccess')) {
        $value = $audit[$name]
        if ($value -notin @('SUCCESS','FAILURE','SUCCESS_AND_FAILURE','NONE')) { $value = 'UNKNOWN' }
        $auditChecks[$name] = $value
    }
    $auditReady = $true
    foreach ($name in $auditChecks.Keys) {
        $required = @('SUCCESS','SUCCESS_AND_FAILURE')
        if ($name -eq 'filteringPlatformConnection') { $required = @('SUCCESS_AND_FAILURE') }
        if ($auditChecks[$name] -notin $required) { $auditReady = $false }
    }
    $networkStatus = $network['status']
    if ($networkStatus -notin @('ACTIVE','NO_ACTIVE_LINK_OR_ROUTE')) { $networkStatus = 'UNKNOWN' }
    $sysmonService = $health['sysmonService']
    if ($sysmonService -notin @('RUNNING','NOT_RUNNING','NOT_FOUND_BY_STANDARD_NAME')) { $sysmonService = 'UNKNOWN' }
    $defender = $health['defenderRealtime']
    if ($defender -notin @('ENABLED','DISABLED')) { $defender = 'UNKNOWN' }
    $profiles = [ordered]@{}
    foreach ($name in @('Domain','Private','Public')) {
        $value = $firewall[$name]
        if ($value -notin @('ENABLED','DISABLED')) { $value = 'UNKNOWN' }
        $profiles[$name] = $value
    }

    $critical = @('Sysmon','Security','System','Defender') + @($Config.offlineCriticalSources)
    $matrix = @(
        foreach ($name in (Get-SamSources).Keys) {
            $selected = $name -in $Config.sources
            $channel = $channels[$name]
            if ($channel -notin @('AVAILABLE','DISABLED','INACCESSIBLE')) { $channel = 'UNKNOWN' }
            $status = 'READY'
            $reasons = @(
                if (!$selected) { 'not_selected' }
                if ($channel -ne 'AVAILABLE') { 'channel_unavailable_or_unknown' }
                switch ($name) {
                    'Security' {
                        if (!$auditReady) { 'required_audit_missing_or_unknown' }
                        if (!$SaclReviewed) { 'sacl_not_verified' }
                    }
                    'Sysmon' {
                        if ($sysmonService -ne 'RUNNING') { 'sysmon_service_unhealthy_or_unknown' }
                        if (!$SysmonConfigReviewed) { 'sysmon_config_not_verified' }
                    }
                    'Defender' { if ($defender -ne 'ENABLED') { 'defender_realtime_unhealthy_or_unknown' } }
                    { $_ -in @('PowerShell','PowerShellCore') } { 'logging_policy_not_verified' }
                }
            )
            if (!$selected -or $channel -eq 'UNKNOWN') { $status = 'UNKNOWN' }
            elseif ($reasons.Count) { $status = 'DEGRADED' }
            $offline = $status
            if ($name -in $critical -and (!$selected -or $channel -ne 'AVAILABLE' -or
                ($name -eq 'Sysmon' -and $sysmonService -ne 'RUNNING') -or
                ($name -eq 'Defender' -and $defender -ne 'ENABLED') -or
                ($name -eq 'Security' -and !$auditReady))) {
                $offline = 'BLOCKED'
            }
            [pscustomobject]@{
                source=$name; selected=$selected; channel=$channel; reasons=$reasons
                Global=$status; Hybrid=$status; OfflineCritical=$offline
            }
        }
    )
    $blockers = @(
        if ($networkStatus -ne 'NO_ACTIVE_LINK_OR_ROUTE') { 'network_active_or_unknown' }
        foreach ($name in $profiles.Keys) {
            if ($profiles[$name] -ne 'ENABLED') { "firewall_profile_unhealthy:${name}" }
        }
        foreach ($row in $matrix) {
            if ($row.OfflineCritical -eq 'BLOCKED') { "critical_source:$($row.source)" }
        }
    )
    $firewallReady = @($profiles.Values | Where-Object { $_ -ne 'ENABLED' }).Count -eq 0
    $passive = 'READY'
    if (!$firewallReady -or $defender -ne 'ENABLED' -or
        @($matrix | Where-Object { $_.selected -and $_.Global -ne 'READY' }).Count) { $passive = 'DEGRADED' }
    $hybrid = $passive
    if (!$Config.targets.Count) { $hybrid = 'BLOCKED' }
    $offline = $passive
    if ($blockers.Count) { $offline = 'BLOCKED' }
    [pscustomobject][ordered]@{
        reportVersion=1; scope='READ_ONLY_DIAGNOSTIC_SNAPSHOT'; coverage='PARTIAL'
        modes=[ordered]@{ Global=$passive; Hybrid=$hybrid; OfflineCritical=$offline }
        hybridTargetsConfigured=($Config.targets.Count -gt 0)
        offlineCriticalBlockers=$blockers; sources=$matrix; audit=$auditChecks
        controls=[ordered]@{ network=$networkStatus; firewall=$profiles; sysmonService=$sysmonService; defenderRealtime=$defender }
        evidence=[ordered]@{
            sacl=$(if ($SaclReviewed) { 'OPERATOR_REVIEW_REPORTED' } else { 'NOT_VERIFIED' })
            sysmonConfig=$(if ($SysmonConfigReviewed) { 'OPERATOR_REVIEW_REPORTED' } else { 'NOT_VERIFIED' })
            physicalIsolation='NOT_VERIFIED'; liveEventDelivery='NOT_VERIFIED'
        }
    }
}

Export-ModuleMember -Function Get-SamReadiness
