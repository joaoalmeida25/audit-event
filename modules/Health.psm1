Set-StrictMode -Version Latest

function Get-SamChannelHealth {
    param($Source)
    $configuration = $null
    $reader = $null
    $record = $null
    try {
        $configuration = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new($Source.Channel)
        if (!$configuration.IsEnabled) { return 'DISABLED' }
        $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new($Source.Channel, [Diagnostics.Eventing.Reader.PathType]::LogName, '*')
        $query.ReverseDirection = $true
        $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        $record = $reader.ReadEvent([TimeSpan]::FromSeconds(2))
        'AVAILABLE'
    } catch {
        'UNKNOWN'
    } finally {
        if ($null -ne $record) { $record.Dispose() }
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $configuration) { $configuration.Dispose() }
    }
}

function Get-SamResidualRoutes {
    param($Routes, $Adapters, $IPInterfaces)
    foreach ($route in $Routes) {
        $adapter = @($Adapters | Where-Object ifIndex -eq $route.InterfaceIndex)
        $ipInterface = @($IPInterfaces | Where-Object {
            $_.InterfaceIndex -eq $route.InterfaceIndex -and $_.AddressFamily -eq $route.AddressFamily
        })
        if ($adapter.Count -eq 1 -and $adapter[0].Status -in @('Disconnected','Disabled','Not Present','NotPresent','Lower Layer Down','LowerLayerDown','Down') -and
            $ipInterface.Count -eq 1 -and $ipInterface[0].ConnectionState -eq 'Disconnected') {
            $route
        }
    }
}

function Test-SamInternalWanMiniport {
    param($Adapter, $Adapters, $IPInterfaces, $Routes, $DotNetInterfaces)
    # Only known NDISWAN plumbing, corroborated by independent interface inventories.
    # A name or a virtual flag alone is never sufficient.
    $ids = @{
        'ms_ndiswanip'='SWD\MSRRAS\MS_NDISWANIP'
        'ms_ndiswanipv6'='SWD\MSRRAS\MS_NDISWANIPV6'
        'ms_ndiswanbh'='SWD\MSRRAS\MS_NDISWANBH'
    }
    if ($Adapter.Status -ne 'Up' -or !$ids.ContainsKey([string]$Adapter.ComponentID)) { return $false }
    if ($Adapter.PnPDeviceID -ne $ids[[string]$Adapter.ComponentID] -or
        $Adapter.HardwareInterface -ne $false -or $Adapter.Virtual -ne $true -or
        $Adapter.ConnectorPresent -ne $false -or
        [string]$Adapter.DriverName -notmatch '(?i)(^|[\\/])ndiswan\.sys$') { return $false }
    if (@($Adapters | Where-Object ifIndex -eq $Adapter.ifIndex).Count -ne 1) { return $false }
    if (@($IPInterfaces | Where-Object { $_.InterfaceIndex -eq $Adapter.ifIndex -or $_.InterfaceAlias -eq $Adapter.Name }).Count) { return $false }
    if (@($Routes | Where-Object InterfaceIndex -eq $Adapter.ifIndex).Count) { return $false }
    $matches = @($DotNetInterfaces | Where-Object { $_.Name -eq $Adapter.Name -or $Adapter.ifIndex -in $_.Indexes })
    if ($matches.Count -gt 1) { return $false }
    if ($matches.Count -eq 1) {
        $match = $matches[0]
        if ($match.Name -ne $Adapter.Name -or $match.Id -ne [string]$Adapter.InterfaceGuid -or
            $match.HasIP -ne $false -or $match.Indexes.Count) { return $false }
    }
    return $true
}

function Test-SamBoundNdisFilter {
    param($Interface, $Adapters, $Bindings, $IPInterfaces, $Routes)
    if ($Interface.HasIP -ne $false -or $Interface.Indexes.Count) { return $false }
    if (@($Adapters | Where-Object { $_.Name -eq $Interface.Name -or [string]$_.InterfaceGuid -eq $Interface.Id }).Count) { return $false }
    if (@($IPInterfaces | Where-Object InterfaceAlias -eq $Interface.Name).Count -or
        @($Routes | Where-Object InterfaceAlias -eq $Interface.Name).Count) { return $false }
    $suffixes = @{
        'WFP Native MAC Layer LightWeight Filter'='ms_wfplwf_lower'
        'WFP 802.3 MAC Layer LightWeight Filter'='ms_wfplwf_upper'
        'QoS Packet Scheduler'='ms_pacer'
        'VirtualBox NDIS Light-Weight Filter'='oracle_VBoxNetLwf'
    }
    foreach ($suffix in $suffixes.Keys) {
        $pattern = '^(?<parent>.+)-' + [regex]::Escape($suffix) + '-[0-9]{4}$'
        if ($Interface.Name -notmatch $pattern) { continue }
        $parentName = $Matches.parent
        $parents = @($Adapters | Where-Object Name -eq $parentName)
        if ($parents.Count -ne 1) { return $false }
        $parent = $parents[0]
        if ($Interface.Description -notmatch ('^' + [regex]::Escape([string]$parent.InterfaceDescription) + '-' + [regex]::Escape($suffix) + '-[0-9]{4}$')) { return $false }
        $binding = @($Bindings | Where-Object { $_.Name -eq $parentName -and $_.ComponentID -eq $suffixes[$suffix] -and $_.Enabled -eq $true })
        return ($binding.Count -eq 1)
    }
    return $false
}

function Get-SamNetworkHealth {
    $network = [ordered]@{
        status='UNKNOWN'; activeAdapters=$null; ipv4Routes=$null; ipv6Routes=$null
        residualRoutes=$null; reasons=@(); activeInterfaceNames=@()
        internalWanMiniports=@(); internalNdisFilters=@(); connectedIPInterfaces=@()
    }
    $query = 'adapters'
    try {
        $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        $query = 'network_interfaces'
        $interfaces = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
        $loopback = @(
            [Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex
            [Net.NetworkInformation.NetworkInterface]::IPv6LoopbackInterfaceIndex
        )
        $dotNetInterfaces = @(foreach ($interface in $interfaces) {
            if ($interface.NetworkInterfaceType -eq 'Loopback') { continue }
            $properties = $interface.GetIPProperties()
            $indexes = @(
                if ($interface.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) {
                    $v4 = $properties.GetIPv4Properties()
                    if ($null -ne $v4) { $v4.Index }
                }
                if ($interface.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv6)) {
                    $v6 = $properties.GetIPv6Properties()
                    if ($null -ne $v6) { $v6.Index }
                }
            )
            $hasIP = $interface.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv4) -or
                $interface.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv6) -or $properties.UnicastAddresses.Count -gt 0
            [pscustomobject]@{ Name=$interface.Name; Id=$interface.Id; Description=$interface.Description
                Indexes=$indexes; HasIP=[bool]$hasIP; OperationalStatus=$interface.OperationalStatus }
        })
        $query = 'routes'
        $routes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -notin $loopback })
        $query = 'ip_interfaces'
        $ipInterfaces = @(Get-NetIPInterface -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -notin $loopback })
        $query = 'classification'
        $active = @(foreach ($adapter in $adapters) {
            if ($adapter.ifIndex -in $loopback -or $adapter.Status -ne 'Up') { continue }
            if (Test-SamInternalWanMiniport $adapter $adapters $ipInterfaces $routes $dotNetInterfaces) {
                $network.internalWanMiniports += [string]$adapter.Name
            } else { $adapter }
        })
        $query = 'adapter_bindings'
        $bindings = @(Get-NetAdapterBinding -Name * -IncludeHidden -AllBindings -ErrorAction Stop)
        $query = 'classification'
        $upInterfaces = @(foreach ($interface in $dotNetInterfaces) {
            if ($interface.OperationalStatus -ne 'Up') { continue }
            if ($interface.Name -in $network.internalWanMiniports) { continue }
            if (Test-SamBoundNdisFilter $interface $adapters $bindings $ipInterfaces $routes) {
                $network.internalNdisFilters += [string]$interface.Name
            } else { $interface }
        })
        $connectedIP = @($ipInterfaces | Where-Object ConnectionState -eq 'Connected')
        $network.connectedIPInterfaces = @($connectedIP | ForEach-Object { [string]$_.InterfaceAlias } | Sort-Object -Unique)
        $network.activeInterfaceNames = @(
            @($active | ForEach-Object { [string]$_.Name }) +
            @($upInterfaces | ForEach-Object { [string]$_.Name }) +
            @($network.connectedIPInterfaces) | Sort-Object -Unique
        )
        $network.activeAdapters = $network.activeInterfaceNames.Count
        $network.ipv4Routes = @($routes | Where-Object { $_.AddressFamily -eq 'IPv4' }).Count
        $network.ipv6Routes = @($routes | Where-Object { $_.AddressFamily -eq 'IPv6' }).Count
        $network.residualRoutes = @(Get-SamResidualRoutes $routes $adapters $ipInterfaces).Count
        if ($network.activeAdapters) { $network.reasons += 'interface_up' }
        if ($routes.Count -gt $network.residualRoutes) { $network.reasons += 'route_interface_not_verified_disconnected' }
        $unknown = @($dotNetInterfaces | Where-Object { $_.OperationalStatus -notin @('Up','Down','NotPresent','LowerLayerDown') }).Count -or
            @($adapters | Where-Object { $_.ifIndex -notin $loopback -and $_.Status -notin @('Up','Disconnected','Disabled','Not Present','NotPresent','Lower Layer Down','LowerLayerDown','Down') }).Count -or
            @($ipInterfaces | Where-Object { $_.ConnectionState -notin @('Connected','Disconnected') }).Count
        if ($unknown) { $network.reasons += 'interface_state_unknown' }
        if ($network.activeAdapters -or $routes.Count -gt $network.residualRoutes) { $network.status = 'ACTIVE' }
        elseif (!$unknown) { $network.status = 'NO_ACTIVE_LINK_OR_ROUTE' }
    } catch {
        $network.status = 'UNKNOWN'
        $network.reasons += "network_query_failed:$query"
    }
    [pscustomobject]$network
}

function Get-SamHostHealth {
    param($Profiles, [string[]]$Names)
    $channels = [ordered]@{}
    foreach ($name in $Names) { $channels[$name] = Get-SamChannelHealth $Profiles[$name] }
    $sysmon = 'UNKNOWN'
    try {
        $services = @(Get-Service -ErrorAction Stop | Where-Object { $_.Name -in @('Sysmon','Sysmon64') })
        if (@($services | Where-Object Status -eq Running).Count) { $sysmon = 'RUNNING' }
        elseif ($services.Count) { $sysmon = 'NOT_RUNNING' }
        else { $sysmon = 'NOT_FOUND_BY_STANDARD_NAME' }
    } catch {}
    $realtime = 'UNKNOWN'
    try {
        $value = (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled
        if ($value -is [bool]) {
            if ($value) { $realtime = 'ENABLED' } else { $realtime = 'DISABLED' }
        }
    } catch {}
    $firewall = [ordered]@{ Domain='UNKNOWN'; Private='UNKNOWN'; Public='UNKNOWN' }
    try {
        foreach ($firewallProfile in Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) {
            if ($firewallProfile.Name -notin @('Domain','Private','Public')) { continue }
            switch ([string]$firewallProfile.Enabled) {
                'True' { $firewall[$firewallProfile.Name] = 'ENABLED' }
                'False' { $firewall[$firewallProfile.Name] = 'DISABLED' }
            }
        }
    } catch {
        $firewall = [ordered]@{ Domain='UNKNOWN'; Private='UNKNOWN'; Public='UNKNOWN' }
    }
    [pscustomobject]@{
        channels = $channels; sysmonService = $sysmon; defenderRealtime = $realtime
        firewall = $firewall; network = Get-SamNetworkHealth
    }
}

function Get-SamDemoHealth {
    param($Profiles, [string[]]$Names)
    $channels = [ordered]@{}
    foreach ($name in $Names) { $channels[$name] = 'SIMULATED' }
    [pscustomobject]@{
        channels = $channels; sysmonService = 'SIMULATED'; defenderRealtime = 'SIMULATED'
        firewall = [ordered]@{ Domain='SIMULATED'; Private='SIMULATED'; Public='SIMULATED' }
        network = [pscustomobject]@{ status='SIMULATED'; activeAdapters=$null; ipv4Routes=$null; ipv6Routes=$null }
    }
}

function Get-SamFirewallFaults {
    param($Health)
    foreach ($profileName in @('Domain','Private','Public')) {
        if ($Health.firewall[$profileName] -ne 'ENABLED') { "firewall_profile_unhealthy:$profileName" }
    }
}

function Get-SamOfflineBlockers {
    param($Health, [string[]]$CriticalSources, [bool]$PhysicalConfirmation, $Cursors)
    if (!$PhysicalConfirmation) { 'physical_confirmation_missing' }
    if ($Health.network.status -ne 'NO_ACTIVE_LINK_OR_ROUTE') { 'network_active_or_unknown' }
    Get-SamFirewallFaults $Health
    foreach ($name in $CriticalSources) {
        if ($Health.channels[$name] -ne 'AVAILABLE') { "channel_unavailable:$name" }
        if ($null -ne $Cursors) {
            if ($Cursors[$name].Status -eq 'NOT_TESTED') { "cursor_not_tested:$name" }
            elseif ($Cursors[$name].Status -ne 'READABLE') { "cursor_unhealthy:$name" }
        }
    }
    if ('Sysmon' -in $CriticalSources -and $Health.sysmonService -ne 'RUNNING') { 'sysmon_service_unhealthy' }
    if ('Defender' -in $CriticalSources -and $Health.defenderRealtime -ne 'ENABLED') { 'defender_realtime_unhealthy' }
}

function ConvertFrom-SamAuditPolicyCsv {
    param([string]$Csv, [guid]$SubcategoryGuid)

    $parser = $null
    try {
        $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser, Microsoft.VisualBasic.Core]::new(
            [IO.StringReader]::new($Csv)
        )
        $parser.SetDelimiters(',')
        $parser.HasFieldsEnclosedInQuotes = $true
        $parser.TrimWhiteSpace = $false

        $headers = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
            'Nome do computador,Destino da Política,Subcategoria,GUID de Subcategoria,Configuração de Inclusão,Configuração de Exclusão'
        )
        $header = $parser.ReadFields()
        if ($null -eq $header -or $header.Count -ne 6) { return 'UNKNOWN' }

        $headerText = $header -join ','
        if (!([StringComparer]::OrdinalIgnoreCase.Equals($headerText, $headers[0]) -or
                [StringComparer]::OrdinalIgnoreCase.Equals($headerText, $headers[1]))) {
            return 'UNKNOWN'
        }

        $inclusion = $null
        while (!$parser.EndOfData) {
            $fields = $parser.ReadFields()
            if ($null -eq $fields -or $fields.Count -ne 6) { return 'UNKNOWN' }

            $rowGuid = [guid]::Empty
            if (!([guid]::TryParseExact($fields[3], 'B', [ref]$rowGuid) -or
                    [guid]::TryParseExact($fields[3], 'D', [ref]$rowGuid))) {
                return 'UNKNOWN'
            }
            if ($rowGuid -ne $SubcategoryGuid) { continue }

            if ($null -ne $inclusion -or $fields[5] -cne '') { return 'UNKNOWN' }
            $inclusion = $fields[4]
        }

        if ([string]::IsNullOrEmpty($inclusion)) { return 'UNKNOWN' }
        switch -CaseSensitive ($inclusion) {
            { $_ -cin @('No Auditing', 'Sem Auditoria') } { return 'NONE' }
            { $_ -cin @('Success', 'Êxito', 'Sucesso') } { return 'SUCCESS' }
            { $_ -cin @('Failure', 'Falha') } { return 'FAILURE' }
            { $_ -cin @('Success and Failure', 'Êxito e Falha', 'Sucesso e Falha') } { return 'SUCCESS_AND_FAILURE' }
            default { return 'UNKNOWN' }
        }
    } catch {
        return 'UNKNOWN'
    } finally {
        if ($null -ne $parser) { $parser.Dispose() }
    }
}

function Get-SamAuditDiagnostic {
    $subcategories = [ordered]@{
        processCreation='0cce922b'; processTermination='0cce922c'; filteringPlatformConnection='0cce9226'
        fileSystem='0cce921d'; registry='0cce921e'; securitySystemExtension='0cce9211'; otherObjectAccess='0cce9227'
    }
    $audit = [ordered]@{}
    $executable = Join-Path ([Environment]::SystemDirectory) 'auditpol.exe'
    foreach ($name in $subcategories.Keys) {
        $audit[$name] = 'UNKNOWN'
        try {
            $guid = '{' + $subcategories[$name] + '-69ae-11d9-bed3-505054503030}'
            $rows = @(& $executable '/get' "/subcategory:$guid" '/r' 2>$null)
            if ($LASTEXITCODE -ne 0) { continue }
            $audit[$name] = ConvertFrom-SamAuditPolicyCsv -Csv ($rows -join "`n") -SubcategoryGuid $guid
        } catch {}
    }
    $audit
}

Export-ModuleMember -Function Get-SamHostHealth,Get-SamDemoHealth,Get-SamOfflineBlockers,Get-SamAuditDiagnostic,Get-SamFirewallFaults
