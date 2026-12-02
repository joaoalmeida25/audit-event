Set-StrictMode -Version Latest

function Get-SamField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return }
    if ($Object -is [Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { $property.Value }
}

function Get-SamPathKey {
    param([string]$Path)
    # Compare the spelling supplied by the provider without resolving the filesystem.
    if ($Path -match '^[A-Za-z]:\\[^\\]' -and $Path.Substring(2) -notmatch '[\x00-\x1f/:*?"<>|]|(^|\\)\.{1,2}(\\|$)|[ .](\\|$)|\\\\') { $Path }
}

function Test-SamPattern {
    param([string]$Text, [string]$Pattern)
    $options = [Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase
    [regex]::IsMatch($Text, $Pattern, $options, [TimeSpan]::FromMilliseconds(50))
}

function Get-SamRunningIdentity {
    param([long]$ProcessId)
    if ($ProcessId -gt [int]::MaxValue) { return }
    try {
        $process = [Diagnostics.Process]::GetProcessById([int]$ProcessId)
        try {
            $start = $process.StartTime.ToUniversalTime()
            $image = Get-SamPathKey $process.MainModule.FileName
            if (!$image -or $process.HasExited) { return }
            $process.Refresh()
            if ($process.StartTime.ToUniversalTime() -eq $start -and !$process.HasExited) {
                @{ pid=$ProcessId; start=$start; image=$image }
            }
        } finally { $process.Dispose() }
    } catch {
        # A process can exit or become inaccessible while its metadata is queried.
        return
    }
}

function New-SamCorrelation {
    param([ValidateRange(1,65536)][int]$Capacity=4096, [ValidateRange(1,3600)][int]$WindowSeconds=300)
    @{
        capacity=$Capacity; window=[TimeSpan]::FromSeconds($WindowSeconds)
        identities=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
        files=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
        seen=[Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        pids=@{}; pidTargets=@{}; pinnedPid=$null; watermark=[datetime]::MinValue; sourceWatermarks=@{}; duplicates=[long]0; late=[long]0
        interleaved=[long]0; epoch=[long]0; evictions=[long]0; continuity=$true; pidFallbackAvailable=$true
    }
}

function Clear-SamCorrelation {
    param($State)
    $State.identities.Clear()
    $State.pids.Clear()
    $State.files.Clear()
    $State.epoch++
    $State.continuity = $false
    $State.pidFallbackAvailable = $true
}

function Set-SamCorrelationEntry {
    param($State, $Table, [string]$Key, $Value)
    $Table.Remove($Key)
    if ($Table.Count -ge $State.capacity) {
        if ([object]::ReferenceEquals($Table, $State.identities)) {
            $old = $Table[0]
            $set = $State.pids[$old.pid]
            $null = $set.Remove($old.key)
            if (!$set.Count) { $State.pids.Remove($old.pid) }
            $State.continuity = $false
            $State.pidFallbackAvailable = $false
        }
        $Table.RemoveAt(0)
        $State.evictions++
    }
    $Table.Add($Key, $Value)
}

function Test-SamDuplicate {
    param($State, $Event)
    $key = '{0}/{1}/{2}/{3}' -f $Event.source,$Event.generation,$Event.recordId,$Event.utc
    if ($State.seen.Contains($key)) { $State.duplicates++; return $true }
    Set-SamCorrelationEntry $State $State.seen $key $true
    return $false
}

function Test-SamLateEvent {
    param($State, $Event, [datetime]$Time=([datetimeoffset]::Parse($Event.utc).UtcDateTime))
    ($State.sourceWatermarks.ContainsKey($Event.source) -and $Time -lt $State.sourceWatermarks[$Event.source]) -or
        ($State.watermark - $Time -gt $State.window)
}

function Find-SamIdentity {
    param($State, [string]$Guid, $ProcessId, [string]$Image, [datetime]$Time)
    if ($Guid) {
        $item = $State.identities[$Guid]
        if ($null -ne $item -and $item.start -le $Time -and (!$item.end -or $item.end -gt $Time) -and
            (!$ProcessId -or $item.pid -eq $ProcessId) -and (!$Image -or [string]::Equals($item.image,$Image,[StringComparison]::OrdinalIgnoreCase))) { $item }
        return
    }
    if (!$State.pidFallbackAvailable -or !$ProcessId -or !$Image -or !$State.pids.ContainsKey($ProcessId)) { return }
    $keys = $State.pids[$ProcessId]
    # Include other images and unclosed lifetimes when checking ambiguity.
    if ($State.identities.Count -and $keys.Count) {
        $candidates = @(
            foreach ($key in $keys) {
                $item = $State.identities[$key]
                if ($item.start -le $Time -and (!$item.end -or $item.end -gt $Time)) { $item }
            }
        )
        if ($candidates.Count -eq 1 -and [string]::Equals($candidates[0].image,$Image,[StringComparison]::OrdinalIgnoreCase) -and
            $candidates[0].start -lt $Time -and (!$candidates[0].pidEnd -or $candidates[0].pidEnd -gt $Time) -and
            $Time - $candidates[0].start -le $State.window) { $candidates[0] }
    }
}

function Find-SamRecentlyEndedTarget {
    param($State, [string]$Guid, $ProcessId, [string]$Image, [datetime]$Time)
    if (!$Guid -or !$State.continuity) { return }
    $item = $State.identities[$Guid]
    if (!$item -or !$item.tags.Count -or !$item.guidEnd -or $item.end -ne $item.guidEnd -or
        $Time -lt $item.start -or [Math]::Abs(($Time - $item.guidEnd).TotalSeconds) -gt 3 -or
        ($ProcessId -and $item.pid -ne $ProcessId) -or
        ($Image -and ![string]::Equals($item.image,$Image,[StringComparison]::OrdinalIgnoreCase))) { return }
    foreach ($key in $State.pids[$item.pid]) {
        $otherStart = $State.identities[$key].start
        if ($otherStart -ge $item.guidEnd -and $otherStart -le $Time -and $key -ne $Guid) { return }
    }
    $item
}

function Update-SamCorrelation {
    param($State, $Event, [array]$Targets=@(), [switch]$PriorEpoch, [switch]$Targeted)
    $utc = [datetimeoffset]::Parse($Event.utc, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
    $processGuid = Get-SamField $Event processGuid
    $processId = Get-SamField $Event pid
    $image = Get-SamField $Event image
    $keyPath = Get-SamPathKey $image
    $late = Test-SamLateEvent $State $Event $utc
    $interleaved = !$late -and $utc -lt $State.watermark
    if (!$PriorEpoch) {
        if ($late) { $State.late++ } elseif ($interleaved) { $State.interleaved++ }
        if ($utc -gt $State.watermark) { $State.watermark = $utc }
        if (!$State.sourceWatermarks.ContainsKey($Event.source) -or $utc -gt $State.sourceWatermarks[$Event.source]) {
            $State.sourceWatermarks[$Event.source] = $utc
        }
    }
    $result = [ordered]@{
        confidence='UNKNOWN'; basis='no_verified_lifetime'; ancestry=@(); tags=@()
        directTags=@(); descendantTags=@()
        startUtc=$null; relation=$null; outOfOrder=$late -or $PriorEpoch; continuity=$State.continuity
        lineageUncertain=$false; pidLifetimeUncertain=$false
    }
    if ($Event.source -eq 'Procmon') {
        $result.basis = 'offline_process_name_and_pid_only'
        return [pscustomobject]$result
    }
    if ($PriorEpoch) {
        $result.basis = 'cursor_continuity_boundary'
        $result.continuity = $false
        return [pscustomobject]$result
    }
    $recentlyEnded = $null
    if ($Targeted -and $Event.operation -notin @('process_start','process_end') -and
        $State.watermark - $utc -le [TimeSpan]::FromSeconds(3)) {
        $recentlyEnded = Find-SamRecentlyEndedTarget $State $processGuid $processId $image $utc
        if (!$late -and $recentlyEnded -and $utc -lt $recentlyEnded.guidEnd) { $recentlyEnded = $null }
    }
    if ($late -and !$recentlyEnded) {
        # Historical rows are retained. A delayed lifecycle or mutation invalidates
        # cached inferences before any subsequent row can authorize an action.
        Clear-SamCorrelation $State
        $result.basis = 'outside_ordered_batch'
        $result.continuity = $false
        return [pscustomobject]$result
    }
    $pinnedMatch = $false
    $pinned = $State.pinnedPid
    if ($pinned -and $processId -eq $pinned.pid -and $utc -ge $pinned.start -and $utc -le [datetime]::UtcNow -and
        [string]::Equals($keyPath,$pinned.image,[StringComparison]::OrdinalIgnoreCase)) {
        $running = Get-SamRunningIdentity $processId
        $pinnedMatch = $running -and $running.start -eq $pinned.start -and
            [string]::Equals($running.image,$pinned.image,[StringComparison]::OrdinalIgnoreCase)
    }
    $incompleteStart = $Event.operation -eq 'process_start' -and (!$processId -or !$keyPath)
    $item = if ($recentlyEnded) { $recentlyEnded } else { Find-SamIdentity $State $processGuid $processId $image $utc }
    if (($incompleteStart -or ($Event.operation -eq 'process_end' -and !$processGuid)) -and $processId -and
        $State.pids.ContainsKey($processId)) {
        # An incomplete lifecycle record can limit PID fallback without
        # identifying which GUID lifetime ended.
        foreach ($priorKey in $State.pids[$processId]) {
            $prior = $State.identities[$priorKey]
            if ($prior.start -le $utc -and (!$prior.pidEnd -or $prior.pidEnd -gt $utc)) { $prior.pidEnd = $utc }
        }
    }
    if ($incompleteStart) {
        $result.basis = 'incomplete_process_start'
        foreach ($target in $Targets) {
            if ($processId -and $target.type -eq 'PID' -and $target.value -eq $processId -and !$State.pidTargets.ContainsKey($target.tag)) {
                $State.pidTargets[$target.tag] = $null
            }
        }
        if ($processGuid -and $State.identities.Contains($processGuid)) {
            Clear-SamCorrelation $State
            $result.continuity = $false
        }
        return [pscustomobject]$result
    }
    if ($Event.operation -eq 'process_start') {
        $key = $processGuid
        if (!$key) { $key = "pid:$processId/$($utc.Ticks)/$image" }
        $parentGuid = Get-SamField $Event parentProcessGuid
        $parentId = Get-SamField $Event parentPid
        $parentImage = Get-SamField $Event parentImage
        $parent = $null
        if ($parentGuid -and $parentGuid -ne $processGuid) {
            $parent = Find-SamIdentity $State $parentGuid $parentId $parentImage $utc
            if (!$parent -and $Targeted) {
                $parent = Find-SamRecentlyEndedTarget $State $parentGuid $parentId $parentImage $utc
            }
            if ($null -ne $parent -and $parent.start -ge $utc) { $parent = $null }
        }
        $selectorUncertain = $false
        $tags = @(foreach ($target in $Targets) {
            if (($target.type -eq 'Path' -and [string]::Equals($keyPath,$target.value,[StringComparison]::OrdinalIgnoreCase)) -or
                ($target.type -eq 'Directory' -and $keyPath.StartsWith($target.value + '\',[StringComparison]::OrdinalIgnoreCase)) -or
                ($target.type -eq 'SHA256' -and (Get-SamField $Event hashRole) -eq 'actor_image' -and (Get-SamField $Event sha256) -eq $target.value)) {
                $target.tag
            } elseif ($target.type -eq 'SHA256' -and ((Get-SamField $Event hashRole) -ne 'actor_image' -or !(Get-SamField $Event sha256))) {
                $selectorUncertain = $true
            } elseif ($target.type -eq 'Directory' -and $keyPath -match '[~\p{Cf}]') {
                $selectorUncertain = $true
            } elseif ($target.type -eq 'PID' -and $target.value -eq $processId) {
                if ($pinned -and $target.tag -eq 'cli-pid') {
                    if ($pinnedMatch) { $target.tag }
                } else {
                    if (!$State.pidTargets.ContainsKey($target.tag)) { $State.pidTargets[$target.tag] = $key }
                    if ($State.pidTargets[$target.tag] -eq $key) { $target.tag }
                    elseif ($null -eq $State.pidTargets[$target.tag]) { $selectorUncertain = $true }
                }
            }
        })
        $directTags = $tags
        $descendantTags = @()
        $ancestry = @()
        if ($null -ne $parent) {
            $descendantTags = @($parent.tags | Where-Object { $_ -notin $directTags })
            $tags = $directTags + $descendantTags
            $ancestry = @(
                [pscustomobject]@{ processGuid=$parent.key; pid=$parent.pid; image=$parent.image; startUtc=$parent.start.ToString('o') }
                $parent.ancestry | Select-Object -First 7
            )
        }
        if ($State.identities.Contains($key) -and $processGuid -and ($null -eq $item -or $item.start -ne $utc)) {
            Clear-SamCorrelation $State
            $result.basis = 'conflicting_process_guid'
            $result.continuity = $false
            return [pscustomobject]$result
        }
        if (!$State.identities.Contains($key)) {
            if ($State.pids.ContainsKey($processId)) {
                foreach ($priorKey in $State.pids[$processId]) {
                    $prior = $State.identities[$priorKey]
                    if ($prior.source -eq $Event.source -and $prior.start -lt $utc -and (!$prior.end -or $prior.end -gt $utc)) {
                        $prior.end = $utc
                    }
                }
            }
            $item = [pscustomobject]@{
                key=$key; pid=$processId; image=$image; start=$utc; end=$null; tags=$tags; ancestry=$ancestry; source=$Event.source
                directTags=$directTags; descendantTags=$descendantTags; guidEnd=$null
                pidEnd=$(if ($interleaved) { $utc })
                lineageUncertain=$selectorUncertain -or ($null -eq $parent -and ($parentId -or $parentGuid -or $parentImage)) -or
                    ($null -ne $parent -and $parent.lineageUncertain)
            }
            Set-SamCorrelationEntry $State $State.identities $key $item
            if (!$State.pids.ContainsKey($processId)) {
                $State.pids[$processId] = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
            $null = $State.pids[$processId].Add($key)
        }
        if (!$interleaved -and $State.files.Contains($keyPath)) {
            $file = $State.files[$keyPath]
            if ($file.utc -lt $utc -and $utc - $file.utc -le $State.window) {
                $result.relation = [pscustomobject]@{
                    confidence='MEDIUM'; basis='same_reported_path_and_order'; path=$keyPath
                    fileSource=$file.source; fileRecordId=$file.recordId; fileGeneration=$file.generation
                }
            }
        }
    }
    if ($null -ne $item) {
        $result.confidence = 'MEDIUM'
        $result.basis = 'unique_pid_image_lifetime'
        if ($processGuid) { $result.confidence = 'HIGH'; $result.basis = 'process_guid_lifetime' }
        if ($recentlyEnded) { $result.confidence = 'MEDIUM'; $result.basis = 'process_guid_recent_exit' }
        $result.tags = $item.tags
        $result.directTags = $item.directTags
        $result.descendantTags = $item.descendantTags
        $result.ancestry = $item.ancestry
        $result.lineageUncertain = $item.lineageUncertain
        $result.pidLifetimeUncertain = $processGuid -and $item.pidEnd -and $item.pidEnd -le $utc
        $result.startUtc = $item.start.ToString('o')
        if ($Event.operation -eq 'process_end' -and ($processGuid -or $item.source -eq $Event.source) -and
            (!$item.end -or $utc -lt $item.end)) {
            $item.end = $utc
            if ($processGuid) { $item.guidEnd = $utc }
        }
    } elseif ($processGuid) {
        $result.basis = 'provider_guid_without_verified_start'
    }
    if ($pinnedMatch -and 'cli-pid' -notin $result.tags) {
        $result.tags = @($result.tags) + 'cli-pid'
        $result.directTags = @($result.directTags) + 'cli-pid'
        if ($result.confidence -eq 'UNKNOWN') {
            $result.confidence = 'MEDIUM'
            $result.basis = 'running_pid_image_and_start'
            $result.startUtc = $pinned.start.ToString('o')
        }
    }
    $result.continuity = $State.continuity
    [pscustomobject]$result
}

function Add-SamArtifactObservation {
    param($State, $File)
    if ($File.outOfOrder -or $File.source -eq 'Procmon') { return }
    $path = Get-SamPathKey $File.originPath
    if (!$path) { return }
    if ($File.operation -eq 'file_delete_observed' -or $File.operation -eq 'audited_file_access') {
        # An audited access can obscure the version at a path. Do not link across it.
        $State.files.Remove($path)
    } elseif ($File.operation -in @('created_or_overwritten','pe_creation_detected')) {
        $value = @{ utc=[datetimeoffset]::Parse($File.utc).UtcDateTime; source=$File.source; recordId=$File.recordId; generation=$File.generation }
        if (!$State.files.Contains($path) -or $value.utc -ge $State.files[$path].utc) {
            Set-SamCorrelationEntry $State $State.files $path $value
        }
    }
}

Export-ModuleMember -Function Get-SamField,Get-SamPathKey,Test-SamPattern,Get-SamRunningIdentity,New-SamCorrelation,Clear-SamCorrelation,Test-SamDuplicate,Test-SamLateEvent,Update-SamCorrelation,Add-SamArtifactObservation
