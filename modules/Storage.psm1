Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Configuration.psm1') -ErrorAction Stop

function New-SamStorage {
    param($Config, [guid]$SessionId)
    Assert-SamDirectoryPath $Config.outputPath
    $folder = [IO.Path]::Combine($Config.outputPath, $SessionId.ToString('D'))
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($folder))
    if ($drive.AvailableFreeSpace -lt ($Config.reserveDiskBytes + 16384)) { throw 'Reserva de disco insuficiente.' }
    if ([IO.Directory]::Exists($folder)) { throw 'Colisão de sessão.' }
    $null = [IO.Directory]::CreateDirectory($folder)
    [pscustomobject]@{
        Folder=$folder; Drive=$drive; Config=$Config; Bytes=[long]0; ReportBytes=[long]0
        Encoding=[Text.UTF8Encoding]::new($false, $true)
        Tracks=@{
            events=[pscustomobject]@{ Index=0; Bytes=[long]0; Lines=[long]0; Stream=$null }
            health=[pscustomobject]@{ Index=0; Bytes=[long]0; Lines=[long]0; Stream=$null }
            'file-activity'=[pscustomobject]@{ Index=0; Bytes=[long]0; Lines=[long]0; Stream=$null }
            alerts=[pscustomobject]@{ Index=0; Bytes=[long]0; Lines=[long]0; Stream=$null }
            containment=[pscustomobject]@{ Index=0; Bytes=[long]0; Lines=[long]0; Stream=$null }
        }
    }
}

function Sync-SamStorage {
    param($Storage)
    foreach ($track in $Storage.Tracks.Values) {
        if ($null -ne $track.Stream) { $track.Stream.Flush($true) }
    }
}

function Close-SamStorage {
    param($Storage)
    $failed = $false
    foreach ($track in $Storage.Tracks.Values) {
        if ($null -eq $track.Stream) { continue }
        try { $track.Stream.Flush($true) } catch { $failed = $true }
        try { $track.Stream.Dispose() } catch { $failed = $true }
        $track.Stream = $null
    }
    if ($failed) { throw 'Falha de fechamento de log.' }
}

function Write-SamRecords {
    param($Storage, [Collections.IDictionary]$Records)
    $encoded = [ordered]@{}
    $total = 0L
    $largest = 0L
    foreach ($track in $Records.Keys) {
        if (!$Storage.Tracks.ContainsKey($track)) { throw 'Fluxo de saída inválido.' }
        $bytes = $Storage.Encoding.GetBytes((ConvertTo-Json -InputObject $Records[$track] -Depth 12 -Compress) + [char]10)
        $largest = [Math]::Max($largest, [long]$bytes.Length)
        $encoded[$track] = $bytes
        $total += $bytes.Length
    }
    Assert-SamWriteCapacity $Storage $total $largest
    foreach ($track in $encoded.Keys) { Write-SamEncodedLine $Storage $track $encoded[$track] }
}

function Assert-SamWriteCapacity {
    param($Storage, [long]$Total, [long]$Largest)
    $config = $Storage.Config
    if ($Largest -gt $config.maxFileBytes) { throw 'Limite de arquivo alcançado.' }
    if (($Storage.Bytes + $Total) -gt ($config.maxSessionBytes - 16384)) { throw 'Limite de sessão alcançado.' }
    if ($Storage.Drive.AvailableFreeSpace -lt ($config.reserveDiskBytes + $Total + 16384)) {
        throw 'Reserva de disco insuficiente.'
    }
}

function Write-SamEncodedLine {
    param($Storage, [string]$Track, [byte[]]$Bytes)
    $config = $Storage.Config
    $state = $Storage.Tracks[$Track]
    if ($null -eq $state.Stream -or ($state.Bytes + $bytes.Length) -gt $config.maxFileBytes) {
        if ($null -ne $state.Stream) {
            $state.Stream.Flush($true)
            $state.Stream.Dispose()
            $state.Stream = $null
            $state.Index++
        }
        $name = "$Track.jsonl"
        if ($state.Index) { $name = '{0}.{1:D4}.jsonl' -f $Track, $state.Index }
        $state.Stream = [IO.FileStream]::new((Join-Path $Storage.Folder $name), 'CreateNew', 'Write', 'Read')
        $state.Bytes = 0
    }
    $state.Stream.Write($bytes, 0, $bytes.Length)
    $state.Lines++
    $state.Bytes += $bytes.Length
    $Storage.Bytes += $bytes.Length
}

function Write-SamLine {
    param($Storage, [string]$Track, $Value)
    $records = [ordered]@{}
    $records[$Track] = $Value
    Write-SamRecords $Storage $records
}

function Write-SamReportFile {
    param($Storage, [ValidateSet('summary.json','summary.csv')][string]$Name, [string]$Content)
    $bytes = $Storage.Encoding.GetBytes($Content + [char]10)
    if (($Storage.ReportBytes + $bytes.Length) -gt 16384 -or
        ($Storage.Bytes + $Storage.ReportBytes + $bytes.Length) -gt $Storage.Config.maxSessionBytes -or
        $Storage.Drive.AvailableFreeSpace -lt ($Storage.Config.reserveDiskBytes + $bytes.Length)) {
        throw 'Reserva insuficiente para relatório.'
    }
    $temporary = Join-Path $Storage.Folder "$Name.tmp"
    $stream = [IO.FileStream]::new($temporary, 'CreateNew', 'Write', 'Read')
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    [IO.File]::Move($temporary, (Join-Path $Storage.Folder $Name))
    $Storage.ReportBytes += $bytes.Length
}

Export-ModuleMember -Function New-SamStorage,Write-SamLine,Write-SamRecords,Assert-SamWriteCapacity,Sync-SamStorage,Close-SamStorage,Write-SamReportFile
