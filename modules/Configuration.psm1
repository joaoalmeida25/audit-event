Set-StrictMode -Version Latest

function Get-SamSources {
    [ordered]@{
        Sysmon = @{ Channel = 'Microsoft-Windows-Sysmon/Operational'; Provider = 'Microsoft-Windows-Sysmon'; Ids = @(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,25,26,27,28,29,255) }
        Security = @{ Channel = 'Security'; Provider = @('Microsoft-Windows-Security-Auditing','Microsoft-Windows-Eventlog'); Ids = @(4688,4689,4697,4698,4702,4719,1102,5156,5157,4657,4663) }
        System = @{ Channel = 'System'; Provider = @('Service Control Manager','Microsoft-Windows-Eventlog'); Ids = @(7045,7036,104) }
        Defender = @{ Channel = 'Microsoft-Windows-Windows Defender/Operational'; Provider = 'Microsoft-Windows-Windows Defender'; Ids = @(1116,1117,5001,5007) }
        DNS = @{ Channel = 'Microsoft-Windows-DNS-Client/Operational'; Provider = 'Microsoft-Windows-DNS-Client'; Ids = @(3008) }
        PowerShell = @{ Channel = 'Microsoft-Windows-PowerShell/Operational'; Provider = 'Microsoft-Windows-PowerShell'; Ids = @(4103,4104,4105,4106) }
        PowerShellCore = @{ Channel = 'PowerShellCore/Operational'; Provider = 'PowerShellCore'; Ids = @(4103,4104,4105,4106) }
    }
}

function Resolve-SamLocalPath {
    param([string]$Path, [string]$Root, [switch]$Absolute)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 1024 -or $Path -match '[\x00-\x1f<>"|?*]' -or
        $Path -match '^[\\/]' -or ($Path -match ':' -and $Path -notmatch '^[A-Za-z]:[\\/][^:]*$')) {
        throw 'Caminho local inválido.'
    }
    if ($Path -notmatch '^[A-Za-z]:[\\/]') {
        if ($Absolute -or $Path -match '(^|[\\/])\.\.([\\/]|$)') { throw 'Caminho relativo inválido.' }
        $Path = [IO.Path]::Combine($Root, $Path)
    }
    foreach ($segment in ($Path.Substring(3) -split '[\\/]')) {
        if ($segment -match '[ .]$' -or $segment -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(\.|$)') { throw 'Segmento de caminho inválido.' }
    }
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -notin @('Fixed','Removable','Ram') -or !$drive.IsReady) { throw 'Volume local indisponível.' }
    $full
}

function Assert-SamDirectoryPath {
    param([string]$Path)
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    for ($directory = [IO.DirectoryInfo]::new($Path); $null -ne $directory; $directory = $directory.Parent) {
        $pending.Push($directory)
    }
    while ($pending.Count) {
        $directory = $pending.Pop()
        try { $attributes = [IO.File]::GetAttributes($directory.FullName) }
        catch [IO.FileNotFoundException] { break }
        catch [IO.DirectoryNotFoundException] { break }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'O diretório usa um ponto de nova análise.' }
        if (!($attributes -band [IO.FileAttributes]::Directory)) { throw 'O diretório coincide com um arquivo.' }
    }
}

function Get-SamConfig {
    param([string]$Root, [string]$ConfigPath, [string]$Mode, [string]$OutputPath, [object[]]$AdditionalTargets = @())
    if ($ConfigPath) { $path = Resolve-SamLocalPath $ConfigPath $Root }
    else { $path = Join-Path $Root 'config/default.json' }
    $info = [IO.FileInfo]::new($path)
    Assert-SamDirectoryPath $info.DirectoryName
    if (!$info.Exists -or $info.Length -gt 65536 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Arquivo de configuração ausente, muito grande ou redirecionado.'
    }
    $json = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
    $document = [System.Text.Json.JsonDocument]::Parse($json, [System.Text.Json.JsonDocumentOptions]::new())
    try {
        if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { throw 'A configuração deve ser um objeto JSON.' }
        $objects = @($document.RootElement)
        foreach ($property in $document.RootElement.EnumerateObject()) {
            if ($property.Name -ceq 'targets' -and $property.Value.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
                foreach ($target in $property.Value.EnumerateArray()) {
                    if ($target.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) { $objects += $target }
                }
            }
        }
        foreach ($object in $objects) {
            $names = @{}
            foreach ($property in $object.EnumerateObject()) {
                if ($names.ContainsKey($property.Name)) { throw 'Chave JSON duplicada.' }
                $names[$property.Name] = $true
            }
        }
    } finally { $document.Dispose() }
    $config = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    if ($config -isnot [pscustomobject]) { throw 'A configuração deve ser um objeto JSON.' }
    $limits = [ordered]@{
        pollMilliseconds = @(250,60000); healthSeconds = @(1,3600); batchSize = @(1,1024)
        maxSessionBytes = @(32768,1099511627776); maxFileBytes = @(1024,1073741824); reserveDiskBytes = @(0,1099511627776)
    }
    $keys = @('mode','outputPath','writeCsv','sources','offlineCriticalSources','targets') + @($limits.Keys)
    $properties = @($config.PSObject.Properties.Name)
    if ('schemaVersion' -cin $properties) {
        if (($config.schemaVersion -isnot [int] -and $config.schemaVersion -isnot [long]) -or $config.schemaVersion -ne 2) {
            throw 'Versão de configuração inválida.'
        }
        $keys += 'schemaVersion'
    }
    if ($properties.Count -ne $keys.Count -or @($properties | Where-Object { $_ -cnotin $keys }).Count) { throw 'Campos de configuração inválidos.' }
    if ('schemaVersion' -cnotin $properties) { Add-Member -InputObject $config -NotePropertyName schemaVersion -NotePropertyValue 2 }
    foreach ($key in $limits.Keys) {
        $value = $config.$key
        if (($value -isnot [int] -and $value -isnot [long]) -or $value -lt $limits[$key][0] -or $value -gt $limits[$key][1]) {
            throw "Valor inválido em $key."
        }
    }
    if ($config.maxFileBytes -gt ($config.maxSessionBytes - 16384) -or $config.writeCsv -isnot [bool]) {
        throw 'Limites de armazenamento ou opção CSV inválidos.'
    }
    $modes = @('Global','Hybrid','OfflineCritical','Targeted')
    if ($config.mode -isnot [string] -or $config.mode -cnotin $modes -or
        $config.outputPath -isnot [string] -or [string]::IsNullOrWhiteSpace($config.outputPath)) { throw 'Modo ou saída inválidos.' }
    if ($Mode) {
        if ($Mode -notin $modes) { throw 'Modo inválido.' }
        $config.mode = $modes -eq $Mode | Select-Object -First 1
    }
    if ($OutputPath) { $config.outputPath = $OutputPath }
    $config.outputPath = Resolve-SamLocalPath $config.outputPath $Root
    Assert-SamDirectoryPath $config.outputPath
    $known = @( (Get-SamSources).Keys )
    foreach ($key in @('sources','offlineCriticalSources')) {
        $names = $config.$key
        if ($names -isnot [array] -or !$names.Count -or $names.Count -gt $known.Count) { throw "Lista inválida em $key." }
        $seen = @{}
        foreach ($name in $names) {
            if ($name -isnot [string] -or $name -cnotin $known -or $seen.ContainsKey($name)) { throw "Fonte inválida ou duplicada em $key." }
            $seen[$name] = $true
        }
    }
    if ($config.mode -eq 'OfflineCritical') {
        foreach ($name in $config.offlineCriticalSources) {
            if ($name -cnotin $config.sources) { throw 'Uma fonte crítica ficou fora da lista de coleta.' }
        }
    }
    if ($config.targets -isnot [array] -or $config.targets.Count -gt 64) { throw 'Lista de alvos inválida.' }
    $config.targets = $config.targets + $AdditionalTargets
    if ($config.targets.Count -gt 64) { throw 'Limite de 64 alvos excedido.' }
    if ($config.mode -in @('Hybrid','Targeted') -and !$config.targets.Count) { throw "$($config.mode) requer pelo menos um alvo explícito." }
    $tags = @{}
    foreach ($target in $config.targets) {
        if ($target -isnot [pscustomobject] -or @($target.PSObject.Properties).Count -ne 3 -or
            @($target.PSObject.Properties.Name | Where-Object { $_ -cnotin @('tag','type','value') }).Count) { throw 'Campos de alvo inválidos.' }
        if ($target.tag -isnot [string] -or $target.tag -cnotmatch '^[A-Za-z0-9_-]{1,32}$' -or $tags.ContainsKey($target.tag)) {
            throw 'Tag de alvo inválida ou duplicada.'
        }
        if ($target.type -isnot [string]) { throw 'Tipo de alvo inválido.' }
        $tags[$target.tag] = $true
        switch -CaseSensitive ($target.type) {
            'Path' { if ($target.value -isnot [string]) { throw 'Alvo de caminho inválido.' }; $target.value = Resolve-SamLocalPath $target.value $Root -Absolute }
            'Directory' {
                if ($target.value -isnot [string] -or $target.value -notmatch '^[A-Za-z]:[\\/][^\\/]' -or
                    $target.value -match '[\\/]{2}|[~\p{Cf}]|(?:^|[\\/])(?:CONIN\$|CONOUT\$)(?:[.\\/]|$)') {
                    throw 'Alvo de diretório inválido.'
                }
                $target.value = (Resolve-SamLocalPath $target.value $Root -Absolute).TrimEnd('\')
                Assert-SamDirectoryPath $target.value
            }
            'SHA256' { if ($target.value -isnot [string] -or $target.value -notmatch '^[0-9a-f]{64}$') { throw 'Alvo SHA256 inválido.' } }
            'PID' { if (($target.value -isnot [int] -and $target.value -isnot [long]) -or $target.value -lt 1 -or $target.value -gt [uint32]::MaxValue) { throw 'Alvo PID inválido.' } }
            default { throw 'Tipo de alvo inválido.' }
        }
    }
    $config
}

Export-ModuleMember -Function Get-SamConfig,Get-SamSources,Resolve-SamLocalPath,Assert-SamDirectoryPath
