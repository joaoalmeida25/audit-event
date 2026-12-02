Set-StrictMode -Version Latest
$script:SamVersion = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '../VERSION') -Raw).Trim()

function Get-SamDashboardLines {
    param([string]$Mode, [bool]$Demo, [TimeSpan]$Elapsed, $Rows,
        [long]$Events, $Storage, $Health, [string]$State, $Files, $Detection, $Containment,
        [string]$IsolationWarning, [string]$LastPath, [bool]$ShowFilePaths, $Selection)
    $label = $Mode
    if ($Demo) { $label = "DEMO SINTÉTICA ($Mode)" }
    $line = 'Audit Event | {0} | {1} | {2:n1}s | eventos {3} | logs {4:n2} MiB | livre {5:n0} MiB' -f
        $label, $State, $Elapsed.TotalSeconds, $Events, ($Storage.Bytes / 1MB), ($Storage.Drive.AvailableFreeSpace / 1MB)
    $sources = ($Rows | ForEach-Object {
        '{0}={1}/{2} fila={3} erros={4} lacunas={5} resets={6}' -f $_.source,$_.channelStatus,$_.status,$_.backlog,$_.errors,$_.gaps,$_.resets
    }) -join ' | '
    $hostState = 'Sysmon {0} | Defender {1} | Firewall {2}/{3}/{4} (domínio/privado/público) | Rede {5}' -f
        $Health.sysmonService, $Health.defenderRealtime, $Health.firewall.Domain, $Health.firewall.Private, $Health.firewall.Public, $Health.network.status
    $line
    if ($sources) { $sources }
    if ($State -eq 'CSV OFFLINE') { 'Procmon=CSV OFFLINE | atribuição por nome/PID não verificada' }
    else { $hostState }
    if ($Selection) { Get-SamSelectionMessages $Selection }
    if ($Files) {
        $operations = ($Files.byOperation.GetEnumerator() | Sort-Object Key | ForEach-Object { '{0}={1}' -f $_.Key,$_.Value }) -join ' '
        $categories = ($Files.byClassification.GetEnumerator() | Sort-Object Key | ForEach-Object { '{0}={1}' -f $_.Key,$_.Value }) -join ' '
        'Atividades de arquivo {0} | operações {1} | categorias {2} | atribuição desconhecida {3} | com alvo {4} | execuções relacionadas {5}' -f
            $Files.observed,$operations,$categories,$Files.unattributed,$Files.targeted,$Files.linkedExecutions
        if ($Files.filterTag) { 'Filtro {0} | atividades atribuídas {1}' -f $Files.filterTag,$Files.filterMatches }
    }
    if ($Detection) {
        $recent = ($Detection.recent.ToArray() | ForEach-Object { '{0}/{1}/{2}' -f $_.ruleId,$_.category,$_.severity }) -join ' '
        'Alertas correspondentes {0} | limitados {1} | últimos {2}' -f $Detection.matched,$Detection.throttled,$recent
    }
    if ($Containment) {
        'Contenção {0} | tentativas {1} | falhas {2}' -f $Containment.mode,$Containment.attempted,$Containment.failed
        if ($Containment.blocked) { 'Execução de contenção bloqueada ' + $Containment.blocked }
    }
    if ($ShowFilePaths -and $LastPath) { 'Último caminho observado ' + ($LastPath -replace '[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '?') }
    if ($IsolationWarning) { $IsolationWarning }
    'Cobertura parcial. Sem garantia de segurança.'
}

function Get-SamSelectionMessages {
    param($Selection)
    if ($Selection.tailReady) { 'Cursores inicializados. Monitoramento global parcial e somente alertas.' }
    else { 'Inicialização dos cursores incompleta. Aguarde antes de iniciar os alvos.' }
    if ($Selection.filterStatus -eq 'UNCERTAIN') { 'Filtro com cobertura incerta. Evidências incertas relevantes são retidas.' }
    'Eventos globais {0} | retidos {1} | filtrados {2} | sem gravação {3}' -f
        $Selection.globalEvents,$Selection.retainedEvents,$Selection.droppedEvents,$Selection.unwrittenEvents
    'Arquivos globais {0} | retidos {1} | filtrados {2} | sem gravação {3}' -f
        $Selection.globalFiles,$Selection.retainedFiles,$Selection.droppedFiles,$Selection.unwrittenFiles
}

# Custom rule reasons may contain operator data. Only display bundled reason text.
$script:DashboardReasons = @{}
$defaultRulesPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'rules/default.json'
if (Test-Path -LiteralPath $defaultRulesPath -PathType Leaf) {
    try {
        foreach ($rule in (Get-Content -LiteralPath $defaultRulesPath -Raw -Encoding utf8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).rules) {
            $script:DashboardReasons[$rule.id] = $rule.reason
        }
    } catch {}
}

function Get-SamDashboardField {
    param($InputObject, [string]$Name)
    if ($InputObject -is [System.Collections.IDictionary]) { return $InputObject[$Name] }
    if ($null -ne $InputObject -and $InputObject.PSObject.Properties[$Name]) {
        $InputObject.PSObject.Properties[$Name].Value
    }
}

function Protect-SamDashboardText {
    param([string]$Text)
    $Text -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?'
}

function Get-SamDashboardLabel {
    param([hashtable]$Labels, [string]$Value, [string]$Fallback)
    if ($Labels.ContainsKey($Value)) { return $Labels[$Value] }
    $Fallback
}

function Get-SamDashboardOperationalMessage {
    param($Alert)
    $evidence = Get-SamDashboardField $Alert evidence
    $code = Get-SamDashboardField $evidence code
    if ($code -is [string]) {
        # Exact codes emitted by Monitor.psm1 for monitor_health.
        switch -CaseSensitive ($code) {
            'sysmon_service_unhealthy' { return 'Disponibilidade do serviço do Sysmon não confirmada. Verifique a instalação e o estado do serviço.' }
            'source_Sysmon' { return 'Leitura do canal do Sysmon indisponível ou degradada. Verifique a habilitação e o acesso ao canal.' }
            'source_Security' { return 'Leitura do canal Security indisponível ou com erros. Verifique se o Audit Event está em execução administrativa e se o canal está legível.' }
            'source_DNS' { return 'Coleta do canal DNS indisponível ou degradada. Verifique se o canal operacional do cliente DNS está habilitado e legível.' }
            'source_System' { return 'Leitura do canal System indisponível ou degradada. Verifique o acesso ao canal.' }
            'source_Defender' { return 'Leitura do canal do Microsoft Defender indisponível ou degradada. Verifique a habilitação e o acesso ao canal.' }
            'source_PowerShell' { return 'Leitura do canal PowerShell indisponível ou degradada. Verifique a habilitação e o acesso ao canal.' }
            'defender_realtime_unhealthy' { return 'Proteção em tempo real do Microsoft Defender sem confirmação de atividade. Verifique o estado da proteção.' }
            'firewall_profile_unhealthy:Domain' { return 'Firewall do perfil de domínio sem confirmação de atividade. Verifique o estado do perfil.' }
            'firewall_profile_unhealthy:Private' { return 'Firewall do perfil privado sem confirmação de atividade. Verifique o estado do perfil.' }
            'firewall_profile_unhealthy:Public' { return 'Firewall do perfil público sem confirmação de atividade. Verifique o estado do perfil.' }
            'monitor_state_recheck_failed' { return 'A verificação do estado do monitor bloqueou a contenção automática. Revise as fontes e os controles antes de avaliar a contenção manual.' }
            'storage_failure' { return 'Falha no armazenamento dos registros. Verifique o espaço livre e o acesso ao destino de gravação.' }
            'procmon_import_invalid_or_limit' { return 'Falha na importação do CSV do Procmon. Verifique o formato do arquivo e os limites de importação.' }
            'runtime_failure' { return 'Falha durante a execução do monitor. Revise o estado da sessão e os diagnósticos disponíveis.' }
        }
    }
    'Falha operacional do monitor. Verifique o estado da sessão e os diagnósticos disponíveis.'
}

function Get-SamDashboardCellCount {
    param([string]$Text)
    # Reserve two cells for characters outside ASCII and the Portuguese alphabet.
    $Text.Length + [regex]::Matches($Text, '[^\x20-\x7eÀ-ÖØ-öø-ÿ─│┌├└┐┤┘•]').Count
}

function Format-SamDashboardLine {
    param([string]$Text, [ConsoleColor]$Color, [int]$Limit, [switch]$Clip)
    $safe = Protect-SamDashboardText $Text
    if ($Clip) {
        if ((Get-SamDashboardCellCount $safe) -gt $Limit) {
            $suffix = '.' * [Math]::Min(3, $Limit)
            $prefix = ''
            $elements = [Globalization.StringInfo]::GetTextElementEnumerator($safe)
            while ($elements.MoveNext()) {
                $next = $prefix + $elements.GetTextElement()
                if ((Get-SamDashboardCellCount $next) -gt ($Limit - $suffix.Length)) { break }
                $prefix = $next
            }
            $safe = $prefix + $suffix
        }
        [pscustomobject]@{ Text=$safe; Color=$Color }
        return
    }
    $line = ''
    # Keep a numeric value with its label and unit when wrapping prose.
    foreach ($token in [regex]::Matches($safe, '\S+(?: +[0-9][0-9.,]*(?: +MiB)?(?= |$))?')) {
        $word = $token.Value
        $candidate = "$line $word".Trim()
        if ((Get-SamDashboardCellCount $candidate) -le $Limit) {
            $line = $candidate
            continue
        }
        if ($line) { [pscustomobject]@{ Text=$line; Color=$Color } }
        $line = ''
        $elements = [Globalization.StringInfo]::GetTextElementEnumerator($word)
        while ($elements.MoveNext()) {
            $element = $elements.GetTextElement()
            if ((Get-SamDashboardCellCount $element) -gt $Limit) { $element = '?' }
            if ((Get-SamDashboardCellCount ($line + $element)) -gt $Limit) {
                [pscustomobject]@{ Text=$line; Color=$Color }
                $line = ''
            }
            $line += $element
        }
    }
    if ($line) { [pscustomobject]@{ Text=$line; Color=$Color } }
}

function New-SamDashboardLine {
    param([AllowEmptyString()][string]$Text, [ConsoleColor]$Color = 'Gray')
    [pscustomobject]@{ Text=$Text; Color=$Color }
}

function Write-SamDashboardText {
    param([string]$Text, [ConsoleColor]$Color, [int]$Limit, [string]$Indent = '  ', [switch]$Clip)
    foreach ($line in (Format-SamDashboardLine $Text $Color ($Limit - $Indent.Length) -Clip:$Clip)) {
        New-SamDashboardLine ($Indent + $line.Text) $line.Color
    }
}

function Write-SamDashboardSection {
    param([string]$Title, [int]$Limit)
    New-SamDashboardLine ''
    Write-SamDashboardText $Title Cyan $Limit
}

function Write-SamDashboardPair {
    param([string]$Left, [string]$Right, [ConsoleColor]$Color, [int]$Limit)
    $column = [Math]::Max(31, (Get-SamDashboardCellCount $Left) + 3)
    if ($Right -and $column + (Get-SamDashboardCellCount $Right) + 2 -le $Limit) {
        $padding = $column - (Get-SamDashboardCellCount $Left)
        New-SamDashboardLine ('  ' + $Left + (' ' * $padding) + $Right) $Color
    } else {
        Write-SamDashboardText $Left $Color $Limit
        if ($Right) { Write-SamDashboardText $Right $Color $Limit }
    }
}

function Get-SamDashboardCount {
    param($Data, [string]$Name)
    $value = Get-SamDashboardField $Data $Name
    if ($null -eq $value) { return '-' }
    [string]$value
}

function New-SamDashboardTableLine {
    param([string[]]$Cells, [int[]]$Columns, [ConsoleColor]$Color)
    $padded = for ($i = 0; $i -lt $Columns.Count; $i++) {
        $Cells[$i].PadRight($Columns[$i])
    }
    New-SamDashboardLine ('  ' + ($padded -join ' ').TrimEnd()) $Color
}

function Get-SamDashboardFrame {
    param([string]$Mode, [bool]$Demo, [TimeSpan]$Elapsed, $Rows,
        [long]$Events, $Storage, $Health, [string]$State, $Files, $Detection, $Containment,
        [string]$IsolationWarning, [string]$LastPath, [bool]$ShowFilePaths, [int]$Width=80, $Selection)

    $limit = [Math]::Max(10, $Width - 2)
    $offline = $State -eq 'CSV OFFLINE'
    $recent = @(Get-SamDashboardField $Detection recent | Select-Object -Last 5)
    $critical = @($recent | Where-Object { $_.severity -eq 'CRITICAL' }).Count -gt 0
    $hasWarning = $IsolationWarning -or @($recent | Where-Object { Get-SamDashboardField $_ isolationWarning }).Count -gt 0
    $statuses = @{
        UNKNOWN='Desconhecido'; DEGRADED='Degradado'; SIMULATED='Simulado'
        AVAILABLE='Disponível'; INACCESSIBLE='Inacessível'; READABLE='Legível'
        ENABLED='Ativado'; DISABLED='Desativado'; RUNNING='Em execução'; NOT_RUNNING='Parado'
        NOT_FOUND_BY_STANDARD_NAME='Serviço não localizado pelo nome padrão'
        ACTIVE='Interface ou rota ativa'; NO_ACTIVE_LINK_OR_ROUTE='Sem interface ou rota ativa'
    }
    $sourceNames = @{
        Sysmon='Sysmon'; Security='Segurança Windows'; System='Sistema'
        Defender='Microsoft Defender'; DNS='DNS'; PowerShell='PowerShell'
    }
    $operations = [ordered]@{
        file_created_confirmed='Criação confirmada'
        file_created_reported='Criação reportada'
        file_created_inferred='Criação inferida'
        created_or_overwritten='Criação/sobrescrita'
        file_open_or_create_unknown='Abertura ou criação ambígua'
        file_open_or_create_attempt='Tentativa de abertura ou criação'
        file_opened_reported='Abertura reportada'
        file_overwritten_reported='Sobrescrita reportada'
        file_overwritten_inferred='Sobrescrita inferida'
        file_superseded_reported='Substituição reportada'
        file_read_reported='Leitura reportada'
        file_read_attempt='Tentativa de leitura'
        file_write_reported='Escrita reportada'
        file_write_attempt='Tentativa de escrita'
        file_rename_reported='Renomeação reportada'
        file_rename_attempt='Tentativa de renomeação'
        file_delete_observed='Exclusão observada'
        file_delete_mark_reported='Marcação para exclusão reportada'
        file_disposition_reported='Disposição de arquivo reportada'
        file_disposition_attempt='Tentativa de alterar disposição'
        file_creation_time_changed='Data de criação alterada'
        alternate_stream_observed='Fluxo alternativo observado'
        pe_creation_detected='Criação de executável detectada'
        pe_creation_blocked='Criação de executável bloqueada'
        file_shredding_blocked='Destruição de arquivo bloqueada'
        image_load='Carga de imagem'
        driver_load='Carga de driver'
        artifact_execution_correlated='Execução correlacionada'
        audited_file_access='Acesso a arquivo auditado'
        audited_object_type_unknown='Acesso auditado a objeto de tipo desconhecido'
    }

    $session = if ($Demo -and $State -ne 'CSV OFFLINE') { 'DEMONSTRAÇÃO SINTÉTICA' } else { $State }
    $time = '{0:00}:{1:00}:{2:00}' -f [Math]::Floor($Elapsed.TotalHours),$Elapsed.Minutes,$Elapsed.Seconds
    $headingColor = if ($State -eq 'BLOQUEADO') { 'Red' } elseif ($Demo) { 'Blue' } else { 'Gray' }
    $border = '+' + ('-' * ($limit - 2)) + '+'
    New-SamDashboardLine $border Cyan
    $headingWidth = $limit - 5
    $headingRows = @(
        Format-SamDashboardLine 'AUDIT EVENT' Cyan $headingWidth
        $sessionLine = Protect-SamDashboardText "$session   |   $Mode   |   $time"
        if ((Get-SamDashboardCellCount $sessionLine) -le $headingWidth) {
            New-SamDashboardLine $sessionLine $headingColor
        } else {
            Format-SamDashboardLine $session $headingColor $headingWidth
            Format-SamDashboardLine "$Mode | $time" Gray $headingWidth
        }
        if ($offline -and $Demo) { Format-SamDashboardLine 'DEMONSTRAÇÃO SINTÉTICA' Blue $headingWidth }
        if ($Demo -and $State -eq 'BLOQUEADO') { Format-SamDashboardLine $State Red $headingWidth }
    )
    foreach ($line in $headingRows) {
        $padding = [Math]::Max(0, $limit - 4 - (Get-SamDashboardCellCount $line.Text))
        New-SamDashboardLine ('|  ' + $line.Text + (' ' * $padding) + '|') $line.Color
    }
    New-SamDashboardLine $border Cyan

    if ($critical -or $hasWarning) {
        New-SamDashboardLine ''
        $standardWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
        $networkStatus = Get-SamDashboardField (Get-SamDashboardField $Health network) status
        if ($Mode -in @('Global','Targeted') -and $networkStatus -ne 'NO_ACTIVE_LINK_OR_ROUTE') {
            Write-SamDashboardText 'CRÍTICO - Se já houver isolamento físico, mantenha-o e não reconecte. A decisão de reconexão é externa ao Audit Event.' Red $limit
        } else {
            Write-SamDashboardText "CRÍTICO - Não reconecte. $standardWarning" Red $limit
        }
        if ($IsolationWarning -and $IsolationWarning -ne $standardWarning) {
            Write-SamDashboardText $IsolationWarning Red $limit
        }
    }

    Write-SamDashboardSection 'RESUMO DA SESSÃO' $limit
    if ($Selection) {
        foreach ($message in Get-SamSelectionMessages $Selection) { Write-SamDashboardText $message Gray $limit }
    }
    $metrics = [ordered]@{
        EVENTOS = [string]$Events
        ARQUIVOS = Get-SamDashboardCount $Files observed
        ALERTAS = Get-SamDashboardCount $Detection emitted
    }
    $metricWidth = [int][Math]::Floor(($limit - 2) / 3)
    if ($metricWidth -ge 18 -and @($metrics.Values | Where-Object { $_.Length -ge $metricWidth }).Count -eq 0) {
        New-SamDashboardLine ('  ' + (($metrics.Keys | ForEach-Object { $_.PadRight($metricWidth) }) -join '').TrimEnd()) Gray
        New-SamDashboardLine ('  ' + (($metrics.Values | ForEach-Object { $_.PadLeft([Math]::Max(5, $_.Length)).PadRight($metricWidth) }) -join '').TrimEnd()) White
    } else {
        foreach ($metric in $metrics.GetEnumerator()) {
            Write-SamDashboardText "$($metric.Key): $($metric.Value)" White $limit
        }
    }
    if ($Detection) {
        $matched = Get-SamDashboardCount $Detection matched
        $limited = Get-SamDashboardCount $Detection throttled
        if ($matched -ne '0' -or $limited -ne '0' -or $metrics['ALERTAS'] -ne '0') {
            Write-SamDashboardPair "Alertas correspondentes: $matched" "Alertas limitados: $limited" Gray $limit
        }
    }
    $pt = [Globalization.CultureInfo]::GetCultureInfo('pt-BR')
    $bytes = Get-SamDashboardField $Storage Bytes
    $free = Get-SamDashboardField (Get-SamDashboardField $Storage Drive) AvailableFreeSpace
    $logsText = if ($null -eq $bytes) { 'Logs: -' } else { 'Logs: ' + ($bytes / 1MB).ToString('N2', $pt) + ' MiB' }
    $diskText = if ($null -eq $free) { 'Disco livre: -' } else { 'Disco livre: ' + ($free / 1MB).ToString('N0', $pt) + ' MiB' }
    if ((Get-SamDashboardCellCount "$logsText   |   $diskText") + 2 -le $limit) {
        New-SamDashboardLine "  $logsText   |   $diskText"
    } else {
        Write-SamDashboardText $logsText Gray $limit
        Write-SamDashboardText $diskText Gray $limit
    }

    Write-SamDashboardSection 'FONTES DE MONITORAMENTO' $limit
    if ($offline) {
        Write-SamDashboardText 'Procmon (CSV)' Gray $limit
        Write-SamDashboardText 'Atribuição por nome/PID não verificada.' Yellow $limit
    }
    if (!$offline -and !$Rows) { Write-SamDashboardText 'Fontes indisponíveis.' Yellow $limit }

    $columns = @(22, 12, 12, 4, 5, 7)
    $headers = @('Fonte', 'Canal', 'Leitura', 'Fila', 'Erros', 'Lacunas', 'Resets')
    $table = $Width -ge 78
    $showResets = $limit -ge 81
    if ($showResets) { $columns += 6 }
    if ($table -and $Rows) { New-SamDashboardTableLine $headers $columns Cyan }
    foreach ($row in $Rows) {
        $name = $sourceNames[$row.source]
        if (!$name) { $name = 'Fonte desconhecida' }
        $channel = Get-SamDashboardLabel $statuses $row.channelStatus 'Desconhecido'
        $reading = Get-SamDashboardLabel $statuses $row.status 'Desconhecido'
        $simulated = $row.status -eq 'SIMULATED' -and $row.channelStatus -eq 'SIMULATED'
        $backlog = Get-SamDashboardField $row backlog
        $queue = if (($simulated -and !$backlog) -or $null -eq $backlog) { '-' } elseif ($backlog) { 'sim' } else { 'não' }
        $errors = Get-SamDashboardCount $row errors
        $gaps = Get-SamDashboardCount $row gaps
        $resets = Get-SamDashboardCount $row resets
        $sourceColor = if ($row.channelStatus -eq 'INACCESSIBLE') { 'Red' }
        elseif ($backlog -or $errors -notin @('0','-') -or $gaps -notin @('0','-') -or $resets -notin @('0','-') -or
            (!$simulated -and ($row.channelStatus -ne 'AVAILABLE' -or $row.status -ne 'READABLE'))) { 'Yellow' }
        elseif ($simulated) { 'Blue' } else { 'Gray' }
        $cells = @($name, $channel, $reading, $queue, $errors, $gaps, $resets)
        if ($table) {
            for ($i = 0; $i -lt $columns.Count; $i++) {
                if ($cells[$i].Length -gt $columns[$i]) { $cells[$i] = '*' }
            }
            New-SamDashboardTableLine $cells $columns $sourceColor
            $details = for ($i = 0; $i -lt $columns.Count; $i++) {
                if ($cells[$i] -eq '*') { $i }
            }
            $values = @($name, $channel, $reading, $queue, $errors, $gaps, $resets)
            foreach ($i in $details) {
                Write-SamDashboardText "$($headers[$i]): $($values[$i])" $sourceColor $limit '    '
            }
            if (!$showResets -and $resets -notin @('0','-')) {
                Write-SamDashboardText "${name}: resets $resets" Yellow $limit '    '
            }
        } else {
            $status = "Canal $channel | Leitura $reading"
            if ((Get-SamDashboardCellCount "${name}: $status") + 2 -le $limit) {
                New-SamDashboardLine "  ${name}: $status" $sourceColor
            } else {
                New-SamDashboardLine "  $name" $sourceColor
                if ((Get-SamDashboardCellCount $status) + 4 -le $limit) {
                    New-SamDashboardLine "    $status" $sourceColor
                } else {
                    New-SamDashboardLine "    Canal $channel" $sourceColor
                    New-SamDashboardLine "    Leitura $reading" $sourceColor
                }
            }
            $counts = "Fila $queue   Erros $errors   Lacunas $gaps"
            if ((Get-SamDashboardCellCount $counts) + 4 -le $limit) {
                New-SamDashboardLine "    $counts" $sourceColor
            } else {
                foreach ($count in "Fila $queue", "Erros $errors", "Lacunas $gaps") {
                    New-SamDashboardLine "    $count" $sourceColor
                }
            }
            if ($resets -notin @('0','-')) { New-SamDashboardLine "    Resets $resets" Yellow }
        }
    }

    if (!$offline) {
        Write-SamDashboardSection 'CONTROLES DO WINDOWS' $limit
        $profiles = Get-SamDashboardField $Health firewall
        $controls = [ordered]@{
            Defender = Get-SamDashboardField $Health defenderRealtime
            Sysmon = Get-SamDashboardField $Health sysmonService
            'Firewall domínio' = Get-SamDashboardField $profiles Domain
            'Firewall privado' = Get-SamDashboardField $profiles Private
            'Firewall público' = Get-SamDashboardField $profiles Public
            Rede = Get-SamDashboardField (Get-SamDashboardField $Health network) status
        }
        if ($controls.Defender -eq 'SIMULATED' -and $controls.Sysmon -eq 'SIMULATED') {
            Write-SamDashboardPair 'Defender: Simulado' 'Sysmon: Simulado' Blue $limit
            $controls.Remove('Defender')
            $controls.Remove('Sysmon')
        }
        if ($controls['Firewall domínio'] -eq 'SIMULATED' -and $controls['Firewall privado'] -eq 'SIMULATED' -and
            $controls['Firewall público'] -eq 'SIMULATED' -and $limit -ge 44) {
            New-SamDashboardLine '  Firewall: Dom Sim. | Priv Sim. | Pub Sim.' Blue
            foreach ($profileName in 'Firewall domínio', 'Firewall privado', 'Firewall público') { $controls.Remove($profileName) }
        }
        foreach ($control in $controls.GetEnumerator()) {
            $value = [string]$control.Value
            $label = Get-SamDashboardLabel $statuses $value 'Desconhecido'
            if ($control.Key -eq 'Rede' -and $value -eq 'SIMULATED') { $label = 'Simulada' }
            $color = if ($value -eq 'SIMULATED') { 'Blue' }
            elseif (!$Demo -and $value -in @('ENABLED','RUNNING')) { 'Green' }
            elseif ($value -in @('ACTIVE','ENABLED','RUNNING')) { 'Gray' } else { 'Yellow' }
            Write-SamDashboardText "$($control.Key): $label" $color $limit
        }
    }

    if ($Files -or ($ShowFilePaths -and $LastPath)) {
        Write-SamDashboardSection 'ATIVIDADES DE ARQUIVOS' $limit
    }
    if ($Files) {
        $byOperation = Get-SamDashboardField $Files byOperation
        $primary = @('created_or_overwritten','file_write_reported','file_rename_reported','file_delete_observed')
        $primaryLines = foreach ($key in $primary) {
            $count = Get-SamDashboardCount $byOperation $key
            if ($count -eq '-' -and $byOperation -is [Collections.IDictionary] -and !$byOperation.Contains('[outros]')) { $count = '0' }
            "$($operations[$key]): $count"
        }
        Write-SamDashboardPair $primaryLines[0] $primaryLines[1] Gray $limit
        Write-SamDashboardPair $primaryLines[2] $primaryLines[3] Gray $limit
        $unattributed = Get-SamDashboardCount $Files unattributed
        $targeted = Get-SamDashboardCount $Files targeted
        $linked = Get-SamDashboardCount $Files linkedExecutions
        Write-SamDashboardPair "Atribuição desconhecida: $unattributed" "Relacionadas ao alvo: $targeted" Gray $limit
        Write-SamDashboardText "Execuções relacionadas: $linked" Gray $limit
        $shown = 0
        $additional = @($operations.GetEnumerator() | Where-Object { $_.Key -notin $primary })
        foreach ($operation in $additional) {
            $count = Get-SamDashboardCount $byOperation $operation.Key
            if ($count -in @('0','-')) { continue }
            $priority = $operation.Key -in @('file_created_reported','file_created_inferred','file_delete_mark_reported') -or
                $operation.Key.EndsWith('_attempt', [StringComparison]::Ordinal)
            if ($shown -lt 8 -or $priority) {
                Write-SamDashboardText "$($operation.Value): $count" Gray $limit
                $shown++
            }
        }
        $nonzero = 0
        if ($byOperation -is [Collections.IDictionary]) {
            $nonzero = @($byOperation.Keys | Where-Object { $_ -notin $primary -and $byOperation[$_] }).Count
        }
        if ($nonzero -gt $shown) {
            Write-SamDashboardText 'Outras categorias de operação no relatório.' Gray $limit
        }
        $filter = Get-SamDashboardField $Files filterTag
        if ($filter) {
            Write-SamDashboardText "Atividades atribuídas ao filtro: $(Get-SamDashboardCount $Files filterMatches)" Gray $limit
            Write-SamDashboardText "Filtro $filter" Gray $limit -Clip
        }
    }
    if ($ShowFilePaths -and $LastPath) { Write-SamDashboardText "Último caminho $LastPath" Gray $limit -Clip }

    if ($Detection -or $Containment) { Write-SamDashboardSection 'ALERTAS RECENTES' $limit }
    if ($Detection) {
        if (!$recent.Count) { Write-SamDashboardText 'Nenhum alerta recente.' Gray $limit }
        $severities = @{ CRITICAL='CRÍTICO'; HIGH='ALTO'; MEDIUM='MÉDIO'; LOW='BAIXO'; INFO='INFORMATIVO' }
        $categories = @{ network='Rede'; health='Estado do monitor'; access='Acesso'; execution='Execução'; persistence='Persistência'; file='Arquivo' }
        for ($index = $recent.Count - 1; $index -ge 0; $index--) {
            $alert = $recent[$index]
            $severity = Get-SamDashboardLabel $severities $alert.severity 'Desconhecida'
            $category = Get-SamDashboardLabel $categories $alert.category 'Categoria desconhecida'
            $color = if ($alert.severity -eq 'CRITICAL') { 'Red' } elseif ($alert.severity -in @('HIGH','MEDIUM')) { 'Yellow' } else { 'Gray' }
            $id = if ($alert.ruleId -cmatch '\ASAM-[A-Z]+-[0-9]{3}\z' -and $alert.ruleId.Length -le 24) { $alert.ruleId } else { 'ID indisponível' }
            if ($id -ceq 'SAM-OPS-003') { $category = 'Falha operacional' }
            $timestamp = [DateTimeOffset]::MinValue
            $utc = Get-SamDashboardField $alert utc
            $when = ''
            if ($utc -and [DateTimeOffset]::TryParse([string]$utc, [ref]$timestamp)) {
                $when = ' | ' + $timestamp.UtcDateTime.ToString('HH:mm:ss') + ' UTC'
            }
            Write-SamDashboardText "$id | $severity" $color $limit
            Write-SamDashboardText "$category$when" $color $limit '    '
            if ($id -ceq 'SAM-OPS-003') {
                Write-SamDashboardText (Get-SamDashboardOperationalMessage $alert) $color $limit '    '
            } else {
                $reason = Get-SamDashboardField $alert reason
                if ($reason -and $reason -ceq $script:DashboardReasons[$id]) {
                    Write-SamDashboardText $reason $color $limit '    '
                }
            }
        }
    }
    if ($Containment) {
        $color = if ($Containment.blocked) { 'Red' } elseif ($Containment.failed) { 'Yellow' }
        elseif ($Containment.mode -eq 'SIMULADA') { 'Blue' } else { 'Gray' }
        $modeText = "Contenção: $($Containment.mode)"
        $attemptText = "Tentativas: $($Containment.attempted)"
        $failedText = "Falhas: $($Containment.failed)"
        $summary = "$modeText   |   $attemptText   |   $failedText"
        if ((Get-SamDashboardCellCount $summary) + 2 -le $limit) {
            New-SamDashboardLine "  $summary" $color
        } else {
            Write-SamDashboardText $modeText $color $limit
            Write-SamDashboardPair $attemptText $failedText $color $limit
        }
        if ($Containment.blocked) {
            $reasons = @{
                correlation_continuity_lost='continuidade da correlação perdida'
                monitor_state_uncertain='estado do monitor incerto'
                session_limit='limite da sessão atingido'
            }
            $reason = Get-SamDashboardLabel $reasons $Containment.blocked $Containment.blocked
            Write-SamDashboardText "Contenção bloqueada | $reason" Red $limit
        }
    }
    New-SamDashboardLine ''
    Write-SamDashboardText 'Cobertura parcial. Sem garantia de segurança.' Gray $limit
    Write-SamDashboardText 'Ctrl+C para encerrar.' Gray $limit
}

function Get-SamLiveFrame {
    param([string]$Mode, [TimeSpan]$Elapsed, $Rows, [long]$Events, $Health, [string]$State,
        $Files, $Detection, $Containment, [string]$IsolationWarning, [bool]$ShowFilePaths,
        $Activity, [int]$Width=80, [int]$Height=30, $Selection, [switch]$Unicode)

    $limit = [Math]::Max(8, $Width - 2)
    $budget = [Math]::Max(1, $Height - 1)
    $inner = $limit - 4
    $statusColor = if ($State -in @('BLOQUEADO','COBERTURA COMPROMETIDA')) { 'Red' }
        elseif ($State -eq 'SIMULAÇÃO') { 'Cyan' } else { 'Yellow' }
    $time = '{0:00}:{1:00}:{2:00}' -f [Math]::Floor($Elapsed.TotalHours),$Elapsed.Minutes,$Elapsed.Seconds
    $labels = @{
        ACTIVE='ativa'; UNKNOWN='indeterminado'; NO_ACTIVE_LINK_OR_ROUTE='sem link/rota ativos'
        ENABLED='ativo'; DISABLED='desativado'; RUNNING='ativo'; STOPPED='parado'; SIMULATED='simulado'
        READABLE='legível'; DEGRADED='degradada'; NOT_TESTED='pendente'; INACCESSIBLE='inacessível'
        NOT_FOUND_BY_STANDARD_NAME='não localizado'; NOT_RUNNING='parado'; AVAILABLE='disponível'
    }
    $operations = @{
        process_start='Processo iniciado'; process_end='Processo encerrado'; network_observed='Conexão observada'
        wfp_allowed='WFP autorizou'; wfp_blocked='WFP bloqueou'; dns_observed='Consulta DNS'
        dns_query_completed='Consulta DNS'; created_or_overwritten='Criação/sobrescrita'
        file_delete_observed='Exclusão registrada'; audited_object_access='Acesso auditado'
        registry_activity='Atividade de registro'; registry_value_modified='Valor de registro alterado'
        defender_detection_reported='Detecção Defender'; image_load='Imagem carregada'
        process_access='Acesso a processo'; remote_thread='Thread remota'
        file_write_reported='Escrita reportada'; file_read_reported='Leitura reportada'
        file_rename_reported='Renomeação reportada'; sysmon_error='Erro Sysmon'
    }
    $scopes = @{ target='ALVO'; descendant='FILHO'; global='GLOBAL'; unknown='INCERTO' }
    $rowsArray = @($Rows | Where-Object { $null -ne $_ })
    $readable = @($rowsArray | Where-Object { $_.status -in @('READABLE','DEGRADED') -and $_.channelStatus -eq 'AVAILABLE' }).Count
    $simulated = @($rowsArray | Where-Object { $_.status -eq 'SIMULATED' }).Count
    $issues = @($rowsArray | Where-Object {
        $_.status -notin @('READABLE','SIMULATED') -or
        $_.channelStatus -notin @('AVAILABLE','SIMULATED') -or $_.errors -or $_.gaps -or $_.resets -or $_.backlog
    })
    $criticalAlert = @($Detection.recent.ToArray() | Where-Object severity -eq 'CRITICAL' | Select-Object -Last 1)
    $firewall = @($Health.firewall.Domain,$Health.firewall.Private,$Health.firewall.Public)
    $controls = [ordered]@{
        Rede=$Health.network.status; Defender=$Health.defenderRealtime; Sysmon=$Health.sysmonService
        Firewall=$(if ($firewall -contains 'DISABLED') { 'DISABLED' }
            elseif (@($firewall | Where-Object { $_ -ne 'ENABLED' }).Count -eq 0) { 'ENABLED' }
            elseif (@($firewall | Where-Object { $_ -ne 'SIMULATED' }).Count -eq 0) { 'SIMULATED' }
            else { 'UNKNOWN' })
    }
    $edge, $bar, $topLeft, $topRight, $joinLeft, $joinRight, $bottomLeft, $bottomRight = if ($Unicode) {
        '│','─','┌','┐','├','┤','└','┘'
    } else { '|','-','+','+','+','+','+','+' }
    $header = @(
        $status = "$Mode | $time | $State"
        if ((Get-SamDashboardCellCount $status) -le $inner) {
            Format-SamDashboardLine $status $statusColor $inner -Clip
        } else {
            Format-SamDashboardLine "$Mode | $time" Gray $inner -Clip
            Format-SamDashboardLine $State $statusColor $inner -Clip
        }
    )
    $context = @(
        if ($IsolationWarning -or $criticalAlert.Count) {
            $warning = if ($Health.network.status -eq 'NO_ACTIVE_LINK_OR_ROUTE') { '! Mantenha o isolamento. Não reconecte.' }
                else { '! Revise os alertas. Mantenha eventual isolamento.' }
            Format-SamDashboardLine $warning Red $inner -Clip
        }
        if ($Containment.blocked) { Format-SamDashboardLine 'Contenção bloqueada' Red $inner -Clip }
        if ($Selection -and !$Selection.tailReady) {
            Format-SamDashboardLine 'Cursores pendentes. Aguarde antes de iniciar o alvo.' Yellow $inner -Clip
        }
        if ($Activity.targets.Count) {
            Format-SamDashboardLine ('Alvos: ' + ($Activity.targets -join ', ')) Cyan $inner -Clip
        }
    )
    $sourceText = if ($simulated -eq $rowsArray.Count -and $simulated -gt 0) {
        "Fontes simuladas: $simulated"
    } else { "Fontes legíveis: $readable/$($rowsArray.Count)" }
    $sourceColor = if ($issues.Count -or !$rowsArray.Count) { 'Yellow' }
        elseif ($simulated) { 'Cyan' } else { 'Green' }
    $metrics = @(
        foreach ($pair in @(
            @("Gravados: $Events", "Alvo/filhos: $($Activity.attributed)"),
            @("Rede/DNS: $($Activity.network)", "Arquivos: $($Files.observed)"),
            @("Alertas: $($Detection.emitted)", "Sensíveis: $($Activity.sensitive)")
        )) {
            $combined = $pair -join '  |  '
            if ((Get-SamDashboardCellCount $combined) -le $inner) {
                $aligned = $pair[0].PadRight(16) + '  |  ' + $pair[1]
                if ((Get-SamDashboardCellCount $aligned) -le $inner) { $combined = $aligned }
                Format-SamDashboardLine $combined White $inner -Clip
            } else {
                foreach ($metric in $pair) { Format-SamDashboardLine $metric White $inner -Clip }
            }
        }
        $coverage = if ($statusColor -eq 'Red') { 'comprometida' } elseif ($State -eq 'SIMULAÇÃO') { 'simulada' } else { 'parcial' }
        Format-SamDashboardLine "Cobertura: $coverage" $statusColor $inner -Clip
    )
    $alerts = @(
        $recentAlerts = @($Detection.recent.ToArray() | Sort-Object @{Expression={ $_.severity -eq 'CRITICAL' };Descending=$true}, @{Expression={ $_.utc };Descending=$true} | Select-Object -First 3)
        foreach ($alert in $recentAlerts) {
            $color = if ($alert.severity -eq 'CRITICAL') { 'Red' } elseif ($alert.severity -in @('HIGH','MEDIUM')) { 'Yellow' } else { 'Gray' }
            $stamp = [DateTimeOffset]::MinValue
            $timeText = if ([DateTimeOffset]::TryParse([string](Get-SamDashboardField $alert utc),[ref]$stamp)) { $stamp.UtcDateTime.ToString('HH:mm:ss') } else { '--:--:--' }
            $severity = Get-SamDashboardLabel @{CRITICAL='CRÍTICO';HIGH='ALTO';MEDIUM='MÉDIO';LOW='BAIXO';INFO='INFO'} ([string]$alert.severity) 'INCERTO'
            $id = if ($alert.ruleId -cmatch '\ASAM-[A-Z]+-[0-9]{3}\z' -and $alert.ruleId.Length -le 24) { $alert.ruleId } else { 'ID indisponível' }
            Format-SamDashboardLine "$timeText $severity $id" $color $inner -Clip
        }
    )
    $eventRows = @(
        $recentEvents = @($Activity.recent.ToArray(); Get-SamDashboardField $Activity recentTargets)
        $recentEvents = @($recentEvents | Sort-Object { $_.utc } -Descending)
        $latestTarget = $recentEvents | Where-Object { (Get-SamDashboardField $_ scope) -in @('target','descendant') } | Select-Object -First 1
        if ($latestTarget) { $recentEvents = @($latestTarget; $recentEvents | Where-Object { $_ -ne $latestTarget }) }
        foreach ($event in $recentEvents) {
            $stamp = [DateTimeOffset]::MinValue
            $timeText = if ([DateTimeOffset]::TryParse([string]$event.utc,[ref]$stamp)) { $stamp.UtcDateTime.ToString('HH:mm:ss') } else { '--:--:--' }
            $scope = Get-SamDashboardLabel $scopes ([string](Get-SamDashboardField $event scope)) 'INCERTO'
            $description = Get-SamDashboardLabel $operations ([string]$event.operation) "Evento $($event.source)/$($event.eventId)"
            $actor = [IO.Path]::GetFileName([string](Get-SamDashboardField $event image))
            $actorText = if ($actor) { " | $actor" } else { '' }
            $eventColor = if ($scope -in @('ALVO','FILHO')) { 'Cyan' } elseif ($scope -eq 'INCERTO') { 'Yellow' } else { 'Gray' }
            $row = @(Format-SamDashboardLine "$timeText [$scope] $description$actorText" $eventColor $inner -Clip)
            if ($ShowFilePaths -and (!$Files.filterTag -or $Files.filterTag -cin (Get-SamDashboardField $event tags))) {
                $path = Get-SamDashboardField $event file
                if (!$path) { $path = Get-SamDashboardField $event destinationIp }
                if ($path) { $row += @(Format-SamDashboardLine "  $path" Gray $inner -Clip) }
            }
            [pscustomobject]@{ Lines=$row }
        }
    )
    $details = @(
        Format-SamDashboardLine "$sourceText | Pendências: $($issues.Count)" $sourceColor $inner -Clip
        foreach ($control in $controls.GetEnumerator() | Sort-Object @{Expression={ if ($_.Value -in @('ENABLED','RUNNING','SIMULATED','NO_ACTIVE_LINK_OR_ROUTE','ACTIVE')) {1}else{0} }}) {
            $value = [string]$control.Value
            $color = if ($value -in @('ENABLED','RUNNING','NO_ACTIVE_LINK_OR_ROUTE')) { 'Green' }
                elseif ($value -in @('DISABLED','NOT_RUNNING','STOPPED')) { 'Red' } elseif ($value -eq 'SIMULATED') { 'Cyan' } else { 'Yellow' }
            $label = Get-SamDashboardLabel $labels $value 'indeterminado'
            Format-SamDashboardLine "$($control.Key): $label" $color $inner -Clip
        }
        foreach ($row in $rowsArray | Sort-Object @{Expression={ if ($_ -in $issues) {0}else{1} }}) {
            $color = if ($row.channelStatus -in @('INACCESSIBLE','DISABLED') -or $row.status -eq 'INACCESSIBLE') { 'Red' }
                elseif ($row -in $issues) { 'Yellow' } elseif ($row.status -eq 'SIMULATED') { 'Cyan' } else { 'Green' }
            $sourceStatus = if ($row.channelStatus -in @('INACCESSIBLE','DISABLED')) { $row.channelStatus } else { $row.status }
            $label = Get-SamDashboardLabel $labels ([string]$sourceStatus) 'indeterminado'
            $detail = if ($row.backlog) { ' | fila pendente' } else { '' }
            if ($row.errors -or $row.gaps -or $row.resets) { $detail += " | E:$($row.errors) L:$($row.gaps) R:$($row.resets)" }
            Format-SamDashboardLine "Canal $($row.source): $label$detail" $color $inner -Clip
        }
    )
    if (!$alerts.Count) { $alerts = @(Format-SamDashboardLine 'Nenhum alerta recente.' Gray $inner -Clip) }
    if (!$eventRows.Count) {
        $eventRows = @([pscustomobject]@{ Lines=@(Format-SamDashboardLine 'Aguardando eventos.' Gray $inner -Clip) })
    }

    # Reserve a recent event before giving extra rows to any other section.
    $remaining = [Math]::Max(0, $budget - $header.Count - 4)
    $alertCount = if ($remaining -ge 2) { $remaining -= 2; 1 } else { 0 }
    $healthCount = if ($remaining -ge 2) { $remaining -= 2; 1 } else { 0 }
    $metricCount = if ($remaining -ge 2) {
        $count = [Math]::Min($metrics.Count, $remaining - 1)
        $remaining -= $count + 1
        $count
    } else { 0 }
    $contextCount = [Math]::Min($context.Count, $remaining)
    $remaining -= $contextCount
    $spaced = $budget -ge 33 -and $remaining -ge 9
    if ($spaced) { $remaining -= 3 }

    $activityLines = [Collections.Generic.List[object]]::new()
    $activityLines.Add($eventRows[0].Lines[0])
    if ($remaining -gt 0 -and $eventRows[0].Lines.Count -gt 1) {
        $activityLines.Add($eventRows[0].Lines[1])
        $remaining--
    }
    foreach ($item in $eventRows | Select-Object -Skip 1 -First 2) {
        if ($remaining -le 0) { break }
        $activityLines.Add($item.Lines[0])
        $remaining--
        if ($remaining -gt 0 -and $item.Lines.Count -gt 1) {
            $activityLines.Add($item.Lines[1])
            $remaining--
        }
    }
    if ($alertCount) {
        $extra = [Math]::Min($alerts.Count - 1, $remaining)
        $alertCount += $extra
        $remaining -= $extra
    }
    if ($healthCount) {
        $extra = [Math]::Min($details.Count - 1, $remaining)
        $healthCount += $extra
        $remaining -= $extra
    }
    foreach ($item in $eventRows | Select-Object -Skip 3) {
        if ($item.Lines.Count -gt $remaining) { break }
        foreach ($line in $item.Lines) { $activityLines.Add($line) }
        $remaining -= $item.Lines.Count
    }

    $fullFooter = 'Ctrl+C para encerrar | Cobertura limitada | -ShowFilePaths'
    $shortFooter = 'Ctrl+C | Cobertura limitada | -ShowFilePaths'
    $footer = if ($inner -gt $fullFooter.Length) { $fullFooter }
        elseif ($inner -gt $shortFooter.Length) { $shortFooter }
        else { 'Ctrl+C | caminhos opt.' }
    $activityTitle = if ($inner -ge 21) { 'ATIVIDADE RECENTE UTC' } else { 'ATIVIDADE RECENTE' }
    $mark = if ($Unicode) { '• ' } else { '' }
    $sections = @(
        @{ Title="${mark}Audit Event $script:SamVersion"; Left=$topLeft; Right=$topRight; Color='Cyan'
           Lines=@($header; $context | Select-Object -First $contextCount) }
        if ($metricCount) { @{ Title='CONTADORES'; Lines=@($metrics | Select-Object -First $metricCount); Space=$spaced } }
        @{ Title=$activityTitle; Lines=$activityLines; Space=$spaced }
        if ($alertCount) { @{ Title='ALERTAS RECENTES'; Lines=@($alerts | Select-Object -First $alertCount); Space=$spaced } }
        if ($healthCount) { @{ Title='SAÚDE E FONTES'; Lines=@($details | Select-Object -First $healthCount) } }
        @{ Title=$footer; Left=$bottomLeft; Right=$bottomRight; Color='Gray'; Lines=@() }
    )
    $frame = foreach ($section in $sections) {
        $left = $section['Left'] ?? $joinLeft
        $right = $section['Right'] ?? $joinRight
        $title = Format-SamDashboardLine $section.Title ($section['Color'] ?? 'Cyan') ($inner - 1) -Clip
        $fill = $bar * ($inner - 1 - (Get-SamDashboardCellCount $title.Text))
        New-SamDashboardLine "$left$bar $($title.Text) $fill$right" $title.Color
        foreach ($line in $section.Lines) {
            $padding = ' ' * ($inner - (Get-SamDashboardCellCount $line.Text))
            New-SamDashboardLine "$edge $($line.Text)$padding $edge" $line.Color
        }
        if ($section['Space']) { New-SamDashboardLine ($edge + (' ' * ($limit - 2)) + $edge) Gray }
    }
    $frame | Select-Object -First $budget
}

function Show-SamDashboard {
    param([string]$Mode, [bool]$Demo, [bool]$Plain, [TimeSpan]$Elapsed, $Rows,
        [long]$Events, $Storage, $Health, [string]$State, $Files, $Detection, $Containment,
        [string]$IsolationWarning, [string]$LastPath, [bool]$ShowFilePaths, $Selection, $Activity)
    if ($Plain -or $Host.Name -ne 'ConsoleHost' -or [Console]::IsOutputRedirected -or [Console]::IsErrorRedirected) {
        $lines = @(Get-SamDashboardLines $Mode $Demo $Elapsed $Rows $Events $Storage $Health $State $Files $Detection $Containment $IsolationWarning $LastPath $ShowFilePaths $Selection)
        Write-Host (Protect-SamDashboardText ($lines -join ' | '))
        return
    }
    $width = 80
    $height = 30
    try {
        $available = [Math]::Min($Host.UI.RawUI.WindowSize.Width, $Host.UI.RawUI.BufferSize.Width)
        if ($available -gt 0) { $width = $available }
        $height = $Host.UI.RawUI.WindowSize.Height
    } catch {}
    if ($Activity) {
        $unicode = $Host.UI.SupportsVirtualTerminal -and [Console]::OutputEncoding.CodePage -eq 65001
        $frame = @(Get-SamLiveFrame $Mode $Elapsed $Rows $Events $Health $State $Files $Detection $Containment $IsolationWarning $ShowFilePaths $Activity $width $height $Selection -Unicode:$unicode)
        if ($Host.UI.SupportsVirtualTerminal) {
            $colors = @{ Gray=37; White=97; Cyan=96; Yellow=93; Red=91; Green=92 }
            $rendered = foreach ($line in $frame) { "`e[$($colors[[string]$line.Color])m$($line.Text)`e[0m`e[K" }
            [Console]::Write("`e[H" + ($rendered -join "`r`n") + "`e[J`r`n")
            return
        }
    } else {
        $frame = @(Get-SamDashboardFrame $Mode $Demo $Elapsed $Rows $Events $Storage $Health $State $Files $Detection $Containment $IsolationWarning $LastPath $ShowFilePaths -Width $width -Selection $Selection)
    }
    Clear-Host
    foreach ($line in $frame) {
        Write-Host $line.Text -ForegroundColor $line.Color
    }
}

Export-ModuleMember -Function Show-SamDashboard,Get-SamDashboardLines
