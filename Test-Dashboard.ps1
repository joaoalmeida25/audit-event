#Requires -Version 7.4
param(
    [ValidateSet('Demo','Alerta','Csv','Live')][string]$Preview,
    [ValidateRange(40,120)][int]$Width = 80
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'modules/Dashboard.psm1') -Force
$dashboard = Get-Module Dashboard

function Assert-Dashboard {
    param([bool]$Condition, [string]$Message)
    if (!$Condition) { throw $Message }
}

function Get-FixtureFrame {
    param([hashtable]$Fixture, [int]$Columns)
    & $dashboard { param($Fixture, $Columns) Get-SamDashboardFrame @Fixture -Width $Columns } $Fixture $Columns
}

function Assert-FrameStructure {
    param($Frame, [int]$Columns)
    $border = '+' + ('-' * ($Columns - 4)) + '+'
    Assert-Dashboard ($Frame[0].Text -ceq $border -and $Frame[1].Text.StartsWith('|  AUDIT EVENT')) 'Moldura ou recuo do título incorreto'
    $end = [Array]::IndexOf($Frame.Text, $border, 1)
    Assert-Dashboard ($end -ge 3 -and $Frame[$end + 1].Text -ceq '') 'Moldura sem fechamento ou sem respiro'
    foreach ($line in $Frame[1..($end - 1)]) {
        Assert-Dashboard ($line.Text.StartsWith('|  ') -and $line.Text.EndsWith('|') -and $line.Text.Length -eq $border.Length) 'Linha interna da moldura desalinhada'
    }
    foreach ($line in $Frame) {
        $cells = $line.Text.Length + [regex]::Matches($line.Text, '[^\x20-\x7eÀ-ÖØ-öø-ÿ]').Count
        Assert-Dashboard ($cells -le ($Columns - 2)) "Linha maior que o limite em ${Columns}: $($line.Text)"
        Assert-Dashboard ($line.Text -notmatch '^\s*[0-9][0-9.,]*(?: MiB)?\s*$') 'Número órfão'
        Assert-Dashboard ($line.Text -notmatch '[\p{Cc}\p{Cf}]') 'Caractere de controle no frame'
    }
    foreach ($section in 'RESUMO DA SESSÃO','FONTES DE MONITORAMENTO','CONTROLES DO WINDOWS','ATIVIDADES DE ARQUIVOS','ALERTAS RECENTES') {
        $index = [Array]::IndexOf($Frame.Text, "  $section")
        if ($section -eq 'CONTROLES DO WINDOWS' -and $Frame.Text -match 'CSV OFFLINE') { continue }
        Assert-Dashboard ($index -gt 0 -and $Frame[$index - 1].Text -ceq '' -and $Frame[$index].Color -eq 'Cyan') "Cabeçalho ou linha vazia ausente em $section"
    }
}

$demo = @{
    Mode='Global'; Demo=$true; Elapsed=[TimeSpan]::FromSeconds(19); Events=2; State='SIMULAÇÃO'
    Rows=@(
        foreach ($name in 'Sysmon','Security','System','Defender','DNS','PowerShell') {
            @{ source=$name; channel="Microsoft-Windows-$name/Operational"; channelStatus='SIMULATED'
                status='SIMULATED'; backlog=$false; errors=0; gaps=0; resets=0 }
        }
    )
    Storage=@{ Bytes=10KB; Drive=@{ AvailableFreeSpace=70661MB } }
    Health=@{ defenderRealtime='SIMULATED'; sysmonService='SIMULATED'
        firewall=@{ Domain='SIMULATED'; Private='SIMULATED'; Public='SIMULATED' }; network=@{ status='SIMULATED' } }
    Files=@{ observed=0; byOperation=@{}; byClassification=@{}; unattributed=0; targeted=0; linkedExecutions=0; filterTag=''; filterMatches=0 }
    Detection=@{ matched=0; emitted=0; throttled=0; recent=[Collections.Generic.Queue[object]]::new() }
    Containment=@{ mode='SIMULADA'; attempted=0; failed=0; blocked=$null }
    LastPath=''; ShowFilePaths=$false; IsolationWarning=''
}

$alert = $demo.Clone()
$alert.Demo = $false
$alert.Events = 9
$alert.State = 'BLOQUEADO'
$alert.Elapsed = [TimeSpan]::FromSeconds(3661)
$alert.Rows = @(@{ source='Sysmon'; channel=('Microsoft-Windows-Sysmon/Operational' + '測' * 80)
    channelStatus='UNKNOWN'; status='DEGRADED'; backlog=$true; errors=2; gaps=1; resets=1 })
$alert.Health = @{ defenderRealtime='UNKNOWN'; sysmonService='RUNNING'
    firewall=@{ Domain='ENABLED'; Private='DISABLED'; Public='UNKNOWN' }; network=@{ status='NO_ACTIVE_LINK_OR_ROUTE' } }
$alert.Files = @{
    observed=16; byOperation=@{ file_created_reported=1; file_created_inferred=2; created_or_overwritten=3
        file_delete_mark_reported=4; file_delete_observed=2; file_rename_reported=2; file_write_reported=1; file_write_attempt=1 }
    byClassification=@{ file_activity=16 }; unattributed=5; targeted=7; linkedExecutions=1; filterTag='sintetico'; filterMatches=7
}
$alert.Detection = @{ matched=8; emitted=6; throttled=2; recent=[Collections.Generic.Queue[object]]::new() }
$alert.Detection.recent.Enqueue(@{ ruleId='SAM-OLD-001'; severity='INFO'; category='file' })
$alert.Detection.recent.Enqueue(@{
    ruleId='SAM-DEF-001'; category='health'; severity='CRITICAL'; utc='2025-01-01T18:20:30Z'
    reason='Motivo privado C:\secret.txt'; evidence=@{ path='C:\evidence.txt' }
})
$standardReason = 'O Microsoft Defender reportou uma ação (1117). O resultado da ação permanece indeterminado.'
$alert.Detection.recent.Enqueue(@{ ruleId='SAM-DEF-002'; severity='INFO'; category='health'; reason=$standardReason })
foreach ($id in 'SAM-EXE-001','SAM-EXE-002','SAM-EXE-003') {
    $alert.Detection.recent.Enqueue(@{ ruleId=$id; severity='HIGH'; category='execution' })
}
$alert.Containment = @{ mode='ALERTA'; attempted=2; failed=1; blocked='monitor_state_uncertain' }
$alert.LastPath = "C:\private.txt`n$([char]27)" + ('X' * 120)
$alert.IsolationWarning = ('Mantenha o isolamento físico. ' * 5) + 'Aguarde a revisão externa antes de reconectar.'

$csv = $alert.Clone()
$csv.State = 'CSV OFFLINE'
$csv.Rows = @()
$csv.Detection = $demo.Detection
$csv.IsolationWarning = ''

$operational = $alert.Clone()
$operational.State = 'COLETA PARCIAL'
$operational.Health = $alert.Health.Clone()
$operational.Health.network = @{ status='ACTIVE' }
$operational.Containment = @{ mode='ALERTA'; attempted=0; failed=0; blocked=$null }
$operational.IsolationWarning = 'Mantenha o isolamento físico. A decisão de reconexão é externa ao Audit Event.'
$operational.Detection = @{ matched=5; emitted=5; throttled=0; recent=[Collections.Generic.Queue[object]]::new() }
$operationalCases = [ordered]@{
    sysmon_service_unhealthy = 'Disponibilidade do serviço do Sysmon não confirmada. Verifique a instalação e o estado do serviço.'
    source_Sysmon = 'Leitura do canal do Sysmon indisponível ou degradada. Verifique a habilitação e o acesso ao canal.'
    source_Security = 'Leitura do canal Security indisponível ou com erros. Verifique se o Audit Event está em execução administrativa e se o canal está legível.'
    source_DNS = 'Coleta do canal DNS indisponível ou degradada. Verifique se o canal operacional do cliente DNS está habilitado e legível.'
    "source_DNS`n$([char]27)[31mC:\codigo-privado.txt" = 'Falha operacional do monitor. Verifique o estado da sessão e os diagnósticos disponíveis.'
}
foreach ($code in $operationalCases.Keys) {
    $operational.Detection.recent.Enqueue([pscustomobject]@{
        ruleId='SAM-OPS-003'; category='health'; severity='CRITICAL'; utc='2025-01-01T18:20:30Z'
        reason="motivo-privado`n$([char]27)"; isolationWarning=$operational.IsolationWarning
        evidence=[ordered]@{ code=$code; path='C:\evidencia-privada.txt'; commandLine='comando-privado' }
    })
}
$operationalEvicted = $operational.Clone()
$operationalEvicted.Detection = $operational.Detection.Clone()
$operationalEvicted.Detection.recent = $demo.Detection.recent

if ($Preview -and $Preview -ne 'Live') {
    $fixture = @{ Demo=$demo; Alerta=$alert; Csv=$csv }[$Preview]
    (Get-FixtureFrame $fixture $Width).Text
    return
}

foreach ($columns in 40,60,78,80,100,120) {
    $frame = @(Get-FixtureFrame $demo $columns)
    Assert-FrameStructure $frame $columns
    Assert-Dashboard (@($frame | Where-Object { $_.Color -in @('Yellow','Red','Green') }).Count -eq 0) 'Demo com cor de degradação, bloqueio ou controle ativo'
    Assert-Dashboard (($frame.Text -join ' ') -match 'DEMONSTRAÇÃO SINTÉTICA.*Global.*00:00:19') 'Identificação da demo incompleta'
    Assert-Dashboard (@($frame.Text -match 'Microsoft-Windows-|/Operational').Count -eq 0) 'Canal técnico no frame'
    Assert-Dashboard (@($frame.Text -match 'Simulado\b' | Where-Object { $_ -match 'Canal Simulado|^  (Sysmon|Segurança Windows|Sistema|Microsoft Defender|DNS|PowerShell) +Simulado' }).Count -eq 6) 'Demo sem as seis fontes simuladas'
    $summary = [Array]::IndexOf($frame.Text, '  RESUMO DA SESSÃO')
    if ($columns -ge 60) {
        Assert-Dashboard ($frame[$summary + 1].Text -match '^  EVENTOS {2,}ARQUIVOS {2,}ALERTAS$') 'Rótulos do resumo desalinhados'
        Assert-Dashboard ($frame[$summary + 2].Text -match '^ {2,}2 {2,}0 {2,}0$') 'Contagens do resumo desalinhadas'
    } else {
        Assert-Dashboard ($frame[$summary + 1].Text -ceq '  EVENTOS: 2' -and $frame[$summary + 2].Text -ceq '  ARQUIVOS: 0' -and $frame[$summary + 3].Text -ceq '  ALERTAS: 0') 'Resumo estreito incorreto'
    }
    if ($columns -ge 78) {
        $header = [Array]::IndexOf($frame.Text, '  FONTES DE MONITORAMENTO') + 1
        $starts = foreach ($label in 'Fonte','Canal','Leitura','Fila','Erros','Lacunas') {
            $frame[$header].Text.IndexOf($label, [StringComparison]::Ordinal)
        }
        $resetStart = $frame[$header].Text.IndexOf('Resets', [StringComparison]::Ordinal)
        if ($columns -ge 100) {
            Assert-Dashboard ($resetStart -gt $starts[-1]) 'Coluna de resets ausente'
            $starts += $resetStart
        }
        $names = @('Sysmon','Segurança Windows','Sistema','Microsoft Defender','DNS','PowerShell')
        for ($source = 0; $source -lt $names.Count; $source++) {
            $line = $frame[$header + $source + 1].Text
            $expected = @($names[$source], 'Simulado','Simulado','-','0','0','0')
            for ($column = 0; $column -lt $starts.Count; $column++) {
                $start = $starts[$column]
                Assert-Dashboard ($start -ge 2 -and $line[$start - 1] -eq ' ' -and $line.IndexOf($expected[$column], $start, [StringComparison]::Ordinal) -eq $start) "Coluna da fonte $($names[$source]) desalinhada em $columns"
            }
        }
        Assert-Dashboard ($frame[$header + 7].Text -ceq '') 'Tabela sem separação após a sexta fonte'
    } else {
        Assert-Dashboard (@($frame.Text -match '^    Fila -   Erros 0   Lacunas 0$').Count -eq 6) 'Contadores compactos ausentes'
    }

    $frame = @(Get-FixtureFrame $alert $columns)
    Assert-FrameStructure $frame $columns
    $joined = $frame.Text -join ' ' -replace ' +',' '
    $warning = @($frame | Where-Object { $_.Text -like '  CRÍTICO - Não reconecte*' })
    Assert-Dashboard ($warning.Count -eq 1 -and $warning[0].Color -eq 'Red' -and
        [Array]::IndexOf($frame.Text, $warning[0].Text) -lt [Array]::IndexOf($frame.Text, '  RESUMO DA SESSÃO')) 'Instrução crítica ausente no topo'
    Assert-Dashboard ($joined -match 'Aguarde a revisão externa antes de reconectar\.' -and $joined -match 'SAM-DEF-001.*18:20:30 UTC') 'Aviso ou alerta incompleto'
    Assert-Dashboard ($joined -notmatch 'private\.txt|secret\.txt|evidence\.txt|/Operational|SAM-OLD-001') 'Dados privados ou alerta fora da janela'
    Assert-Dashboard ($joined.Contains($standardReason) -and @($frame.Text -match '^  SAM-').Count -eq 5) 'Justificativa padrão ou retenção de cinco alertas incorreta'
    Assert-Dashboard ($joined -match 'BLOQUEADO.*01:01:01.*Desconhecido.*Degradado' -and $joined -match 'Alertas correspondentes: 8.*Alertas limitados: 2') 'Estado, qualidade ou contagens de alertas ausentes'
    $summary = [Array]::IndexOf($frame.Text, '  RESUMO DA SESSÃO')
    if ($columns -ge 60) {
        Assert-Dashboard ($frame[$summary + 2].Text -match '^ +9 {2,}16 {2,}6$') 'Contagem de alertas emitidos incorreta'
    } else {
        Assert-Dashboard ($frame[$summary + 3].Text -ceq '  ALERTAS: 6') 'Contagem de alertas emitidos incorreta no resumo estreito'
    }
    Assert-Dashboard (@($frame | Where-Object { $_.Color -eq 'Green' }).Count -eq 2) 'Cor de controle incorreta'
    Assert-Dashboard (@($frame | Where-Object { $_.Text -like '*Contenção bloqueada*' -and $_.Color -eq 'Red' }).Count -eq 1) 'Bloqueio da contenção sem destaque'
    foreach ($detail in 'Criação/sobrescrita: 3','Escrita reportada: 1','Renomeação reportada: 2','Exclusão observada: 2',
        'Criação reportada: 1','Criação inferida: 2','Marcação para exclusão reportada: 4','Tentativa de escrita: 1',
        'Atribuição desconhecida: 5','Relacionadas ao alvo: 7','Execuções relacionadas: 1','Tentativas: 2','Falhas: 1') {
        Assert-Dashboard ($joined.Contains($detail)) "Detalhe ausente: $detail"
    }
    if ($columns -lt 78) {
        Assert-Dashboard ($joined -match 'Canal Desconhecido.*Leitura Degradado.*Fila sim.*Erros 2.*Lacunas 1.*Resets 1') 'Status ou contadores compactos incompletos'
    } elseif ($columns -lt 100) {
        Assert-Dashboard ($joined -match 'Sysmon Desconhecido Degradado sim 2 1 Sysmon: resets 1') 'Tabela ou aviso de resets incorreto'
    } else {
        Assert-Dashboard ($joined -match 'Sysmon Desconhecido Degradado sim 2 1 1') 'Tabela sem contadores de degradação'
    }
}

$missing = $alert.Clone()
$missing.Files = @{ observed=1; byOperation=@{ '[outros]'=1 } }
$missing.Rows = @(@{ source='Sysmon'; channelStatus='AVAILABLE'; status='READABLE'
    backlog=$false; errors=[long]::MaxValue; gaps=0; resets=0 })
foreach ($columns in 40,80) {
    $frame = @(Get-FixtureFrame $missing $columns)
    Assert-FrameStructure $frame $columns
    $joined = $frame.Text -join ' '
    Assert-Dashboard ($joined -match 'Criação/sobrescrita: -' -and $joined -match 'Erros:? 9223372036854775807') 'Contagem ausente ou extensa renderizada incorretamente'
}

$pathFixture = $alert.Clone()
$pathFixture.ShowFilePaths = $true
$frame = @(Get-FixtureFrame $pathFixture 120)
Assert-Dashboard (@($frame.Text -match 'private\.txt\?\?.*\.\.\.$').Count -eq 1) 'Sanitização ou corte do caminho incorretos'

$evicted = $alert.Clone()
$evicted.Detection = $demo.Detection
$frame = @(Get-FixtureFrame $evicted 80)
Assert-Dashboard (@($frame | Where-Object { $_.Text -like '*Não reconecte*' -and $_.Color -eq 'Red' }).Count -eq 1) 'Aviso persistente perdido após a saída do alerta crítico da janela'

foreach ($columns in 40,80,120) {
    $frame = @(Get-FixtureFrame $operational $columns)
    Assert-FrameStructure $frame $columns
    $joined = $frame.Text -join ' ' -replace ' +',' '
    $headings = @($frame | Where-Object { $_.Text -ceq '  SAM-OPS-003 | CRÍTICO' -and $_.Color -eq 'Red' })
    Assert-Dashboard ($headings.Count -eq 5) 'Severidade operacional perdida'
    Assert-Dashboard ([regex]::Matches($joined, 'Falha operacional \| 18:20:30 UTC').Count -eq 5) 'Identificação dos alertas operacionais ausente'
    foreach ($message in $operationalCases.Values) {
        Assert-Dashboard ($joined.Contains($message)) "Mensagem operacional ausente em $columns colunas"
    }
    Assert-Dashboard ($joined -notmatch '(?i)source_|sysmon_service_unhealthy|codigo-privado|motivo-privado|evidencia-privada|comando-privado|vazamento|sessão isolada') 'Dados privados ou conclusão indevida no painel'
    Assert-Dashboard ($joined -match 'Alertas correspondentes: 5.*Alertas limitados: 0') 'Contadores da falha operacional incorretos'
    foreach ($fixture in $operational,$operationalEvicted) {
        $frame = @(Get-FixtureFrame $fixture $columns)
        $header = [Array]::IndexOf($frame.Text, '  RESUMO DA SESSÃO')
        $top = @($frame[0..($header - 1)] | Where-Object { $_.Color -eq 'Red' })
        $warning = $top.Text -join ' ' -replace ' +',' '
        Assert-Dashboard ($warning.Trim() -ceq 'CRÍTICO - Se já houver isolamento físico, mantenha-o e não reconecte. A decisão de reconexão é externa ao Audit Event.') 'Aviso crítico condicional ausente ou duplicado no Global conectado'
    }
}

foreach ($columns in 40,60,80,100,120) {
    $frame = @(Get-FixtureFrame $csv $columns)
    Assert-FrameStructure $frame $columns
    $joined = $frame.Text -join ' ' -replace ' +',' '
    Assert-Dashboard ($joined -match 'CSV OFFLINE.*Atribuição por nome/PID não verificada.*Nenhum alerta recente.*Sem garantia de segurança') 'CSV ou estado sem alertas incorreto'
    Assert-Dashboard ($joined -notmatch 'CONTROLES DO WINDOWS|Firewall|Sysmon') 'Controles de host no CSV offline'
}

foreach ($fixture in $demo,$alert,$csv,$operational) {
    $legacy = @(Get-SamDashboardLines @fixture)
    $expected = ($legacy -join ' | ') -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?'
    $plain = @(Show-SamDashboard @fixture -Plain $true 6>&1)
    Assert-Dashboard ($plain.Count -eq 1 -and $plain[0].MessageData.Message -ceq $expected) 'Contrato de linha única do Plain alterado'
    Assert-Dashboard ($plain[0].MessageData.Message -notmatch '[\p{Cc}\p{Cf}]') 'Plain contém caracteres de controle'
}
$legacyCsv = @(Get-SamDashboardLines @csv)
Assert-Dashboard ($legacyCsv[1] -ceq 'Procmon=CSV OFFLINE | atribuição por nome/PID não verificada' -and
    $legacyCsv[2] -match 'file_created_inferred=2' -and $legacyCsv[-1] -ceq 'Cobertura parcial. Sem garantia de segurança.') 'Texto e contadores legados do CSV alterados'
$targeted = $operational.Clone()
$targeted.Mode = 'Targeted'
$targeted.Selection = @{
    tailReady=$true; filterStatus='UNCERTAIN'; globalEvents=20; retainedEvents=13; droppedEvents=6; unwrittenEvents=1
    globalFiles=10; retainedFiles=5; droppedFiles=4; unwrittenFiles=1
}
foreach ($columns in 40,80,120) {
    $frame = @(Get-FixtureFrame $targeted $columns)
    Assert-FrameStructure $frame $columns
    $joined = $frame.Text -join ' ' -replace ' +',' '
    Assert-Dashboard ($joined -match 'Targeted.*Cursores inicializados.*somente alertas.*cobertura incerta.*Eventos globais 20.*retidos 13') 'Estado ou contagem Targeted ausente'
}
$plain = @(Show-SamDashboard @targeted -Plain $true 6>&1)
Assert-Dashboard ($plain.Count -eq 1 -and $plain[0].MessageData.Message -match 'Arquivos globais 10.*retidos 5.*filtrados 4.*sem gravação 1') 'Contagem Targeted ausente no Plain'
$targeted.Selection.tailReady = $false
Assert-Dashboard ((@(Get-SamDashboardLines @targeted) -join ' ') -match 'Aguarde antes de iniciar os alvos') 'Orientação inicial Targeted ausente'
$liveActivity = @{ targets=@('cli-path'); attributed=2; network=1; sensitive=1; starts=1
    recent=[Collections.Generic.Queue[object]]::new() }
$liveActivity.recent.Enqueue([pscustomobject]@{
    utc='2025-01-01T18:20:30Z'; operation='created_or_overwritten'; eventId=11
    source='Sysmon'; image='C:\Synthetic\sample.exe'; file='C:\Synthetic\private.txt'
})
foreach ($columns in @(32,40,60,80,120)) {
    $frame = @(& $dashboard {
        param($fixture,$activity,$width)
        Get-SamLiveFrame 'Targeted' $fixture.Elapsed $fixture.Rows $fixture.Events $fixture.Health 'COLETA PARCIAL' `
            $fixture.Files $fixture.Detection $fixture.Containment '' $false $activity $width 25
    } $demo $liveActivity $columns)
    Assert-Dashboard ($frame.Count -le 24 -and $frame[0].Text -like '*Audit Event*') "Dimensões do painel ao vivo em $columns colunas"
    foreach ($line in $frame) {
        $cells = $line.Text.Length + [regex]::Matches($line.Text, '[^\x20-\x7eÀ-ÖØ-öø-ÿ]').Count
        Assert-Dashboard ($cells -le $columns - 2 -and $line.Text -notmatch '[\p{Cc}\p{Cf}]') "Linha inválida em $columns colunas"
    }
    Assert-Dashboard (($frame.Text -join ' ') -match 'Alvos: cli-path' -and ($frame.Text -join ' ') -notmatch 'private\.txt|C:\\Synthetic') 'Privacidade ou identificação do alvo no painel ao vivo'
}
# Compact live view: preserve recent activity, critical warnings and opt-in path display.
$liveActivity.recent.Clear()
$liveActivity.recent.Enqueue([pscustomobject]@{
    utc='2025-01-01T18:20:30Z'; operation='created_or_overwritten'; eventId=11
    source='Sysmon'; image='C:\Synthetic\sample.exe'; file='C:\Synthetic\private.txt'
    scope='target'; tags=@('cli-path')
})
$liveActivity.recentTargets = [Collections.Generic.Queue[object]]::new()
$liveActivity.recentTargets.Enqueue($liveActivity.recent.Dequeue())
$liveActivity.recent.Enqueue([pscustomobject]@{
    utc='2025-01-01T18:20:32Z'; operation='dns_observed'; eventId=22; source='Sysmon'
    scope='unknown'; image='C:\Synthetic\resolver.exe'
})
$demo.Detection.recent.Enqueue(@{ ruleId='SAM-DEF-001'; severity='CRITICAL'; utc='2025-01-01T18:20:31Z' })
$demo.Detection.recent.Enqueue(@{ ruleId='C:\Synthetic\private.txt'; severity='INFO'; utc='2025-01-01T18:20:33Z' })
$demo.Detection.emitted=1; $demo.Detection.matched=1; $demo.Files.observed=1
$liveSelection=@{tailReady=$true;globalEvents=10;droppedEvents=2}
foreach ($columns in 32,40,80,120) {
    foreach ($height in 18,25,40) {
        $frame=@(& $dashboard {
            param($fixture,$activity,$width,$height,$selection)
            Get-SamLiveFrame 'Targeted' $fixture.Elapsed $fixture.Rows 8 $fixture.Health 'COBERTURA COMPROMETIDA' $fixture.Files $fixture.Detection $fixture.Containment '' $false $activity $width $height $selection
        } $demo $liveActivity $columns $height $liveSelection)
        $text=$frame.Text -join ' ' -replace ' +',' '
        Assert-Dashboard ($frame.Count -le $height - 1) 'Limite vertical violado'
        Assert-Dashboard ($text -match 'COBERTURA COMPROMETIDA' -and $text -match 'CRÍTICO' -and $text -match 'ATIVIDADE RECENTE' -and $text -match '\[ALVO\]') 'Estado crítico ou atividade recente ficou invisível'
        Assert-Dashboard ($text -notmatch 'private\.txt|C:\\Synthetic') 'Caminho privado visível sem opção'
        Assert-Dashboard ($frame[0].Text.StartsWith('+- Audit Event') -and $frame[-1].Text -match 'Ctrl\+C') 'Moldura ASCII ou rodapé ausente'
        foreach ($section in 'CONTADORES','ATIVIDADE RECENTE','ALERTAS RECENTES','SAÚDE E FONTES') {
            Assert-Dashboard (@($frame.Text -match "^\+- $section").Count -eq 1) "Seção ausente: $section"
        }
        foreach($line in $frame) {
            $cells=$line.Text.Length + [regex]::Matches($line.Text,'[^\x20-\x7eÀ-ÖØ-öø-ÿ]').Count
            Assert-Dashboard ($cells -le $columns - 2 -and $line.Text -notmatch '[\p{Cc}\p{Cf}]') 'Linha inválida no painel compacto'
        }
    }
}
$renderLive = {
    param($fixture,$activity,$width,$selection,$paths)
    Get-SamLiveFrame 'Targeted' $fixture.Elapsed $fixture.Rows 8 $fixture.Health 'SIMULAÇÃO' $fixture.Files $fixture.Detection $fixture.Containment '' $paths $activity $width 35 $selection -Unicode
}
$previewFrame=@(& $dashboard $renderLive $demo $liveActivity $Width $liveSelection $true)
Assert-Dashboard (@($previewFrame.Text -match 'C:\\Synthetic\\private\.txt').Count -eq 1) 'Caminho ausente com opção ou exposto no alerta'
Assert-Dashboard ($previewFrame[0].Text.StartsWith('┌─') -and $previewFrame[-1].Text.EndsWith('┘')) 'Moldura Unicode incompleta'
Assert-Dashboard (($previewFrame.Text -join ' ') -match '\[ALVO\].*\[INCERTO\].*ALERTAS RECENTES.*CRÍTICO.*SAÚDE E FONTES') 'Prioridade do alvo, atividade incerta ou destaque crítico ausente'
Assert-Dashboard (@($previewFrame.Text | Where-Object Length -ne ($Width - 2)).Count -eq 0) 'Linha Unicode desalinhada'
Assert-Dashboard (@($previewFrame.Text -match 'Gravados: 8.*Alvo/filhos: 2').Count -eq 1) 'Contadores compatíveis não foram agrupados'
$quiet = $demo.Clone()
$quiet.Detection = @{ emitted=0; recent=[Collections.Generic.Queue[object]]::new() }
$quietFrame = @(& $dashboard $renderLive $quiet $liveActivity 80 $liveSelection $false)
Assert-Dashboard (@($quietFrame.Text -match 'Nenhum alerta recente\.').Count -eq 1 -and
    $quietFrame[-1].Text -match 'Ctrl\+C para encerrar \| Cobertura limitada \| -ShowFilePaths') 'Estado sem alertas ou rodapé incorreto'
Assert-Dashboard (@($quietFrame.Text -match '^│ +│$').Count -eq 3) 'Espaçamento entre blocos ausente'
if($Preview -eq 'Live') { (& $dashboard $renderLive $demo $liveActivity $Width $liveSelection $false).Text; return }
Write-Output 'PASS - dashboard interativo e Plain'
