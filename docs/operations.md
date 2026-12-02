# Operação local

Use Windows, PowerShell 7.4+ e uma pasta de saída local com permissões restritas. Os diários herdam as permissões da pasta. Execute os comandos da raiz do projeto.

## Diagnóstico

```powershell
$diagnostico = pwsh -NoProfile -File .\Setup.ps1 | Out-String
if ($LASTEXITCODE -ne 0) { throw 'Diagnóstico indisponível.' }
$prontidao = .\Check-Readiness.ps1 -DiagnosticJson $diagnostico | ConvertFrom-Json
$prontidao.modes
$prontidao.sources
$prontidao.offlineCriticalBlockers
```

`Setup.ps1` consulta o host. `Check-Readiness.ps1` avalia o JSON fornecido e informa disponibilidade de canais, políticas de auditoria e controles. Para configuração própria, use o mesmo `-ConfigPath` nos dois comandos. `READY` indica que as verificações avaliadas foram atendidas. `DEGRADED` indica lacunas e `BLOCKED` indica impedimentos. Somente após revisão documentada, `-SaclReviewed` e `-SysmonConfigReviewed` registram a declaração do operador. [Cobertura das fontes](coverage.md)

## Modo Targeted

Para vários alvos do mesmo tipo, copie `config/default.json` para uma pasta privada, configure o modo e substitua o array `targets`.

```json
"targets": [
  {"type":"Path","tag":"app","value":"C:\\Laboratorio\\App\\app.exe"},
  {"type":"Path","tag":"worker","value":"C:\\Laboratorio\\App\\worker.exe"},
  {"type":"Directory","tag":"plugins","value":"C:\\Laboratorio\\Plugins"}
]
```

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Targeted -ConfigPath private\targeted.local.json -Plain -OutputPath runtime\targeted
```

Aguarde os cursores antes de iniciar os alvos. O seletor de diretório verifica o limite de componente no caminho da imagem. O caminho de um arquivo acessado pelo processo fica fora da seleção do ator. Use `-FileTargetTag` para destacar a atividade atribuída a uma tag. O painel mostra o último caminho do filtro com `-ShowFilePaths`.

`targetSelection` contabiliza linhas processadas, retidas, filtradas e aceitas sem gravação concluída. `uncertainRetained` conta eventos retidos pela incerteza sem tag. `retainedAlerts` conta os avisos gravados. `detection.attemptedEmissions` conta as emissões tentadas. Eventos que permaneceram na fonte ficam fora desses contadores.

## Diários e falhas

Leia o primeiro segmento de cada diário seguido dos segmentos numerados. Cruze as referências por sessão, fonte, geração e ID do registro. Consulte `summary.json` para saber como a sessão terminou, quais fontes permaneceram disponíveis e onde houve comprometimento de cobertura.

```powershell
$sessao = Get-ChildItem -LiteralPath runtime\targeted -Directory |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
Get-Content -LiteralPath (Join-Path $sessao.FullName 'summary.json') -Raw | ConvertFrom-Json
```

Ctrl+C solicita a parada. Uma saída abrupta pode deixar o resumo ausente ou a última linha incompleta. Preserve os segmentos já gravados. Se a fonte apresentou falha, verifique o diagnóstico de etapa no resumo e os snapshots de saúde. Após um bloqueio em OfflineCritical, siga o procedimento de isolamento do ambiente.

## Validação em laboratório

Após o diagnóstico, execute uma aplicação benigna em uma pasta descartável. Registre horário e ações esperadas e confronte os registros do provedor com os diários. Inclua início e término de processo, leitura e escrita de dados fictícios e renomeação e exclusão de arquivos de teste. Registre cobertura, latência, lacunas e duplicações. Valide retenção e backlog com volume controlado e verifique a finalização com Ctrl+C. A homologação física e a contenção nativa exigem ensaios autorizados e específicos. [Rastreabilidade de arquivos](file-tracking.md) · [Regras e contenção](rules.md)

Em Targeted, eventos informativos de fundo podem ser filtrados apos limitacao de alertas. Eventos com GUID conhecido do alvo, mas sem vinculo temporal conclusivo, e incertezas pertinentes a seletores SHA-256 sao preservados sem promover a atribuicao. Use Global quando precisar de uma trilha ampla; o filtro nao certifica a ausencia de atividade.
