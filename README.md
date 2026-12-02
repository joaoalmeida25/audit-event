# Audit Event

![Audit Event - Security Observability](assets/audit-event.svg)

**Observe. Correlacione. Investigue.**

Auditoria comportamental e observabilidade de segurança para Windows, desenvolvida em PowerShell. O Audit Event reúne eventos de processos, rede, DNS, arquivos, registro e controles de segurança para ajudar a investigar o comportamento de aplicações.

A coleta é local e passiva por padrão. A ferramenta não substitui um antivírus, EDR ou sandbox, não cria isolamento físico e não certifica que um aplicativo é seguro.

## 1. Requisitos

| Componente | Finalidade |
| --- | --- |
| Windows e PowerShell 7.4+ | Executar os scripts e módulos do projeto. |
| Sysmon | Ampliar a observação de processos, arquivos, conexões e outras atividades. Necessário para a cobertura crítica padrão. |
| Windows Event Log e políticas de auditoria | Disponibilizar eventos de Security, System, Defender, DNS e PowerShell, conforme a configuração. |
| Terminal elevado | Ler canais protegidos e realizar a preparação administrativa autorizada. |
| Espaço em disco local | Reserva padrão de 1 GiB; limite de 100 MiB para os diários de cada sessão. |

Não é necessário instalar módulos PowerShell de terceiros para executar o projeto. Procmon e Autoruns são ferramentas opcionais de investigação manual.

## 2. Instalação e preparação

### PowerShell

Se o PowerShell 7 ainda não estiver instalado, execute no terminal:

```powershell
winget install --id Microsoft.PowerShell --exact --source winget
```

Alternativamente, use o [instalador oficial do PowerShell](https://learn.microsoft.com/pt-br/powershell/scripting/install/installing-powershell-on-windows?view=powershell-7.4). Abra uma nova janela do PowerShell 7 (como administrador para leitura dos canais protegidos) e confira:

```powershell
$PSVersionTable.PSVersion
```

### Sysmon e fontes do Windows

1. Obtenha o Sysmon no [Microsoft Sysinternals](https://learn.microsoft.com/pt-br/sysinternals/downloads/sysmon) ou utilize a opção integrada ao Windows, quando disponível e compatível. Se já estiver instalado, preserve a configuração existente.
2. Para uma instalação nova via Sysinternals, extraia os arquivos, verifique a assinatura digital e siga o [guia oficial de instalação e configuração](https://learn.microsoft.com/pt-br/windows/security/operating-system-security/sysmon/how-to-enable-sysmon).
3. Revise o XML de configuração antes de instalar. A geração de eventos de conexão (3), criação de arquivos (11), processos (1 e 5), DNS (22) e demais categorias depende dos filtros e da versão. A configuração padrão de instalação não garante todas as categorias.

Exemplo de instalação Sysinternals em um Windows x64 de laboratório autorizado, com um XML previamente revisado (ajuste os caminhos; o projeto não inclui esse XML):

```powershell
Get-AuthenticodeSignature 'C:\Ferramentas\Sysmon\Sysmon64.exe'
# Prossiga apenas se a assinatura e a origem forem verificadas.
& 'C:\Ferramentas\Sysmon\Sysmon64.exe' -i 'C:\Ferramentas\Sysmon\sysmonconfig.xml'
```

Para a trilha Security, a geração de eventos depende das políticas efetivas de auditoria: processos (4688/4689), conexões WFP (5156/5157) e acesso a objetos (4657/4663). Este último também depende da SACL do objeto. Verifique os canais DNS e PowerShell conforme necessário. O [guia de preparação administrativa](docs/coverage.md) detalha as fontes e os cuidados de configuração e reversão.

### Obter o projeto e verificar o ambiente

Baixe o código-fonte pelo GitHub (Code > Download ZIP) ou clone o repositório quando publicado. Extraia o ZIP, se aplicável, e abra o PowerShell 7 na pasta que contém `Start-Monitor.ps1`.

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Version
$diagnostico = pwsh -NoProfile -File .\Setup.ps1 | Out-String
if ($LASTEXITCODE -ne 0) { throw 'Diagnóstico indisponível.' }
$prontidao = .\Check-Readiness.ps1 -DiagnosticJson $diagnostico | ConvertFrom-Json
$prontidao.modes
$prontidao.sources
$prontidao.offlineCriticalBlockers
```

**Setup.ps1 é um diagnóstico somente leitura**, não um instalador. Check-Readiness.ps1 interpreta o diagnóstico: READY indica verificações atendidas, DEGRADED indica lacunas e BLOCKED indica impedimentos. Acessar um canal não garante que ele esteja produzindo todos os eventos desejados.

## 3. Primeira execução

Teste a interface com dados sintéticos, sem executar aplicações desconhecidas:

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Demo -DurationSeconds 5
```

### Global — observar a máquina

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Global -DurationSeconds 30
```

### Targeted — investigar um aplicativo

Em um laboratório autorizado, use um aplicativo conhecido como alvo. Inicie o monitor antes do aplicativo e aguarde a inicialização dos cursores.

```powershell
$editor = Join-Path ([Environment]::SystemDirectory) 'notepad.exe'
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Targeted -TargetPath $editor -ShowFilePaths -DurationSeconds 30
```

Abra o aplicativo em outro terminal e realize ações benignas com dados fictícios. Para observar um processo já em execução, use `-TargetPid` com o PID correto. Atribuição depende das evidências disponíveis; iniciar o monitor antes do alvo favorece a correlação.

### Hybrid — observar a máquina e destacar o alvo

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Hybrid -TargetPath $editor -DurationSeconds 30
```

### OfflineCritical — auditoria em ambiente isolado

Somente após confirmar o isolamento físico do ambiente de teste, com as proteções do Windows habilitadas:

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode OfflineCritical -ConfirmPhysicalIsolation -DurationSeconds 30
```

O modo também aceita seletores de alvo. Bloqueia a execução quando a conectividade está ativa ou indeterminada ou quando controles/fontes críticas falham. Consultas e eventos de rede são evidências para análise, não prova de transferência. O parâmetro confirma uma condição estabelecida pelo operador, não desativa a rede.

| Modo | Escopo |
| --- | --- |
| Global | Eventos selecionados de todo o host. |
| Targeted | Alvo, descendentes, evidências de regras globais e incertezas relevantes; pode filtrar outros eventos. |
| Hybrid | Trilha global com atribuição de alvos. |
| OfflineCritical | Trilha global com isolamento declarado e verificado no host. |

O painel ao vivo exibe versão, modo, tempo decorrido e estado da sessão. Contadores, atividade recente, alertas e saúde das fontes aparecem em blocos separados. A atividade recente usa UTC, dá prioridade ao alvo e identifica o escopo como ALVO, FILHO, GLOBAL ou INCERTO. O painel se adapta ao tamanho do terminal e usa moldura ASCII em consoles sem suporte a Unicode. Use `-ShowFilePaths` para exibir caminhos completos.

Prévia estática com dados de teste:

    pwsh -NoProfile -File .\Test-Dashboard.ps1 -Preview Live -Width 80

Para execução contínua, omita `-DurationSeconds`; encerre com Ctrl+C. O modo `-Plain` oferece saída textual sem painel interativo.

## 4. Alvos e configuração

| Parâmetro | Uso |
| --- | --- |
| `-TargetPath` | Caminho absoluto da imagem do executável. |
| `-TargetDirectory` | Diretório absoluto das imagens dos processos. |
| `-TargetPid` | PID de um processo em execução. |
| `-TargetSha256` | Hash SHA-256 da imagem, quando reportado pela fonte. |
| `-OutputPath` | Pasta local de saída. |
| `-ShowFilePaths` | Exibir caminhos disponíveis no painel. |
| `-ConfigPath` | Usar uma configuração JSON própria. |

Sem modo ou configuração explícitos, um seletor direto escolhe Targeted. Para vários alvos do mesmo tipo ou configurações personalizadas, copie [config/default.json](config/default.json) para uma pasta privada e siga o [guia de operação](docs/operations.md). Não publique configurações com caminhos pessoais.

## 5. Onde encontrar os resultados

Cada sessão cria uma pasta própria em `runtime/` (ou no caminho escolhido com `-OutputPath`).

| Arquivo | Conteúdo |
| --- | --- |
| `summary.json` | Resultado da sessão, cobertura e estado final. |
| `alerts*.jsonl` | Alertas e respectivas evidências. |
| `events*.jsonl` | Eventos normalizados. |
| `file-activity*.jsonl` | Atividades de arquivos reportadas pelas fontes. |
| `health*.jsonl` | Saúde da coleta, erros, recuperações e lacunas. |
| `containment*.jsonl` | Planos e resultados, quando aplicável. |

Comece pelo resumo. Uma sessão `COMPROMISED` não sustenta conclusões que dependam da cobertura perdida. `PARTIAL` indica visibilidade limitada às fontes disponíveis, e não garantia de segurança. Consulte a [referência de utilização e resultados](docs/reference.md) para os códigos de saída, atribuição e interpretação de evidências.

## 6. Organização do projeto

| Caminho | Responsabilidade |
| --- | --- |
| `Start-Monitor.ps1` | Entrada principal; carrega os módulos automaticamente. |
| `Setup.ps1` / `Check-Readiness.ps1` | Diagnóstico e prontidão. |
| `modules/` | Coleta, correlação, detecção, arquivos, armazenamento, saúde, painel e contenção opcional. |
| `config/` / `rules/` | Configuração e catálogo de regras defensivas. |
| `schemas/` | Contratos JSON de configuração e saída. |
| `tests/` / `Test-*.ps1` | Fixtures e testes automatizados. |
| `docs/` / `assets/` | Documentação técnica e identidade visual. |

Os identificadores internos SAM-* e os contratos JSON v2 são preservados por compatibilidade.

## 7. Testes e limitações

```powershell
pwsh -NoProfile -File .\Test-Monitor.ps1
pwsh -NoProfile -File .\Test-Dashboard.ps1
pwsh -NoProfile -File .\Test-Homologation.ps1 -Mode Synthetic
```

A versão 1.0.0 tem 64 verificações automatizadas aprovadas. A homologação nativa de Sysmon e Security, o isolamento físico e a contenção nativa permanecem pendentes. Ausência de alertas não prova ausência de atividade maliciosa. A coleta não captura pacotes de rede, conteúdo de arquivos ou memória; leituras e escritas dependem da fonte e da política de auditoria.

Use somente em ambientes autorizados. Guarde os logs em armazenamento privado e nunca publique registros reais sem revisão de privacidade. Para binários desconhecidos, utilize um ambiente descartável isolado; não confie somente no monitor.

## 8. Documentação e licença

- [Cobertura e preparação administrativa](docs/coverage.md)
- [Guia de operação](docs/operations.md)
- [Referência de utilização e resultados](docs/reference.md)
- [Arquitetura](docs/architecture.md)
- [Rastreabilidade de arquivos e Procmon](docs/file-tracking.md)
- [Regras e contenção](docs/rules.md)
- [Histórico de alterações](CHANGELOG.md) e [política de segurança](SECURITY.md)

Distribuído sob a [licença MIT](LICENSE). Ferramentas externas da Microsoft possuem suas próprias licenças e não são redistribuídas neste repositório.
