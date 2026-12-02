# Audit Event

![Audit Event](assets/audit-event.svg)

Audit Event é uma ferramenta de monitoramento e investigação de segurança para Windows, desenvolvida em PowerShell. Ela reúne eventos do sistema em um só lugar para facilitar a análise do comportamento de aplicações e identificar atividades que merecem atenção.

A coleta é local e passiva por padrão. Você acompanha os eventos pelo terminal e pode consultar os registros depois que a sessão termina.

## Para que serve?

- Acompanhar a criação e o encerramento de processos.
- Investigar conexões de rede e consultas DNS.
- Identificar atividades em arquivos, registro do Windows e serviços.
- Acompanhar alertas do Microsoft Defender e mudanças nos controles de segurança.
- Investigar um aplicativo específico e seus processos descendentes.

A disponibilidade dos eventos depende das fontes e das políticas de auditoria do Windows.

## Requisitos

- Windows com [PowerShell 7.4 ou superior](https://learn.microsoft.com/pt-br/powershell/scripting/install/installing-powershell-on-windows).
- [Sysmon](https://learn.microsoft.com/pt-br/sysinternals/downloads/sysmon) instalado e configurado para ampliar a cobertura.
- Terminal como administrador para acessar os canais protegidos.

Não é necessário instalar módulos PowerShell de terceiros. Consulte o [guia de preparação](docs/coverage.md) para configurar as fontes de eventos.

## Como usar

Clone o repositório ou baixe o ZIP pelo GitHub. Abra o PowerShell 7 na pasta do projeto.

```powershell
git clone https://github.com/joaoalmeida25/audit-event.git
cd audit-event
```

**Verificar o ambiente**

```powershell
pwsh -NoProfile -File .\Setup.ps1
```

O script verifica os requisitos e não altera as configurações do Windows.

**Conhecer o painel**

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Demo -DurationSeconds 30
```

O modo de demonstração utiliza dados sintéticos.

**Monitorar o Windows**

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Global
```

**Monitorar um aplicativo específico**

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Targeted -TargetPath "C:\Windows\System32\notepad.exe"
```

Aguarde a inicialização dos cursores antes de abrir o aplicativo. Pressione Ctrl+C para encerrar a sessão. Para definir uma duração, use `-DurationSeconds`.

## Modos de monitoramento

| Modo | Quando utilizar |
| --- | --- |
| Global | Acompanhar os eventos selecionados de todo o sistema. |
| Targeted | Investigar um aplicativo e seus descendentes, com menos eventos de fundo. |
| Hybrid | Manter a coleta global e destacar os alvos selecionados. |
| OfflineCritical | Auditar um ambiente previamente isolado, com verificações adicionais de segurança. |

O painel mostra atividades recentes, alertas, contadores e a saúde das fontes. Use `-ShowFilePaths` para visualizar os caminhos disponíveis no terminal.

## Onde ficam os resultados?

Os registros são salvos localmente em `runtime/`, em uma pasta por sessão. Comece pelo arquivo `summary.json`, que apresenta o resumo da coleta. Os demais diários detalham eventos, alertas, atividades de arquivos e saúde das fontes.

## Limitações

O Audit Event não substitui antivírus, EDR ou sandbox. Ele não captura pacotes de rede, conteúdo de arquivos ou memória. A ausência de alertas não comprova que um aplicativo é seguro.

Use em ambientes autorizados, mantenha os registros privados e analise aplicações desconhecidas em um ambiente descartável e isolado. O modo OfflineCritical não cria isolamento por conta própria. A versão 1.0.0 foi homologada nos modos Global e Targeted com cobertura parcial; a contenção nativa e o isolamento físico não foram integralmente homologados.

## Documentação

- [Preparação e cobertura das fontes](docs/coverage.md)
- [Configuração e operação](docs/operations.md)
- [Parâmetros e interpretação dos resultados](docs/reference.md)
- [Arquitetura](docs/architecture.md)
- [Atividades de arquivos](docs/file-tracking.md)
- [Regras e contenção](docs/rules.md)
- [Histórico de alterações](CHANGELOG.md)
- [Política de segurança](SECURITY.md)

## Licença

[MIT](LICENSE).
