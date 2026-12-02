# Referência de utilização e resultados

Consulte o [guia rápido](../README.md) para instalação e primeiros passos. Esta página mantém os detalhes técnicos de seleção, isolamento, saída e interpretação dos resultados.

## Seleção de alvos

Os parâmetros `-TargetPath`, `-TargetDirectory`, `-TargetPid` e `-TargetSha256` aceitam caminho absoluto de imagem, diretório absoluto, PID entre 1 e 4294967295 ou hash hexadecimal de 64 caracteres, respectivamente. Podem ser combinados. Sem `-Mode` ou `-ConfigPath`, a presença de um seletor escolhe Targeted. Com configuração própria, o modo do JSON é mantido salvo quando `-Mode` o substitui. Os seletores diretos somam-se a `targets` e recebem as tags `cli-path`, `cli-directory`, `cli-pid` e `cli-sha256`. Para vários alvos do mesmo tipo, use um JSON local. [Configuração padrão](../config/default.json)

Para vínculo forte, o Audit Event precisa observar o início do processo e relacionar os eventos pelo GUID. Descendência exige um vínculo de pai verificável. O fallback usa PID, imagem e uma janela de vida compatível. Na coleta real, `-TargetPid` seleciona um processo já em execução pelo PID, pela imagem e pelo instante de início. Sem um início observado no diário, atribui confiança média quando o processo continua verificável e o evento contém a imagem compatível. Um seletor PID em JSON vincula a primeira identidade correspondente cujo início foi observado durante a sessão. A correspondência por SHA-256 depende do hash da imagem do ator reportado pela fonte. Caminhos são comparados pela grafia normalizada. Imagens auxiliares, aliases e processos intermediários podem exigir investigação adicional.

## Monitoramento offline

Confirme o isolamento físico por procedimento próprio antes de executar o comando. O parâmetro declara essa confirmação. O Audit Event avalia os estados locais de interfaces e rotas, firewall, Defender, Sysmon e fontes críticas conforme configuradas. Rede ativa ou indeterminada e falhas de controles críticos acionam o bloqueio. A classificação considera loopback, interfaces virtuais, miniports, filtros e rotas residuais segundo evidências do host.

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode OfflineCritical -ConfirmPhysicalIsolation -DurationSeconds 30
$editor = Join-Path ([Environment]::SystemDirectory) 'notepad.exe'
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode OfflineCritical -ConfirmPhysicalIsolation -TargetPath $editor -DurationSeconds 30
```

Consultas DNS, bloqueios ou autorizações WFP e conexões observadas ficam nos diários e podem gerar alertas. A decisão de bloquear por isolamento depende da avaliação independente do host. A decisão de reconectar pertence ao operador.

## Terminal e diários

O painel interativo mostra modo, versão, tempo, tags, contagens, estado das fontes e atividades recentes. `-Plain` oferece saída em linhas sem códigos de terminal e é selecionado automaticamente em redirecionamento. Use `-ShowFilePaths` apenas quando quiser visualizar caminhos e destinos disponíveis durante a sessão. Essa opção controla o painel. Os caminhos reportados pelas fontes podem constar nos diários mesmo com a exibição desativada.

| Arquivo | Conteúdo |
| --- | --- |
| `events*.jsonl` | Metadados normalizados com carimbo UTC, origem, geração e ID do registro. |
| `file-activity*.jsonl` | Atividade de arquivo, operação, classificação e referência ao evento. |
| `alerts*.jsonl` | Evidência e avaliação das regras. Severidade, confiança da regra e confiança da atribuição são campos distintos. |
| `health*.jsonl` | Saúde do host e das fontes, erros, recuperações, lacunas e bloqueios. |
| `summary.json` | Motivo de término, cobertura, contadores de gravação e estado final. O CSV de resumo é opcional. |
| `containment*.jsonl` | Planos e resultados quando aplicável. Por padrão, o monitor apenas alerta. |

No diário de eventos, `scope` indica `target`, `descendant`, `global` ou `unknown`. `directTags` e `descendantTags` registram os vínculos por seletor. Em Targeted, `retentionBasis` registra a razão da retenção. Os alertas podem ser agrupados ou limitados independentemente dos registros retidos.

`networkEvidence` distingue autorização, bloqueio, conexão observada e DNS reportado. Transferência de dados exige outra fonte de evidência. Sysmon 11 reúne criação e sobrescrita. O Security 4663 registra tipo e máscara de acesso auditado. Sucesso de `ReadFile` ou `WriteFile` reportado por uma importação Procmon descreve a operação, e a marcação para exclusão pode anteceder a exclusão final. Uma regra de atividade suspeita indica necessidade de revisão. Um padrão compatível com cache ou log descreve uma classificação heurística.

| Saída | Interpretação |
| --- | --- |
| `0` | Sessão finita ou importação concluída com a cobertura parcial das fontes. |
| `10` | Configuração ou inicialização inválida. |
| `20` | Bloqueio OfflineCritical. |
| `21` | Término com cobertura comprometida. |
| `30` / `40` | Falha de armazenamento ou de execução/importação. |
| `130` | Sessão interrompida. A finalização depende do host. |

`PARTIAL` indica o limite de visibilidade das fontes. `COMPROMISED` invalida a auditoria para conclusões que dependam da cobertura perdida. `recoveries` conta novas tentativas bem-sucedidas e `lastFailure` guarda etapa, tipo de exceção e código, sem o texto bruto. Os registros persistidos antes da falha continuam disponíveis. [Arquitetura](architecture.md) · [Rastreabilidade de arquivos](file-tracking.md) · [Regras e contenção](rules.md)
