# Arquitetura

| Componente | Responsabilidade |
| --- | --- |
| `Start-Monitor.ps1` e `Monitor.psm1` | Seleção de adaptadores, ciclo de sessão, verificação inicial e periódica, término e relatório. |
| `Configuration.psm1` | Contrato JSON estrito, perfis de fontes, caminhos locais e alvos. |
| `Telemetry.psm1` | Consulta ao Event Log, normalização XML por allowlist, deduplicação e cursor. |
| `Health.psm1` e `Setup.ps1` | Estado dos canais, serviços, Defender, firewall, rede e diagnóstico de auditoria somente leitura. |
| `Storage.psm1` | JSONL UTF-8 sem BOM, quota, rotação, flush, relatório em arquivo temporário e renomeação. |
| `Dashboard.psm1` e `Reporting.psm1` | Painel em PT-BR, qualidade das fontes, caminhos sob opção explícita e resumo JSON/CSV. |
| `Correlation.psm1` e `FileTracking.psm1` | Janelas de vida e de artefatos, atribuição global ou por alvo, normalização da trilha de arquivos e importação CSV offline. |
| `Detection.psm1` e `Containment.psm1` | Catálogo defensivo, evidência e limites por regra, planos e verificação de identidade em adaptador separado. |

## Cursores e limites

O escopo de um cursor é a sessão UUID e o canal. Cada fonte começa na cauda na primeira leitura bem-sucedida. O cursor usa ID do registro, geração lógica e uma âncora com hora UTC, provedor, canal e ID do evento. As âncoras usam metadados desses registros. A consulta busca os IDs/provedores permitidos no servidor, entre o cursor e a cauda observada, do mais antigo ao mais novo. O código divide os seletores XPath do Sysmon para limitar a complexidade de cada expressão. Uma janela esgotada avança até a cauda observada, inclusive quando só havia registros fora do perfil. Um lote cheio com um resultado adicional avança somente até o último registro retornado dentro do lote. A cauda e as âncoras relevantes para a janela são verificadas antes de aceitar o avanço.

O desaparecimento da âncora por avanço do registro mais antigo é registrado como possível perda por rollover. Uma cauda que retrocede, um canal esvaziado depois de ter âncora ou um registro que reutiliza o mesmo ID com outra identidade marcam reset. A geração aumenta em ambos os casos. Quando a retenção já apagou as evidências da transição, clear e rollover podem ser indistinguíveis. Os eventos de limpeza visíveis são contabilizados na fonte emissora. O Audit Event não estima quantos eventos selecionados se perderam.

Uma fonte indisponível tem estado `UNKNOWN` no cursor, com o motivo de disponibilidade separado no estado do canal. O cursor anterior é preservado. Se a primeira tentativa falha, a coleta começa na cauda quando recupera e marca o intervalo inicial desconhecido. Um erro de consulta ou de normalização invalida o lote inteiro. Na coleta real, o monitor tenta novamente uma vez na mesma sondagem. O cursor registra contagem, recuperação e etapa da falha. Uma falha persistente de fonte crítica ou uma lacuna de integridade compromete a cobertura. OfflineCritical bloqueia se a fonte crítica continuar ilegível após a nova tentativa. Um registro malformado persistente pode bloquear o avanço até sair da janela. `DEGRADED` indica backlog, lacunas, resets, limpeza reportada, erro interno do Sysmon observado ou intervalo inicial desconhecido. Os contadores históricos persistem até o fim da sessão. `READABLE` descreve legibilidade sem esses sinais na sessão, com cobertura condicionada ao provedor e à política. `SIMULATED` identifica estados de demo.

A chave operacional de deduplicação usa sessão, fonte, geração, ID e UTC do registro. Os cursores ficam em memória. Uma nova sessão começa na cauda, sem retomada entre sessões. A leitura descarta cada `EventLogRecord` após normalização, com DTD proibida e XML limitado a 4 Mi caracteres. O JSONL recebe somente os campos permitidos. Ao falhar na escrita, o Audit Event encerra a sessão e preserva os arquivos existentes. Falha de disco ou saída abrupta pode deixar a última linha incompleta.

Em Global, Hybrid e Targeted com polling de até 1 s e contenção desarmada, a ordenação pode reter eventos normalizados por um poll. O poll seguinte libera a fila anterior e os novos registros até o maior UTC da fila anterior. O limite em memória é um lote pendente e um lote novo por fonte, com no máximo sete fontes. OfflineCritical e sessões armadas decidem no mesmo poll. A duração finita drena a fila adquirida. No Ctrl+C, a finalização tenta gravar a fila pendente quando o host permite.

Backlog mantém o sinal de degradação e as travas já aplicáveis. A perda de âncora, reset, erro de fonte e outras falhas operacionais invalidam o estado de correlação. Linhas pendentes de antes da perda podem ser gravadas com atribuição desconhecida e ficam fora da reconstrução de vidas e artefatos. Uma regressão na mesma fonte após publicação, ou um evento atrás da fronteira global por mais de cinco minutos, é tardio. A intercalação de fontes dentro dessa janela tem contador próprio e preserva o estado. Eventos tardios e lacunas desautorizam contenção automática conforme as travas existentes.

Por padrão o ciclo aguarda até aproximadamente 1 s entre leituras e verifica a saúde a cada 15 s. Consultas locais, disco e volume podem alongar os ciclos. A leitura real é síncrona. Duração e Ctrl+C podem ter latência até o retorno de uma chamada do sistema. As observações periódicas podem perder links e rotas transitórios. O painel limita atualizações regulares a aproximadamente uma por segundo. O diário de saúde recebe snapshots periódicos e alertas de bloqueio. Os streams passam por flush nos checkpoints de saúde, na rotação e na finalização.

## Privacidade e evolução

O contrato admite metadados de evento e, conforme a fonte, GUIDs e PIDs de processo, imagem, identificadores de arquivo/registro/objeto, IP, porta, protocolo, DNS, hash do provedor, tags e operação. Caminhos e nomes livres podem conter identificadores pessoais. O monitor não lê conteúdo de arquivos do alvo, memória, credenciais ou argumentos brutos. O XML recebido da API do Windows pode conter dados sensíveis temporariamente em memória e não é gravado. Não há renderização de mensagens.

Os contratos da configuração, do catálogo e dos diários são versionados em [schemas](../schemas/). A homologação externa deve verificar o adaptador Windows, permissões, desempenho e comportamento sob retenção, carga e falhas de disco.
