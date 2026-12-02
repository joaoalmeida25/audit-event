# Regras defensivas e contenção

O catálogo [rules/default.json](../rules/default.json) é o registro auditável de IDs, seletores, categorias, severidade, confiança, justificativa, ação e limites. O carregador rejeita sintaxe JSON inválida, chaves desconhecidas ou duplicadas, versões e tipos incorretos, IDs repetidos, enumerações incompatíveis e valores fora de faixa. Seletores são implementados no código. As regras não avaliam expressões ou regex do catálogo.

| IDs | Evidência e interpretação |
| --- | --- |
| SAM-NET-001 a 005 | Autorização ou bloqueio WFP, rede Sysmon, consulta DNS e atividade de rede em OfflineCritical. SAM-NET-005 tem severidade média. Autorizações e bloqueios do filtro descrevem decisões da plataforma. Transferência exige outra evidência. A consulta DNS não determina sua finalidade. |
| SAM-OPS-001 a 003 | Pré-requisitos do modo isolado, alterações que afetam visibilidade ou proteção, erros e perda de fonte ou armazenamento. |
| SAM-DEF-001 | O Defender reportou uma detecção (1116, CRITICAL). Confiança alta se refere ao registro do provedor. Infecção e identidade do ator permanecem indeterminadas. |
| SAM-DEF-002 | O Defender reportou uma ação (1117, INFO no catálogo padrão). O resultado permanece indeterminado, inclusive eventual remoção da ameaça. |
| SAM-ACC-001 a 004 | Máscara relevante do 4663 para categorias de credenciais, chaves, navegador e tokens, acesso a nomes de imagens de processos sensíveis e acesso bruto a disco. Consulte o tipo e a máscara. |
| SAM-EXE-001 a 006 | Thread remota, indício de adulteração, driver, descendente que inicia host de script ou imagem de pasta temporária ou de download, metadados PowerShell e execução posterior no caminho de artefato observado. |
| SAM-PER-001 | Instalação de serviço, criação ou atualização de tarefa, atividade de assinatura WMI e padrões de chave associados a persistência. |
| SAM-FIL-001 a 004 | Operação em Startup, possível executável/biblioteca/script em pasta de usuário ou temporária, cache/log compatível e pelo menos oito criações ou sobrescritas/exclusões Sysmon no mesmo GUID em até dez segundos. A classificação indica uma heurística. |

Severidade expressa o impacto potencial. `confidence` descreve a força do seletor e `attributionConfidence` descreve a identidade do ator. Um nome de processo, perfil de pasta, extensão ou acesso auditado pode ter explicação normal. Nenhum deles exclui eventos da trilha. Deduplicação de alertas usa regra, ator, operação e código em memória limitada. O limite adicional por regra usa janelas de um minuto no relógio da sessão. Os contadores `matched`, `byRule` e `throttled` incluem correspondências limitadas. `attemptedEmissions` também inclui tentativas cujo diário ficou indisponível. Todos os registros de origem entregues e admitidos pela cota permanecem nos diários.

Para o 4663 de tipo `File` em categoria sensível, a máscara deve ter ao menos um bit de `0x00010007`. Global e Hybrid emitem SAM-ACC-001 (MEDIUM). Em OfflineCritical, SAM-ACC-004 (CRITICAL) substitui o alerta base quando o seletor correspondente está no catálogo. Catálogos personalizados sem esse seletor mantêm o alerta base. A substituição acontece antes da deduplicação, e o evento segue contado na trilha.

Para `registry_activity` e `registry_value_modified`, SAM-PER-001 exclui apenas as subárvores `Services\bam\State\UserSettings`, `Services\dam\State\UserSettings` e suas variantes legadas `Services\bam\UserSettings` e `Services\dam\UserSettings`. A exceção é ancorada em `HKLM\SYSTEM` ou `\REGISTRY\MACHINE\SYSTEM`, sob `CurrentControlSet` ou `ControlSetNNN` (três dígitos). Essas subárvores armazenam registros de atividade. O evento e o caminho original seguem para o diário, inclusive em Targeted quando o seletor `persistence` estiver habilitado. Configurações de serviço, caminhos semelhantes em outras árvores e demais indicadores de persistência continuam sujeitos à regra.

OfflineCritical exige que os perfis Domain, Private e Public do firewall estejam todos `ENABLED`. Qualquer perfil `DISABLED` ou `UNKNOWN` bloqueia a sessão com saída 20 e aviso crítico SAM-OPS-001. Links ou rotas ativos ou desconhecidos também bloqueiam o modo. Em Global e Hybrid, cada perfil que entra em condição degradada gera SAM-OPS-003, com o perfil no código de evidência e atribuição desconhecida. A saúde usa a consulta local existente ao estado dos perfis. A demo usa saúde simulada.

## Planos de contenção

- `ALERTA` é o padrão, inclusive em Global. `SIMULADA` cobre `-DryRun`, demo e importação CSV. Ambos registram a decisão sem executar encerramentos.
- `ARMADA` requer `-EnableContainment` e `-ContainmentTargetTag` em Hybrid ou OfflineCritical. A tag seleciona um único alvo do tipo `Path`. Declare essa opção apenas para um aplicativo próprio e explicitamente autorizado. Descendentes com outra imagem recebem plano manual.
- Somente as regras de thread remota e adulteração são elegíveis. Exigem confiança alta para regra e ator, GUID com início observado, tag aplicável, imagem correspondente e verificação de saúde. Fonte perdida, backlog, evento tardio, perda de continuidade, estado desconhecido ou falha na verificação determinam revisão manual.
- O adaptador nativo usa um único handle para verificar PID, instante de início e caminho da imagem e, se elegível, solicitar encerramento. Protege PID do monitor, processos críticos, contas de sistema ou serviço, outros usuários/sessões e imagens em caminhos de sistema e nomes comuns de ferramentas de segurança. A proteção nominal tem cobertura limitada a nomes e caminhos conhecidos. Os critérios adicionais, a escolha explícita da imagem e a ausência de fallback por nome limitam o alcance. Uma divergência entre o timestamp do provedor e o tempo exato do Windows resulta em `identity_mismatch`, inclusive quando a fonte tem precisão insuficiente.
- Há até três tentativas por sessão. O plano é gravado e sincronizado antes da tentativa. O resultado registra sucesso confirmado, identidade divergente, proteção, indisponibilidade, falha ou saída ainda não confirmada. Em caso incerto, verifique o alvo antes de avaliar encerramento manual.

Após alerta crítico, mantenha o isolamento físico. A reconexão é uma decisão externa ao Audit Event. A coleta tem cobertura parcial. Alterações em rede, serviços, firewall, Defender ou arquivos estão fora do adaptador.
