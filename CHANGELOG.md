# Histórico de alterações

## 1.0.0 — preparação para revisão

- Seletores de alvo na linha de comando e combinação da atribuição com OfflineCritical.
- Escopo explícito de alvo, descendência, evento global e atribuição desconhecida.
- Nova tentativa de leitura do canal com diagnóstico seguro, preservação do cursor e sinalização de cobertura comprometida.
- Classificação explícita das observações de rede e das leituras reportadas no CSV Procmon.
- Painel compacto com indicadores de coleta, controles do Windows e atividades recentes.
- Documentação em português do Brasil, testes de regressão e exclusões para proteger artefatos locais.
- R4 reduz falsos positivos do SAM-PER-001 nas subárvores de atividade BAM/DAM e preserva os registros no diário, inclusive em Targeted com o seletor de persistência habilitado. Foram adicionados casos sintéticos de regressão. Os testes de regressão da correção foram aprovados em revisão independente; a homologação nativa permanece pendente.

- Identidade pública Audit Event: marca, terminal e documentação atualizados, com identificadores SAM-* e esquemas v2 preservados.
- Licença MIT e guia rápido de preparação, diagnóstico e utilização; detalhes avançados mantidos na documentação.
- Painel ao vivo compacto com prioridade para estado crítico, atividade recente, escopo de atribuição e saúde das fontes; regressões de largura, altura e privacidade.
- Targeted recupera atribuição próxima ao encerramento confirmado por GUID em uma janela de três segundos. A retenção prioriza evidências pertinentes, mantém os registros dos alertas emitidos e filtra repetições informativas limitadas pelas regras.
- Painel ao vivo em blocos com versão, contadores, atividade UTC, alertas e controles do Windows. Tem moldura Unicode, alternativa ASCII e caminhos completos opcionais.
- Revisao independente: preserva evidencias com GUID conhecido ou hash de ator indeterminado no Targeted; comparacao administrativa exige registros de fontes protegidas e identidade de evento.
- Contadores alinhados e mais espaço entre os blocos do painel quando a altura permite. O rodapé indica a opção de mostrar caminhos.
- O encerramento por duração drena uma janela fixa de registros com limite de lotes. A homologação distingue fila pendente, degradação e falha de leitura. O Targeted preserva evidências de DNS e WFP com vínculo plausível a um processo monitorado.
- Normaliza as variantes ProcessId e ProcessID de WFP (5156/5157), preservando o PID reportado pela fonte e a retenção pertinente em Targeted.
