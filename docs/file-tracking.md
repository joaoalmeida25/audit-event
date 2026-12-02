# Rastreabilidade de arquivos

`file-activity.jsonl` registra a atividade de arquivo entregue pelas fontes selecionadas, inclusive acessos auditados inconclusivos, tentativas malsucedidas e atividade sem atribuição. A referência de origem usa `sessionId`, `source`, `generation` e `recordId`. Em CSV, `recordId` é o número da linha de dados. Os registros incluem UTC, imagem e PID do ator quando observados, GUID, ascendência de até oito membros, confiança e base da atribuição, tags, operação, caminhos documentados, resultado e motivo. A imagem carregada pertence ao artefato. Hashes vêm dos campos autorizados do provedor e levam `hashRole`.

| Fonte | Observação | Limite |
| --- | --- | --- |
| Sysmon 2 | Mudança do timestamp de criação | O arquivo pode existir desde antes da observação. |
| Sysmon 11 | Criação ou sobrescrita | O evento deixa a distinção em aberto. |
| Sysmon 15 | Fluxo alternativo observado | Somente metadados permitidos. O SHA-256 fornecido pelo evento refere-se ao arquivo base. |
| Sysmon 26 | Exclusão observada | A disponibilidade depende da versão e dos filtros. O evento 23 de arquivamento fica fora da allowlist. |
| Sysmon 27 e 28 | Bloqueios de criação de PE ou de shredding, respectivamente | Só aparecem se estiverem disponíveis e forem gerados pela configuração do provedor. |
| Sysmon 29 | Detecção de criação de PE | Depende do suporte e da configuração. |
| Sysmon 6 e 7 | Carregamento de driver ou imagem | O caminho e hash identificam o artefato carregado. O ator pode estar ausente, em especial no 6. |
| Security 4663 | Acesso auditado com `ObjectType` e `AccessMask` | Exige auditoria efetiva, SACL e permissão de leitura do canal. Só `ObjectType=File` sustenta classificação explícita como arquivo. A máscara indica direitos auditados. A conclusão, o volume e o conteúdo de I/O permanecem desconhecidos. |
| Security 4657 | Modificação de valor de registro | Permanece no diário normalizado de eventos. |

Os caminhos são dados do provedor. `originPath` e `destinationPath` são preenchidos quando o caminho completo foi observado. Um fragmento de origem pode aparecer em `reportedPath`. Uma origem UNC observada pode constar como texto. O monitor compara grafias de caminhos locais, sem abrir os artefatos, percorrer perfis ou resolver aliases.

O monitor ordena pelo UTC do cabeçalho do evento. A correlação por GUID observa o ciclo de vida dentro do cache limitado. O fallback por PID e a relação por caminho usam janelas de até cinco minutos. Atribuição alta usa GUID e início observado. O fallback requer PID, imagem compatível e uma única janela de vida possível no horário reportado. Vidas sobrepostas, o instante exato de início e inícios ou terminações sem identificação suficiente podem tornar o fallback indisponível. Em registros com GUID, `pidLifetimeUncertain` indica que o limite do fallback já foi atingido e bloqueia elegibilidade para contenção. Uma terminação ou um pai que chega fora da janela de reordenação pode deixar a linha anterior incerta. Atribuições já gravadas permanecem como observadas na época.

Tags percorrem uma relação pai-filho verificada por GUID. Um PID de configuração sinaliza a primeira identidade compatível cujo início foi observado naquela sessão. O parâmetro -TargetPid fixa a identidade de um processo em execução. Reuso ambíguo e vínculos ausentes podem resultar em `UNKNOWN` ou ascendência incerta. Perda de fonte e eventos realmente tardios invalidam as inferências em cache. `-FileTargetTag` destaca a contagem atribuída e, junto de `-ShowFilePaths`, mostra o último caminho do recorte selecionado. Em Targeted, a retenção seletiva preserva atividade relevante mesmo quando a atribuição é incerta. Consulte o [modo Targeted](operations.md#modo-targeted).

Sysmon sozinho oferece visibilidade parcial de arquivos. O ID 11 comprova a classe conjunta de criação ou sobrescrita reportada pelo provedor. Escritas independentes em arquivos existentes e renomeações precisam de evidência própria. Uma máscara 4663, por exemplo `0x2` (WriteData) ou `0x4` (AppendData) em um arquivo auditado, permanece `audited_file_access` e descreve os direitos auditados. A confirmação de escrita completada, quantidade de bytes e destino de renomeação exige outra evidência. SACL em laboratório controlado e a exportação manual de Procmon são fontes de evidência separadas.

Uma execução posterior compatível ganha o registro derivado `artifact_execution_correlated`. A relação contém a referência ao evento de arquivo e confiança `MEDIUM` baseada no caminho idêntico e ordem temporal. A identidade dos bytes, aliases, renomeações sem destino e mudanças entre observações ficam em aberto. O resumo conta essas relações separadamente e inclui a linha derivada no total de atividades do diário.

## Procmon offline

Exporte manualmente do PML, no próprio Procmon, um CSV local com cabeçalho em inglês `Time of Day,Process Name,PID,Operation,Path,Result,Detail`. Use UTF-8, um único dia e um único deslocamento UTC para toda a exportação. A data e o deslocamento são informados pelo operador. Se a captura atravessar meia-noite ou mudar de deslocamento, divida a exportação primeiro. Use pasta privada e filtro manual de filesystem. O Audit Event abre apenas o CSV explicitamente indicado e entrega registros à medida que o lê.

```powershell
pwsh -NoProfile -File .\Start-Monitor.ps1 -Mode Global -Plain -ProcmonCsv private\capture.csv -ProcmonDate 2025-01-01 -ProcmonUtcOffsetMinutes -180 -OutputPath runtime\procmon
```

| Operação Procmon | Interpretação |
| --- | --- |
| `ReadFile` | Leitura ou tentativa conforme o resultado reportado. O CSV importado conserva metadados da operação. |
| `WriteFile` | Sucesso, pendência, falha reconhecida ou resultado desconhecido. Uma linha de sucesso relata a operação de escrita, sem medir bytes persistidos. |
| `CreateFile` | Abertura, criação, sobrescrita ou substituição se `OpenResult` explícito. `Disposition: Open` com sucesso indica abertura. Sucesso com `Create` ou `Overwrite` exclusivos produz uma operação marcada como inferida. Disposições ambíguas como `OpenIf` deixam o resultado específico em aberto. |
| `SetRenameInformationFile` | Sucesso ou tentativa conforme o resultado. O destino só é preenchido por `FileName` explicitamente rotulado na sintaxe reconhecida e com caminho local completo. |
| `SetDispositionInformationFile` | Disposição reportada, marcação de exclusão quando explícita, ou tentativa. A exclusão final pode depender do fechamento dos handles. |

O importador ignora outras operações. `Detail` é transitório e os resultados salvos vêm de enumerações reconhecidas. Nome e PID de Procmon ficam como metadados não verificados. A importação ocorre depois da captura e exportação externas. Ela tem o atraso dessas etapas e não observa Procmon ao vivo, lê PML diretamente ou mescla timelines de sessões diferentes.

Limites padrão do CSV de 16 MiB, 50 mil linhas de dados e 8.192 caracteres por linha. O importador aceita unidades de disco locais montadas diretamente e rejeita aspas malformadas, campos com quebra de linha, traversal no caminho de entrada e pontos de reanálise no caminho aberto. Erros interrompem a importação e preservam linhas já gravadas com estado `ABORTED_PARTIAL`. A sessão offline dispensa consulta às fontes de eventos e saúde do host.

## Cota e privacidade

Os fluxos rodam sob a mesma cota, sem remoção de segmentos anteriores. A pré-checagem considera juntos o registro normalizado e a atividade de arquivo. Falhas de E/S ainda podem interromper uma gravação em andamento. O resumo inclui totais por operação, classificação, resultado, processo e pasta. Rótulos longos ou acima do limite de oito grupos por processo e por pasta vão para `[outros]`. Somente metadados do provedor são persistidos. Mantenha arquivos de origem e de saída em pasta local com permissões restritas e ignorada pelo Git.

Referências de semântica dos provedores. [Eventos do Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events), [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon).
