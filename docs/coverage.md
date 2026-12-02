# Cobertura e preparação administrativa

| Perfil e canal | IDs selecionados | Condição e limite |
| --- | --- | --- |
| Sysmon — `Microsoft-Windows-Sysmon/Operational` | 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 25, 26, 27, 28, 29, 255 | Instalação, versão, filtros e configuração determinam a geração de cada evento. 2 observa timestamp de criação, 11 criação ou sobrescrita, 15 fluxo alternativo, 26 exclusão, 27 e 28 bloqueios e 29 detecção de criação de PE. A allowlist exclui 23, que pode arquivar arquivos apagados. Consulte [rastreabilidade](file-tracking.md). |
| Security — `Security` | 4688, 4689, 4697, 4698, 4702, 4719, 1102, 5156, 5157, 4657, 4663 | Permissão para o canal e auditoria efetiva. 4688/4689 dependem de criação/término de processo. 4697 depende de Security System Extension. 4698/4702 dependem de Other Object Access Events. 4719 indica alteração de política de auditoria e 1102 indica limpeza do canal de segurança. 4657/4663 exigem a política correspondente e SACL compatível. |
| System — `System` | 7045, 7036, 104 | Instalação e mudança de estado de serviço, conforme reportado pelo SCM, e limpeza de log reportada pelo Eventlog. A coleta preserva metadados selecionados, sem gravar a linha de comando configurada do serviço. |
| Defender — `Microsoft-Windows-Windows Defender/Operational` | 1116, 1117, 5001, 5007 | Detecção e ação reportadas pelo Defender, desativação de proteção em tempo real e mudança de configuração. A coleta preserva metadados, sem incluir conteúdo de detecções ou valores de configuração. |
| DNS — `Microsoft-Windows-DNS-Client/Operational` | 3008 | Perfil limitado à conclusão de consulta reportada pelo DNS Client quando disponível na versão e com o canal ativo. Registra nome/estado quando o esquema os fornece. Resolução em aplicativo, cache e DNS criptografado podem apresentar visibilidade diferente. |
| PowerShell — `Microsoft-Windows-PowerShell/Operational` e PowerShellCore — `PowerShellCore/Operational` (opcional) | 4103, 4104, 4105, 4106 | O registro depende da versão e da política. O coletor retém apenas metadados de sistema desses registros e uma operação fixa. A configuração padrão seleciona Windows PowerShell. Acrescente `PowerShellCore` explícita e deliberadamente para o outro canal. |

5156 registra uma conexão permitida pela Windows Filtering Platform. Ele não comprova a transmissão de bytes ou vazamento. 5157 registra um bloqueio pela plataforma. Sysmon 3 registra atividade de conexão observada conforme suas regras. Os perfis não capturam pacotes e o volume de eventos não serve como veredicto de segurança.

## Diagnóstico e provisão

Execute `Setup.ps1` para consultar versão, ferramentas/cmdlets, espaço, token administrativo, legibilidade de canais, Defender em tempo real, firewall por perfil, adaptadores e rotas IPv4/IPv6. O diagnóstico do Sysmon procura nomes de serviço padrão. Nomes personalizados podem aparecer como `NOT_FOUND_BY_STANDARD_NAME`. Acessibilidade de um canal, auditoria habilitada e geração de um determinado evento são verificações distintas.

O diagnóstico consulta sete subcategorias por GUID com `auditpol /get /r`, em modo somente leitura. Nos esquemas CSV de seis colunas reconhecidos em PT-BR e EN-US, a configuração de inclusão é normalizada para `NONE` (Sem Auditoria), `SUCCESS`, `FAILURE` ou `SUCCESS_AND_FAILURE`. O diagnóstico retorna `UNKNOWN` quando a consulta falha, o esquema ou valor é desconhecido, o CSV é inconsistente, o GUID está ausente ou duplicado, ou a exclusão da subcategoria está preenchida. A saída de auditoria contém apenas os estados por subcategoria, sem nomes de computador ou CSV bruto.

Instalação ou alteração de fontes é uma etapa administrativa separada, com consentimento e plano de reversão definidos antes de mudar o host.

1. Consulte a orientação oficial do Sysmon e revise origem, assinatura, versão e configuração. Em uma implantação autorizada, guarde a configuração anterior, revise os filtros e eventos de volume alto, e use o procedimento de instalação ou configuração oficial apropriado à versão. Valide serviço e canal com `Setup.ps1` e com eventos controlados sem dados pessoais em um host de homologação. Para reversão, restaure a configuração anterior, ou use o procedimento oficial de remoção apenas se o componente tiver sido introduzido pela mudança e houver autorização para removê-lo.
2. Para WFP, guarde a política efetiva anterior. A subcategoria **Audit Filtering Platform Connection** com sucesso produz 5156 e com falha produz 5157, conforme os casos documentados. Ajuste por mecanismo administrativo aprovado e confirme a política efetiva em hosts de teste. Volume e retenção de Security exigem homologação. Para DNS, verifique a presença e o estado do canal **DNS Client Operational** e habilite-o somente se aprovado. Preserve o estado anterior e restaure a política e o canal por meio do procedimento administrativo previsto se a mudança for revertida. Não habilite captura de conteúdo como parte da coleta desta fase.
3. Para 4688, habilitação de auditoria de criação de processo é independente da inclusão da linha de comando no evento. O Audit Event não precisa dessa inclusão. Para 4657/4663, verifique política e SACL no objeto em ambiente controlado. Revise a ação e o volume previstos antes de ampliar o escopo.

## Ferramentas manuais

Procmon e Autoruns são opcionais. A captura continua manual. O Audit Event aceita CSV local exportado pelo operador em uma sessão offline, conforme [rastreabilidade de arquivos](file-tracking.md). Quando o operador fornece explicitamente `-ToolDirectory`, o diagnóstico informa o estado Authenticode dos executáveis conhecidos. Para um diagnóstico sem comunicação de revogação iniciada pelo subsistema de confiança do Windows, rode a inspeção de assinaturas em host já isolado.

Para uma captura PML externa aprovada, use janela finita, comece com filtros estreitos e acompanhe o tamanho em um diretório privado com uma cota aplicada pelo operador. A cota JSONL do Audit Event se aplica aos arquivos gerados pelo monitor. PML, CSV de origem e baselines do Autoruns exigem os mesmos controles de privacidade.

Referências oficiais fornecidas para consulta na etapa administrativa:

- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Eventos do Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- [Audit Filtering Platform Connection](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-filtering-platform-connection)
- [Evento de segurança 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688)
