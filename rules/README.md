# Catálogo de regras

`default.json` define o catálogo v2. O monitor valida a versão, os tipos, os limites, os IDs e a política de ação antes de iniciar uma sessão. O [contrato JSON](../schemas/rules-v2.schema.json) e a [documentação de regras](../docs/rules.md) descrevem os campos e a evidência exigida.

Vincule os registros de uma sessão por `sessionId`, `source`, `generation` e `recordId`. Process GUIDs são opcionais e PIDs são reutilizáveis. Compare `utc` e leia a confiança de atribuição, as lacunas, os resets e o backlog antes de interpretar uma sequência.
