# arca: Estado do Projeto

> Última atualização: 2026-12-31 (Sessão 280: teto de bytes no `get_manifests` do `HubStore` para o P44 do anchor, arca#1105; estado detalhado em `OVERVIEW.md` e `SESSIONS.md`)

## Como usar este arquivo

Leia o arquivo relevante para o que você precisa:

| Para saber sobre | Leia |
|---|---|
| O que o MVP deve fazer, modelo de dados, backends e fases | `SPEC.md` |
| Visão geral, stack e status | `OVERVIEW.md` |
| O que o Warden já tem de storage e sync (Fase 0, P-01) | `FASE0-P01.md` |
| Interface `BlobStore`, formato do manifest e protocolo da v1 | `SPEC-TECNICA.md` |
| Modelo de ameaças e o que decide "fonte única" (Fase 4, rascunho) | `AMEACAS.md` |
| Roteiro dos experimentos do MVP (`SPEC.md` §10), para o dono executar | `VALIDACAO.md` |
| Subir, atualizar, girar chaves e excluir conta no gateway hospedado | `runbook.md` |
| Decisões em aberto | `PENDING.md` |
| Decisões tomadas e seus motivos | `adr/` |
| Log de sessões de trabalho (mais recente no topo) | `SESSIONS.md` |

**Ao começar uma sessão:** use `/projeto arca` na raiz do workspace.
**Ao terminar uma sessão:** adicione a entrada no topo de `SESSIONS.md` e atualize `PENDING.md`.
**Ao tomar uma decisão não óbvia:** registre um ADR em `adr/` (pergunte antes de criar).
**Fluxo:** branch por tarefa, PR por intenção, `guard` verde antes de mesclar. Regras gerais em `AGENTS.md` do workspace.
