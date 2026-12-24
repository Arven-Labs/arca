# Runbook de produção do gateway (`arca-gateway`)

Estado desta edição (Sessão 235, 2026-12-24): escrito a partir da leitura do código
(`crates/arca-gateway/src/`), do [ADR 0019](adr/0019-gateway-hospedado-do-contrato-arca-v1.md)
itens 1 a 11, do `SPEC-TECNICA.md` §4.2 e do registro de sessões. **Nada descreve um host real
exercido:** o CI cobre o host, o ledger e o purge em loopback e contra o Garage do job
`s3-garage`; os limites não medidos estão no fim. Em caso de divergência, o código e o ADR 0019
mandam.

## O que sobe

- **`arca-gateway`** — único processo cliente do S3; fala HTTP/1.1 do contrato `/arca/v1/` no
  endereço de `ARCA_GATEWAY_LISTEN`, guarda o ledger SQLite e atende várias contas no **mesmo
  bucket** (o prefixo `acct-<sha256 do account_id>/` é aplicado pelo servidor). Não tem TLS
  embutido, healthcheck nem arquivo de configuração: só ambiente.
- **`arca-gateway-purge`** — ferramenta separada de exclusão definitiva de uma conta; usa a
  credencial S3 **de delete**, que não fica no gateway, e o mesmo ledger SQLite.
- **Ledger e travas** — `ARCA_GATEWAY_LEDGER_PATH` (SQLite, WAL, `synchronous=FULL`), mais um
  arquivo de trava por conta (`acct-<64 hex>`, sem a barra) no **mesmo diretório** do ledger.

Rotas (contrato completo em `SPEC-TECNICA.md` §4.2): `PUT`/`GET`/`HEAD`
`/arca/v1/objects/{blob|manifest}/{hex}`; `GET /arca/v1/objects?kind=blob|manifest&after=<hex>&limit=<n>`;
`DELETE` responde `405`. Teto de objeto: blob até 256 MiB + 1 KiB, manifest até 64 MiB + 1 KiB;
até 900.000 objetos por conta.

**Uma instância só.** O ledger, os semáforos e o limitador são locais ao processo; das duas
instâncias continuam fora do desenho. O lock de conta usa `flock` consultivo e **só Unix**: fora
do Unix o `PUT` é recusado e o purge se recusa a rodar.

## Antes de subir: provedor, proxy e credenciais (ADR 0019 item 10)

- **Bucket sem versionamento e sem Object Lock.** Provedor que não permita desligar os dois é
  inelegível. **Sem cópias persistentes, snapshots, replicação nem backup do bucket**;
  replicação/backup do provedor ficam desligados. Cópia temporária de manutenção, se existir,
  é removida pelo operador no mesmo escopo da exclusão. O `replication_factor` interno do
  Garage foi permitido como redundância viva, não como cópia. **B2 real não foi medido**; no
  Garage v2.5.0 a conferência foi só de fonte/docs: não há versionamento/Object Lock/replicação
  de bucket pelo S3, mas o log de acesso padrão em `info` grava IP, access key e URI com o
  prefixo `acct-<hash>/` — suprima o target do log ou não persista esses logs (sem
  `debug`/`trace`), e não deixe `metadata_auto_snapshot_interval` ligado (o exemplo de
  `garage.toml` traz `"6h"`) nem guarde cópias dos diretórios de metadados. O GC interno do
  Garage mantém bloco/tombstone em disco por 600 s/24 h depois do delete lógico.
- **Logs externos.** O gateway não tem log de acesso por requisição e não lê `User-Agent`;
  seus logs são só strings fixas: `arca-gateway: listening on <listen>`,
  `arca-gateway: reconciled <account_label> confirmed=... released=...`, o motivo fixo de
  recusa de auth (`arca-gateway: auth refused: ...`, sem token/`kid`/`sub`/IP) e erros fixos de
  subida/config. O IP só vive no limitador em memória e no `X-Forwarded-For` lido do proxy. O
  proxy TLS, a hospedagem e o provedor **não devem persistir log de acesso que associe IP a
  conta** (sem access log, ou só métricas agregadas sem conta); `Authorization`/token nunca em
  log. No purge, o operador descarta logs antigos que citem `account_label` (inclusive a linha
  `reconciled ...` de subida). A ferramenta não apaga logs externos.
- **Proxy TLS.** Termine o TLS num proxy na frente e escute o gateway em loopback (ou firewall
  fechado para o resto). Atrás do proxy, o IP do socket é o do proxy: configure
  `ARCA_GATEWAY_TRUSTED_PROXIES` com os CIDRs **só** do proxy para o limitador por IP usar o
  `X-Forwarded-For` (um único cabeçalho, lido da direita para a esquerda; endereço fora dos
  CIDRs confiáveis é o cliente; cabeçalho ausente/múltiplo/ilegível cai no IP do socket).
  Sem a variável, o `X-Forwarded-For` é ignorado e o limite por IP vale para o proxy inteiro.
  Atrás do proxy, o teto global de conexões (64) vale para o proxy: **o front deve limitar
  conexões e taxa** (conexões lentas pré-auth só são limitadas por esse teto). Medir se o `429`
  chega pelo proxy TLS escolhido antes de abrir para usuários ainda não foi feito (P-53 (b)).
- **Credenciais S3.** A credencial do gateway lista, lê e grava, **sem apagar**; a credencial do
  purge (delete) vive fora do gateway e só é usada pelo `arca-gateway-purge`. Nenhuma das duas
  vai para código, arquivo versionado ou log; guarde o arquivo de ambiente com permissão
  restrita (ex.: `0600`). Os binários removem do processo `HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY`, `http_proxy`, `https_proxy` e `all_proxy` antes de criar o cliente S3 (o
  `object_store` honraria o proxy do ambiente). Endpoint `https://`; `http://` só com
  `..._S3_ALLOW_HTTP=true` (não usar em produção). Configure alertas de volume de listagem e
  egress no provedor.
- **Relógio.** O `exp` do token é conferido estrito (`agora >= exp` expira; teto de 1 h, sem
  tolerância), e `nbf`/`iat` toleram 60 s só de relógio adiantado. Mantenha NTP no host.
- **Diretório do ledger.** Crie a pasta antes; use permissão privada (ex.: `0700`) e o mesmo
  usuário (ou grupo comum) para gateway e purge. O arquivo SQLite herda o `umask` (o código não
  aplica `0600`), e as travas de conta são criadas com `0660`. O ledger é a fonte da cota
  reservada e dos tombstones: se ele se perder, o próximo `Ledger::open` cria um vazio (cotas e
  tombstones se perdem). Se for copiar para rollback/manutenção, faça-o com o gateway parado
  (ou por backup consistente do SQLite), nunca trocando o arquivo com o processo rodando.

## Variáveis do gateway (`ARCA_GATEWAY_*`)

Sem valores padrão para as obrigatórias; valor vazio ou com caractere de controle é recusado.
Erros de configuração são texto fixo e não ecoam valores.

| Variável | Obrigatória | Valor |
|---|---|---|
| `ARCA_GATEWAY_LISTEN` | sim | `IP:porta` (`127.0.0.1:8443` atrás do proxy). |
| `ARCA_GATEWAY_LEDGER_PATH` | sim | Caminho do SQLite do ledger. |
| `ARCA_GATEWAY_TOKEN_ISS` | sim | `iss` esperado nos tokens (o do Arven do ambiente). |
| `ARCA_GATEWAY_TOKEN_AUD` | sim | `aud` esperado; **distinto por ambiente** (staging/produção). |
| `ARCA_GATEWAY_TOKEN_KEYS` | sim | JSON não vazio: `[{"kid":"...","key":"..."}]`. `key` é a chave pública Ed25519 crua (32 bytes) em base64url **sem padding**; `kid` obrigatório, sem padrão. Recusa `kid` duplicado, chave fraca (as 8 chaves de ordem pequena) e as públicas de teste publicadas (`a1037dc9…`, `e2c75b9e…`, `3f866478…` do histórico). Pode ter mais de uma chave (rotação). |
| `ARCA_GATEWAY_S3_ENDPOINT` | sim | `https://host[:porta]` (sem credenciais, espaço ou controle; `http://` só com `ALLOW_HTTP=true`). |
| `ARCA_GATEWAY_S3_REGION` | sim | Região do provedor. |
| `ARCA_GATEWAY_S3_BUCKET` | sim | Bucket único do serviço. |
| `ARCA_GATEWAY_S3_ACCESS_KEY_ID` | sim | Access key da credencial sem delete. |
| `ARCA_GATEWAY_S3_SECRET_ACCESS_KEY` | sim | Segredo correspondente (zerizado em memória; redigido em `Debug`). |
| `ARCA_GATEWAY_S3_ALLOW_HTTP` | não | `true`/`false`; padrão `false`. Só para `http://` de desenvolvimento. |
| `ARCA_GATEWAY_S3_CONSISTENT_LIST` | não | `true`/`false`; padrão `false`. Ligue só se o provedor garantir que o `list` mostra o que acabou de gravar. |
| `ARCA_GATEWAY_TRUSTED_PROXIES` | não | CIDRs separados por vírgula (até 1024), ex. `127.0.0.0/8,::1/128`. Ausente/vazio = ignora `X-Forwarded-For`. Prefixo inválido (`/33`, zero à esquerda) recusa a subida. |

Token aceito (ADR 0009 do arven; `crates/arca-gateway/src/token.rs`): JWT/EdDSA com
`alg` fixo, `typ` de cabeçalho `arca-entitlement+jwt`, `kid` presente e conhecido, `iss`/`aud`
conferidos, `sub` = `account_id` em UUID v7 minúsculo canônico (sem normalização), `exp`
estrito com teto de 1 h a partir de agora, `nbf`/`iat` com tolerância de 60 s para frente,
`scope` `backup:rw` ou `backup:ro` e `cota` em bytes (até `i64::MAX`). Cabeçalhos `crit`,
`b64`, `jwk`, `jku`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `enc`, `zip` (presentes, mesmo `null`) e
token acima de 4096 bytes são recusados. `401` é token ausente/inválido/vencido, `kid`
desconhecido ou relógio divergente; `403` é escopo insuficiente (`backup:ro` num `PUT`).

## Variáveis do purge (`ARCA_GATEWAY_PURGE_*`)

Configuração **própria**: não lê as variáveis do gateway nem faz fallback para elas.

| Variável | Obrigatória | Valor |
|---|---|---|
| `ARCA_GATEWAY_PURGE_LEDGER_PATH` | sim | O mesmo arquivo do ledger (mesmo caminho canônico/volume do gateway; `open_existing` não cria nem migra). |
| `ARCA_GATEWAY_PURGE_S3_ENDPOINT` | sim | Mesmo endpoint/bucket do serviço (`https://`, ou `http://` só com `ALLOW_HTTP=true`). |
| `ARCA_GATEWAY_PURGE_S3_REGION` | sim | Região. |
| `ARCA_GATEWAY_PURGE_S3_BUCKET` | sim | Bucket. |
| `ARCA_GATEWAY_PURGE_S3_ACCESS_KEY_ID` | sim | Access key **com delete** (separada da do gateway). |
| `ARCA_GATEWAY_PURGE_S3_SECRET_ACCESS_KEY` | sim | Segredo correspondente (zerizado; redigido em `Debug`). |
| `ARCA_GATEWAY_PURGE_S3_ALLOW_HTTP` | não | `true`/`false`; padrão `false`. Só desenvolvimento. |

## Primeira subida

1. **Compile** na versão da `main` (Rust 1.89+, igual ao `rust-version` do workspace; o
   `rusqlite` vai com SQLite embutido):
   ```bash
   cargo build --release -p arca-gateway --bin arca-gateway --bin arca-gateway-purge
   ```
   Instale os dois binários (`target/release/arca-gateway` e
   `target/release/arca-gateway-purge`) no host, sob um supervisor (systemd/semelhante não vem
   no repo). Não há imagem de contêiner nem release pronta no repo.
2. **Prepare** bucket e credenciais conforme a seção anterior, o diretório privado do ledger,
   o arquivo de ambiente do gateway (`0600`) e o do purge (`0600`, só onde a ferramenta rodar).
3. **Suba o gateway.** Na subida ele, nesta ordem: remove as variáveis de proxy, lê a
   configuração do ambiente, abre/migra o ledger (`user_version` 0/1 → 2; esquema futuro é
   recusado), cria o cliente S3, reconcilia linhas `pending` antes de escutar (linhas
   `reconciled ...`), escuta em `ARCA_GATEWAY_LISTEN` e imprime
   `arca-gateway: listening on <endereço>`. Falha em qualquer passo sai com código 1 e uma
   mensagem fixa (`missing or invalid environment setting`, `invalid token verification
   configuration`, `invalid trusted proxy configuration`, `ledger could not be opened`,
   `invalid S3 configuration`, `runtime could not be started`, `ledger operation failed during
   startup reconciliation`, `storage operation failed during startup reconciliation`, `could
   not bind the listen address`, `server stopped`).
4. **Confira.** O log tem de mostrar a linha `listening on`; uma sonda sem token pelo proxy
   (`GET /arca/v1/objects?kind=blob`) deve responder `401` (o gateway espera ~1 s antes do
   `401`; isso conta no limitador de falhas por IP — não repita em rajada: 20 em 60 s bloqueiam
   o IP por 60 s). Confira que o log não contém token/segredo.
5. **Abra o tráfego** só pelo proxy TLS, com `ARCA_GATEWAY_TRUSTED_PROXIES` já configurado.
   Mudança de ambiente (porta, chaves, proxies, S3) exige reiniciar o processo; não há reload.

## Atualizar / rotacionar

- **Binários e ledger:** pare o gateway antigo, suba o novo; o `Ledger::open` migra v0/v1→v2 e
  recusa versão futura. Gateway e `arca-gateway-purge` são do **mesmo** conjunto: o purge exige
  ledger já em v2 e se recusa a abrir ledger ausente/antigo/futuro. Um gateway anterior ao item
  9 não consulta o tombstone nem pega o lock; a garantia de exclusão com o gateway no ar vale
  depois de subir a versão nova. Guarde cópia do ledger antes de mudar de versão, se precisar
  voltar (gateway parado). Não apague o ledger nem os arquivos de trava (`acct-<64 hex>`) com
  os processos rodando.
- **Chaves públicas de token (rotação no arven):** acrescente o novo `kid`/chave pública em
  `ARCA_GATEWAY_TOKEN_KEYS` mantendo o antigo, reinicie o gateway e só depois retire o antigo
  (a sobreposição recomendada no ADR 0009 é de 1 h + 60 s; o `kid` desconhecido é `401`).
  Chaves públicas de teste do repo são recusadas na configuração — nunca use em produção.
- **Credencial S3:** troque no provedor, atualize o ambiente e reinicie; a credencial do purge
  é separada e vive fora do gateway.
- **TLS/proxy:** certificado e configuração ficam no proxy; mudança de `TRUSTED_PROXIES`
  exige reiniciar o gateway. O proxy não pode persistir log que associe IP a conta.

## Excluir uma conta (LGPD / cancelamento)

Pré-requisitos: `account_id` canônico (UUID v7 minúsculo com hífens, sem normalização), o
ambiente `ARCA_GATEWAY_PURGE_*` carregado e o **mesmo ledger** do gateway (mesmo caminho
canônico e volume; os dois processos precisam de permissão de escrita no diretório das travas).
O gateway pode ficar no ar: a ferramenta grava o tombstone `purging` e espera o `flock`
exclusivo dos `PUT` em voo.

```bash
set -a; . /etc/arca-gateway/purge.env; set +a   # env com ARCA_GATEWAY_PURGE_*
arca-gateway-purge "$ACCOUNT_ID"                 # UUID v7 canônico; não o rótulo acct-...
```

O que acontece:

1. **1ª passada:** lista o prefixo derivado do `account_id` e valida toda chave contra
   `acct-<64 hex>/(blob|manifest)/<64 hex>`. Qualquer chave fora do padrão aborta com `object
   key is outside the account pattern` **sem apagar nada**.
2. **Confirmação:** imprime `account_label` e a contagem e pede para digitar o `account_id`
   exatamente. Errado, EOF ou interrupção devolve `purge was not confirmed; nothing was
   deleted` e nada foi apagado. Só o fim de linha é tolerado.
3. **Trava e tombstone:** depois da confirmação, abre/cria a trava da conta (arquivo
   `acct-<64 hex>` no diretório do ledger, `0660`), commita o tombstone `purging` e espera a
   trava exclusiva dos `PUT` em voo. A partir daí o gateway recusa `PUT` de objeto válido com
   `backup:rw` com **`410`** (sem `Retry-After`; a recusa fecha sem drenar, então um upload
   grande em curso pode ver `ECONNRESET` em vez de `410`). Leitura (`GET`/`HEAD`/`LIST`) não
   consulta o tombstone: durante `purging` pode ver `404`/lista parcial; depois de `purged`,
   `404`/lista vazia.
4. **2ª passada e listagem final:** relê e revalida cada chave antes de cada `delete`
   (`NotFound` conta como já apagado). Chave fora do padrão que só apareça agora aborta depois
   de apagar as anteriores e precisa ser removida à mão; se sobrar qualquer chave, devolve
   `objects remain under the account prefix after delete` e o ledger não é limpo.
5. **Ledger:** só com a listagem final vazia, apaga `pending` e `committed` da conta e grava
   `purged` na mesma transação (`purged` nunca é rebaixado). Imprime
   `scanned=... deleted=... ledger_rows=...`. O tombstone (`account_label` pseudônimo) é
   permanente: o `account_id` nunca pode ser reutilizado (regra do arven).

Repetição e falhas: a operação é idempotente — se foi interrompida ou falhou depois de gravar
o tombstone (`account lock failed`, `ledger operation failed`, processo morto), a conta fica em
`purging` e os `PUT` seguem recusados; rode o mesmo comando de novo. Se o gateway morreu no
meio de um `PUT` já entregue ao S3, o objeto pode aparecer depois da listagem final: **repita o
purge**. Sinais de erro fixos da ferramenta: `usage: arca-gateway-purge <account-id>`,
`missing or invalid environment setting`, `invalid S3 configuration`, `ledger could not be
opened`, `runtime could not be started`, `object key is outside the account pattern`, `storage
operation failed`, `objects remain under the account prefix after delete`, `ledger operation
failed`, `purge was not confirmed; nothing was deleted`, `account lock failed` (inclui ledger
v1/futuro ou fora do Unix).

Depois de concluir: descarte logs antigos com `account_label` (inclusive a linha
`reconciled ...` de subida do gateway) e confira o provedor/proxy (logs externos, cópias e
versões **não** são apagados pela ferramenta). A listagem final depende da consistência do
`list` do provedor: numa listagem eventualmente consistente a ferramenta recusa de forma
conservadora (não medido em S3/Garage/B2 reais).

## Diagnóstico rápido

- **Processo não sobe / sai 1:** leia a última linha `arca-gateway: ...` (mensagens acima).
  `408`/`413`/`411`/`400` em requisições vêm do host/contrato (`SPEC-TECNICA.md` §4.2); os
  status que mais aparecem: `401` token ausente/inválido/vencido ou `kid` desconhecido; `403`
  `backup:ro` tentando `PUT`; `404` objeto/rota; `405` `DELETE`; `410` conta excluída;
  `413` acima do teto do objeto; `414` alvo > 512 B; `431` cabeçalho > 16 KiB ou > 64
  cabeçalhos; `429` limite da conta (120 req/60 s) ou falhas de auth por IP (20/60 s, lockout
  de 60 s), com `Retry-After`; `503` sem vaga (global 16, por conta 4, conexões 64) ou falha
  técnica da reserva, com `Retry-After`; `507` cota excedida.
- **Limites embutidos (não configuráveis por ambiente):** prazos de cabeçalho/ociosidade de
  10 s; piso de upload e de escrita da resposta 64 KiB/s; descarte de upload recusado até 30 s
  (só nos casos do ADR 0019/P-53); atraso de `401` 1 s; até 900.000 objetos por conta; timeout
  de requisição S3 120 s, conexão 10 s, 3 retentativas em 60 s; `busy_timeout` SQLite 5 s. Em
  saturação, o descarte sem vaga pode manter até 64 conexões por até 30 s (trade-off aprovado).
- **Logs:** só stdout/stderr do supervisor: linha `listening on`, linhas `reconciled` com
  `account_label`, `auth refused: <motivo fixo>` e erros fixos. Não há access log nem endpoint
  de saúde; o `arca-gateway` não grava arquivo de log por si.

## O que NÃO está verificado / limites abertos

- **Nenhum passo deste runbook foi exercido num host real de produção.** O que foi medido no
  CI: host/ledger/purge em loopback; host e purge contra Garage real no job `s3-garage`
  (Sessões 205–206); a conferência do Garage é leitura de fonte/docs, sem execução viva.
- **Proxy TLS não medido** (P-53 (b)): não se sabe se o `429`/descarte chega pelo proxy
  escolhido; medir antes de abrir para usuários. O tempo em que uma cópia em claro do banco
  fica no disco com destino remoto (P-53 (e)) também não foi medido.
- **B2 real não medido** (P-50): requisitos de bucket, logs, listagem e consistência em B2
  seguem em aberto; a conferência de Object Lock/versionamento/logs foi só no Garage.
- **Dois processos reais** (gateway + purge) e o binário de purge contra gateway/S3/Garage
  real não foram executados fora dos testes; o `from_env` do gateway não tem teste de
  integração próprio (a prova é unitária por `from_lookup`).
- Só Linux no CI; macOS/Windows e sistemas de arquivos sem `flock`/hard link não verificados
  (o lock de conta é só Unix). O arquivo SQLite herda `umask` (sem `0600` próprio); restrinja
  a pasta. Um gateway anterior ao item 9 não respeita tombstone; duas instâncias continuam
  proibidas; guardar o ledger é responsabilidade do operador (o código não faz backup).
