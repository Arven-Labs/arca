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
`POST /arca/v1/manifests/batch` (lote de manifests, ADR 0020: corpo JSON `{"ids": ["<64 hex>", ...]}`
com até 32 ids e 8 KiB, resposta JSON em hex de até 4 MiB; **é leitura**: aceita `backup:ro`, conta
um pedido e não reserva cota; `411` sem `Content-Length`, `413` acima de 8 KiB, `400` id/forma,
`404` com consulta no alvo); `DELETE` responde `405`. Teto de objeto: blob até 256 MiB + 1 KiB, manifest até
64 MiB + 1 KiB; até 900.000 objetos por conta.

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
  `garage.toml` traz `"6h"`) nem rode `garage meta snapshot` manual nem guarde cópias dos
  diretórios de metadados. O GC interno do Garage mantém bloco/tombstone em disco por 600 s/24 h
  depois do delete lógico.
- **Logs externos.** O gateway não tem log de acesso por requisição e não lê `User-Agent`;
  seus logs são só strings fixas: `arca-gateway: listening on <listen>`,
  `arca-gateway: reconciled <account_label> confirmed=... released=...`, o motivo de recusa de
  auth (`arca-gateway: auth refused: ...`, texto fixo por causa; o nome fixo da claim pode
  aparecer em `BadClaim`, e a divergência de relógio inclui a claim e o delta em segundos;
  nunca o valor de token/`kid`/`sub`/IP) e erros fixos de subida/config. O IP só vive no limitador em memória e no `X-Forwarded-For` lido do proxy. O
  proxy TLS, a hospedagem e o provedor **não devem persistir log de acesso que associe IP a
  conta** (sem access log, ou só métricas agregadas sem conta); `Authorization`/token nunca em
  log. No purge, o operador descarta logs antigos que citem `account_label` (inclusive a linha
  `reconciled ...` de subida) e o próprio stdout/log do `arca-gateway-purge`, que imprime o
  `account_label`. A ferramenta não apaga logs externos.
- **Proxy TLS.** Termine o TLS num proxy na frente e escute o gateway em loopback (ou firewall
  fechado para o resto). Atrás do proxy, o IP do socket é o do proxy: configure
  `ARCA_GATEWAY_TRUSTED_PROXIES` com os CIDRs **só** do proxy para o limitador por IP usar o
  `X-Forwarded-For` (um único cabeçalho, lido da direita para a esquerda; endereço fora dos
  CIDRs confiáveis é o cliente; cabeçalho ausente/múltiplo/ilegível cai no IP do socket).
  Sem a variável, o `X-Forwarded-For` é ignorado e o limite por IP vale para o proxy inteiro.
  Atrás do proxy, o teto global de conexões (64) vale para o proxy, e acima de 64 conexões
  simultâneas o gateway **fecha a conexão nova sem resposta HTTP**: **o front deve limitar
  conexões e taxa**. Conexões lentas pré-auth não têm limite por IP: cada uma é cortada pelo
  prazo de cabeçalho de 10 s e o conjunto ocupa no máximo as 64 vagas. O `429` da conta chegou
  atrás de um `nginx` com TLS no CI do arven (arven#479); outro proxy ou rede real não foram
  medidos (P-53 (b)).
- **Credenciais S3.** A credencial do gateway lista, lê e grava, **sem apagar**; a credencial do
  purge (delete) vive fora do gateway e só é usada pelo `arca-gateway-purge`. Nenhuma das duas
  vai para código, arquivo versionado ou log; guarde o arquivo de ambiente com permissão
  restrita (ex.: `0600`). Os binários removem do processo `HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY`, `http_proxy`, `https_proxy` e `all_proxy` antes de criar o cliente S3 (o
  `object_store` honraria o proxy do ambiente). Endpoint `https://`; `http://` só com
  `..._S3_ALLOW_HTTP=true` (não usar em produção). Configure alertas de volume de listagem e
  egress no provedor (o custo de `LIST` no provedor não foi medido; ver o fim).
- **Relógio.** O `exp` do token é conferido estrito (`agora >= exp` expira; teto de 1 h, sem
  tolerância), e `nbf`/`iat` toleram 60 s só de relógio adiantado. Mantenha NTP no host.
- **Diretório do ledger.** Crie a pasta antes. Com o mesmo usuário para gateway e purge:
  pasta `0700` e `umask 077`. Se os dois rodam com usuários diferentes e grupo comum: pasta com
  acesso do grupo (ex.: `0770` ou ACL) e `umask` que permita ao grupo ler e gravar o ledger,
  seus `-wal`/`-shm` e as travas; o arquivo SQLite existente também precisa ser gravável pelos
  dois processos. O SQLite herda o `umask` (o código não aplica `0600`), e as travas de conta
  são criadas com `0660`. O ledger é a fonte da cota reservada e dos tombstones: se ele se
  perder, o próximo `Ledger::open` cria um vazio (cotas e tombstones se perdem). Para copiar em
  rollback/manutenção, pare o gateway e copie o arquivo com `-wal`/`-shm`, ou use um backup
  consistente do SQLite (ex.: `.backup`); nunca troque o arquivo com o processo rodando.

## Variáveis do gateway (`ARCA_GATEWAY_*`)

Sem valores padrão para as obrigatórias; valor vazio ou com caractere de controle é recusado.
Erros de configuração são texto fixo e não ecoam valores.

| Variável | Obrigatória | Valor |
|---|---|---|
| `ARCA_GATEWAY_LISTEN` | sim | `IP:porta` (`127.0.0.1:8443` atrás do proxy). |
| `ARCA_GATEWAY_LEDGER_PATH` | sim | Caminho do SQLite do ledger. |
| `ARCA_GATEWAY_TOKEN_ISS` | sim | `iss` esperado nos tokens (o do Arven do ambiente). |
| `ARCA_GATEWAY_TOKEN_AUD` | sim | `aud` esperado; **distinto por ambiente** (staging/produção). Cada ambiente tem **chave de assinatura própria**, dedicada só a `arca-entitlement` (ADR 0019 item 4). |
| `ARCA_GATEWAY_TOKEN_KEYS` | sim | JSON não vazio: `[{"kid":"...","key":"..."}]`. `key` é a chave pública Ed25519 crua (32 bytes) em base64url **sem padding**; `kid` obrigatório, sem padrão. Recusa `kid` duplicado, chave fraca (as 8 chaves de ordem pequena) e as públicas de teste publicadas (`a1037dc9…`, `e2c75b9e…`, `3f866478…` do histórico). Pode ter mais de uma chave (rotação). |
| `ARCA_GATEWAY_S3_ENDPOINT` | sim | `https://host[:porta]` (sem credenciais, espaço ou controle; `http://` só com `ALLOW_HTTP=true`). |
| `ARCA_GATEWAY_S3_REGION` | sim | Região do provedor. |
| `ARCA_GATEWAY_S3_BUCKET` | sim | Bucket único do serviço. |
| `ARCA_GATEWAY_S3_ACCESS_KEY_ID` | sim | Access key da credencial sem delete. |
| `ARCA_GATEWAY_S3_SECRET_ACCESS_KEY` | sim | Segredo correspondente (zerizado em memória; redigido em `Debug`). |
| `ARCA_GATEWAY_S3_ALLOW_HTTP` | não | `true`/`false`; padrão `false`. Só para `http://` de desenvolvimento. |
| `ARCA_GATEWAY_S3_CONSISTENT_LIST` | não | `true`/`false`; padrão `false`. No gateway o flag só alimenta `Capabilities.consistent_list` e **não tem consumidor** no caminho atual: não muda a listagem nem a conferência final do purge (que depende da consistência do provedor). |
| `ARCA_GATEWAY_TRUSTED_PROXIES` | não | CIDRs separados por vírgula (até 1024), ex. `127.0.0.0/8,::1/128`. Ausente/vazio = ignora `X-Forwarded-For`. Prefixo inválido (`/33`, zero à esquerda) recusa a subida. |

Token aceito (ADR 0009 do arven; `crates/arca-gateway/src/token.rs`): JWT/EdDSA com
`alg` fixo, `typ` de cabeçalho `arca-entitlement+jwt`, `kid` presente e conhecido, `iss`/`aud`
conferidos, `sub` = `account_id` em UUID v7 minúsculo canônico (sem normalização), `exp`
estrito com teto de 1 h a partir de agora, `nbf`/`iat` com tolerância de 60 s para frente,
`scope` `backup:rw` ou `backup:ro` e `cota` em bytes (até `i64::MAX`). Cabeçalhos `crit`,
`b64`, `jwk`, `jku`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `enc`, `zip` (presentes, mesmo `null`) e
token acima de 4096 bytes são recusados. `401` é token ausente/inválido/vencido, `kid`
desconhecido ou relógio divergente; `403` é escopo insuficiente (`backup:ro` num `PUT`). A
chave de assinatura é dedicada ao ambiente e só a `arca-entitlement` (não compartilhada entre
ambientes nem com outro tipo de token; ADR 0019 item 4).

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

## Imagem de contêiner

```bash
docker build -t arca-gateway .   # na raiz do repo
```

A imagem traz os dois binários em `/usr/local/bin`, não tem shell e roda como uid/gid `10001`.
Ela substitui a compilação do passo 1 de "Primeira subida"; o resto daquela seção vale.

- **Ledger:** monte um volume nomeado em `/var/lib/arca-gateway` e aponte
  `ARCA_GATEWAY_LEDGER_PATH=/var/lib/arca-gateway/ledger.db`. O volume novo nasce do `10001`, modo
  `0700`. Uma pasta do host montada no lugar precisa do mesmo dono e modo. **Sem volume o gateway
  sobe assim mesmo**, com o ledger dentro do contêiner, e cotas e tombstones somem ao recriá-lo.
- **Escuta:** use `ARCA_GATEWAY_LISTEN=0.0.0.0:<porta>`, não publique a porta e use uma rede só
  do proxy e do gateway: qualquer contêiner dela (e o host) alcança a porta.
- **Proxy:** `ARCA_GATEWAY_TRUSTED_PROXIES` é um CIDR, não um endereço solto (`172.20.0.2/32`; sem
  a barra o gateway não sobe). Dê IP fixo ao proxy: se o IP mudar, o `X-Forwarded-For` passa a ser
  ignorado sem aviso e o limite de falhas de autenticação vale para todos os clientes juntos.
- **Reinício:** configure uma política de reinício (`unless-stopped`: com `always`, um gateway
  parado à mão volta quando o Docker reinicia). Com um `PUT` pendente no ledger e o S3 fora do ar,
  a subida sai com código 1.
- **Parada:** o sinal é `SIGKILL` (o gateway não trata sinais). O cliente de um `PUT` em voo fica
  sem resposta; o objeto pode ou não ter sido gravado. Se ele aparecer no S3 depois da
  reconciliação da subida, não conta na cota até ser reenviado.
- **Ambiente:** `--env-file` **não remove aspas**; escreva os valores sem elas (um `purge.env`
  carregado com `. arquivo` pode ter aspas e não servir aqui). Quem acessa o Docker lê a credencial
  do S3 em `docker inspect`.
- **Memória e logs:** o pior caso de memória é ~8 GiB (ver "Limites embutidos"); os logs do Docker
  trazem o `account_label`, então configure a rotação e limite a retenção deles.
- **Imagens base:** fixadas por digest no `Dockerfile`, sem PRs automáticos (P-57). Antes de cada
  publicação, confira se há digest novo.
- **Sem checagem de saúde interna:** não há shell nem `curl`. Uma sonda de fora sem token conta
  como falha de autenticação (20 em 60 s bloqueiam o IP).
- **Purge:** mesma imagem, mesmo volume, ambiente `ARCA_GATEWAY_PURGE_*` (com
  `ARCA_GATEWAY_PURGE_LEDGER_PATH=/var/lib/arca-gateway/ledger.db`). O `-i` é obrigatório: sem ele
  a confirmação lê fim de arquivo e nada é apagado.

  ```bash
  docker run --rm -it --network <rede> --env-file <purge.env> \
    -v <volume>:/var/lib/arca-gateway \
    --entrypoint /usr/local/bin/arca-gateway-purge arca-gateway <account-id>
  ```

  **O gateway pode ficar no ar** se os dois contêineres usam o mesmo volume local, no mesmo host.
  Medido em 2026-12-28 pelo CI do arven (`deploy/testar.sh`, arven#479, gateway do commit
  `19d5cd6`): o purge esperou um `PUT` em voo do outro contêiner, o envio novo recebeu `410`, e o
  objeto em voo também foi apagado. O envio em voo foi segurado pausando o Garage. Volume em
  rede, ou contêineres em hosts diferentes, não foi medido: nesses casos, pare o gateway antes do
  purge.

  Se o gateway foi parado ou morto com um `PUT` em voo, o objeto já entregue ao S3 pode aparecer
  depois da listagem final: **se o purge terminou** (imprimiu `scanned=... deleted=...`), religue o
  gateway (a conta excluída não grava mais nada) e **rode o purge de novo** depois de alguns
  minutos, com o ledger em volume local. O prazo é uma estimativa, não medida. Se o purge falhou, a
  conta pode ainda aceitar envios: repita-o (com o gateway parado, fora do caso medido).

O CI (`Gateway image`) constrói a imagem e a testa contra um Garage por `http`, inclusive um purge
com o gateway parado. O purge com o gateway no ar em outro contêiner é testado só no CI do arven,
no commit que ele fixa. TLS até o S3, arm64 e o S3 de produção não são testados.

## Primeira subida

1. **Compile** na versão da `main` (Rust 1.89+, igual ao `rust-version` do workspace; o
   `rusqlite` vai com SQLite embutido):
   ```bash
   cargo build --release -p arca-gateway --bin arca-gateway --bin arca-gateway-purge
   ```
   Instale os dois binários (`target/release/arca-gateway` e
   `target/release/arca-gateway-purge`) no host, sob um supervisor (systemd/semelhante não vem
   no repo). Não há release pronta nem imagem publicada; para contêiner, veja "Imagem de contêiner".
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
   **Não há encerramento gracioso que drene `PUT` em voo:** parar o processo com um `PUT` já
   entregue ao S3 tem a mesma janela da morte do processo (ver exclusão e limites).

## Atualizar / rotacionar

- **Binários e ledger:** pare o gateway antigo, suba o novo; o `Ledger::open` migra v0/v1→v2 e
  recusa versão futura. Gateway e `arca-gateway-purge` são do **mesmo** conjunto: o purge exige
  ledger já em v2 e se recusa a abrir ledger ausente/antigo/futuro. Um gateway anterior ao item
  9 não consulta o tombstone nem pega o lock; a garantia de exclusão com o gateway no ar vale
  depois de subir a versão nova. Para voltar de versão, guarde cópia consistente do ledger com
  o gateway parado (`-wal`/`-shm` ou `.backup` do SQLite). Não apague o ledger nem os arquivos
  de trava (`acct-<64 hex>`) com os processos rodando.
- **Chaves públicas de token (rotação no arven):** acrescente o novo `kid`/chave pública em
  `ARCA_GATEWAY_TOKEN_KEYS` mantendo o antigo, reinicie o gateway e só depois retire o antigo
  (a sobreposição mínima é de 1 h + 60 s, ADR 0019 item 4; o `kid` desconhecido é `401`). Se
  a chave antiga for **comprometida**, retire-a imediatamente, sem esperar a sobreposição.
  Chaves públicas de teste do repo são recusadas na configuração — nunca use em produção. Cada
  ambiente (staging/produção) tem `aud` e chave de assinatura próprios, dedicados só a
  `arca-entitlement`.
- **Credencial S3:** troque no provedor, atualize o ambiente e reinicie; a credencial do purge
  é separada e vive fora do gateway.
- **TLS/proxy:** certificado e configuração ficam no proxy; mudança de `TRUSTED_PROXIES`
  exige reiniciar o gateway. O proxy não pode persistir log que associe IP a conta.

## Excluir uma conta (LGPD / cancelamento)

Pré-requisitos: `account_id` canônico (UUID v7 minúsculo com hífens, sem normalização), o
ambiente `ARCA_GATEWAY_PURGE_*` carregado e o **mesmo ledger** do gateway (mesmo caminho
canônico e volume; os dois processos precisam de permissão de escrita no diretório das travas).
O gateway pode ficar no ar: a ferramenta grava o tombstone `purging` e espera o `flock`
exclusivo dos `PUT` em voo. **Em contêiner**, isso vale com o mesmo volume local no mesmo host;
veja "Imagem de contêiner".

```bash
set -a; . /etc/arca-gateway/purge.env; set +a   # env com ARCA_GATEWAY_PURGE_*
arca-gateway-purge "$ACCOUNT_ID"                 # UUID v7 canônico; não o rótulo acct-...
```

O que acontece:

1. **1ª passada:** lista o prefixo derivado do `account_id` e valida toda chave contra
   `acct-<64 hex>/(blob|manifest)/<64 hex>`. Qualquer chave fora do padrão aborta com `object
   key is outside the account pattern` **sem apagar nada**.
2. **Confirmação:** imprime `account_label` e a contagem e pede para digitar o `account_id`
   exatamente. Linha errada, EOF ou erro de leitura devolve `purge was not confirmed; nothing
   was deleted` e nada foi apagado; `Ctrl-C`/sinal encerra o processo sem essa mensagem, mas
   também sem ter apagado nada (o tombstone só é gravado depois da confirmação). Só o fim de
   linha é tolerado.
3. **Trava e tombstone:** depois da confirmação, abre/cria a trava da conta (arquivo
   `acct-<64 hex>` no diretório do ledger, `0660`), commita o tombstone `purging` e espera a
   trava exclusiva dos `PUT` em voo. A partir daí o gateway recusa `PUT` de objeto válido com
   `backup:rw` com **`410`** (sem `Retry-After`). Para um `PUT` elegível ao descarte (objeto
   válido, token `backup:rw` autêntico e não vencido, sem `Transfer-Encoding`, um
   `Content-Length` numérico com `0 < tamanho <=` teto do objeto), o gateway **descarta o corpo
   declarado** por até 30 s (ociosidade de 10 s e piso de 64 KiB/s), desde que o corpo termine
   dentro desse orçamento; um envio mais lento que isso ainda pode ver `ECONNRESET`/erro de
   transporte em vez de `410`. Fora dessas condições o gateway fecha sem drenar:
   `Transfer-Encoding` → `400`, `Content-Length` ausente → `411`, duplicado/ilegível → `400`,
   e acima do teto com pré-checagem `410`/`507`/`503` (o `410` vem antes do `413`); num envio
   grande em curso a resposta pode se perder (`ECONNRESET` em vez do `410` no caso de conta
   tumbada acima do teto; `RST` em vez de `400`/`411` nos demais). Leitura
   (`GET`/`HEAD`/`LIST`) não consulta o tombstone:
   durante `purging` pode ver `404`/lista parcial; depois de `purged`, `404`/lista vazia.
4. **2ª passada e listagem final:** relê e revalida cada chave antes de cada `delete`
   (`NotFound` conta como já apagado). Chave fora do padrão que só apareça agora aborta depois
   de apagar as anteriores e precisa ser removida à mão; se sobrar qualquer chave, devolve
   `objects remain under the account prefix after delete` e o ledger não é limpo. `deleted`
   conta chaves processadas (inclusive as que já não existiam), não bytes apagados.
5. **Ledger:** só com a listagem final vazia, apaga `pending` e `committed` da conta e grava
   `purged` na mesma transação (`purged` nunca é rebaixado). Imprime
   `scanned=... deleted=... ledger_rows=...`. O tombstone (`account_label` pseudônimo) é
   permanente: o `account_id` nunca pode ser reutilizado (regra do arven). O `DELETE` de até
   900 mil linhas pode segurar a escrita além do `busy_timeout` de 5 s e fazer `PUT` de outra
   conta receber `503` técnico temporariamente (não medido com o ledger cheio; para contas
   grandes, considere janela de manutenção).

Repetição e falhas: a operação é idempotente. **Antes de gravar `purging`** (inclusive falha ao
abrir/criar o lock, `account lock failed`, ou falha ao gravar o tombstone, `ledger operation
failed`), a conta não foi tumbada nem nada foi apagado — os `PUT` seguem aceitos; corrija a
causa e repita. **Depois de gravar `purging`** (morte do processo, falha ao esperar o `flock`
exclusivo, falha na 2ª passada/listagem/cleanup), a conta fica em `purging` (ou já em
`purged`, se a morte ocorreu depois do commit final); nos dois estados os `PUT` seguem
recusados e repetir o comando conclui (idempotente). Se o gateway morreu (ou foi parado) no meio de um `PUT`
já entregue ao S3, o objeto pode aparecer depois da listagem final: **repita o purge**. Sinais
de erro fixos da ferramenta: `usage: arca-gateway-purge <account-id>`, `missing or invalid
environment setting`, `invalid S3 configuration`, `ledger could not be opened` (ledger ausente,
v1, versão futura ou erro de abertura do SQLite), `runtime could not be started`, `object key
is outside the account pattern`, `storage operation failed`, `objects remain under the account
prefix after delete`, `ledger operation failed`, `purge was not confirmed; nothing was
deleted`, `account lock failed` (abertura/criação/escolha do lock, espera do `flock`, inclusive
o ramo fora do Unix).

Depois de concluir: descarte logs antigos com `account_label` (inclusive a linha
`reconciled ...` de subida do gateway) e o stdout/log do próprio purge; confira o
provedor/proxy (logs externos, cópias e versões **não** são apagados pela ferramenta). A
listagem final depende da consistência do `list` do provedor: numa listagem eventualmente
consistente a ferramenta pode **recusar de forma conservadora ou não ver um objeto existente**
e deixar o prefixo não vazio apesar do sucesso e da limpeza do ledger (não medido em
S3/Garage/B2 reais). Use provedor com listagem consistente ou confira/repita a listagem.

## Diagnóstico rápido

- **Processo não sobe / sai 1:** leia a última linha `arca-gateway: ...` (mensagens acima).
  `408`/`413`/`411`/`400` em requisições vêm do host/contrato (`SPEC-TECNICA.md` §4.2); os
  status que mais aparecem: `401` token ausente/inválido/vencido ou `kid` desconhecido; `403`
  `backup:ro` tentando `PUT`; `404` objeto/rota (inclusive consulta no lote); `405` `DELETE` ou
  método fora do contrato; `410` conta excluída (na
  pré-checagem, **antes** de `507`/`413`: um `PUT` acima do teto com pré-checagem recusada
  recebe `507`/`503`/`410` e não drena); `411` `Content-Length` ausente num `PUT` de objeto ou
  no lote; `413` acima do teto do objeto (`PUT`) ou dos 8 KiB do lote; `414` alvo > 512 B;
  `431` cabeçalho > 16 KiB ou > 64 cabeçalhos; `429` limite da conta (120 req/60 s) ou falhas
  de auth por IP (20/60 s, lockout de 60 s), com `Retry-After`; `503` sem vaga de requisição
  (semáforo global 16 ou por conta 4) ou falha técnica da reserva, com `Retry-After`; acima de
  64 conexões simultâneas o gateway **fecha a conexão nova sem resposta HTTP** (não é `503`; o
  front deve limitar conexões); `507` cota excedida.
- **Limites embutidos (não configuráveis por ambiente):** prazos de cabeçalho/ociosidade de
  10 s; piso de upload e de escrita da resposta 64 KiB/s; descarte de upload recusado até 30 s
  (casos elegíveis: `429` da conta, `503` de vaga global/conta e `503`/`507`/`410` da
  pré-checagem, para `PUT` de objeto com token de escrita; `403` de escopo e `429` da conta
  para token `backup:ro`, sem ocupar vaga); atraso de `401` 1 s; memória de até
  ~2× o objeto por requisição, pior caso teórico ~8 GiB com 16 `PUT` de 256 MiB concorrentes
  (sem orçamento por bytes); link gateway→S3 precisa sustentar ~2,2 MB/s para um objeto de
  256 MiB dentro do timeout de 120 s; até 900.000 objetos por conta; timeout de requisição S3
  120 s, conexão 10 s, 3 retentativas em 60 s; `busy_timeout` SQLite 5 s (o `DELETE` do purge
  de até 900 mil linhas pode causar `503` temporário em outra conta). Em saturação, o descarte
  sem vaga pode manter até 64 conexões por até 30 s (trade-off aprovado). Vale para qualquer
  conta com token válido, inclusive a cancelada em retenção, e o limite de pedidos da conta não
  contém isso: **limite conexões por cliente no proxy**.
- **Logs:** só stdout/stderr do supervisor: linha `listening on`, linhas `reconciled` com
  `account_label`, `auth refused: <motivo>` (fixo por causa; `BadClaim` nomeia a claim e a
  divergência de relógio traz claim e delta) e erros fixos. Não há access log nem endpoint de
  saúde; o `arca-gateway` não grava
  arquivo de log por si.

## O que NÃO está verificado / limites abertos

- **Nenhum passo deste runbook foi exercido num host real de produção.** O que foi medido no
  CI: host/ledger/purge em loopback; testes `real_s3_gateway_*`/`real_s3_purge_*` exercitam a
  biblioteca contra o Garage real no job `s3-garage` (Sessões 205–206). Os binários
  (`main`/`from_env`) rodam contra um Garage no job `Gateway image`, pela imagem, um de cada vez:
  **não** há, no CI daqui, teste com os dois processos simultâneos (o do arven roda os dois,
  arven#479). A conferência do Garage
  v2.5.0 (item 10) é leitura de fonte/docs, sem execução viva contra a imagem do CI.
- **Proxy TLS medido só num runner de CI** (P-53 (b), ver o fim de "P-53 residual"): rede real
  e outro proxy seguem sem medição. P-53 (e) não medido nas duas metades:
  uma operação grande pode ficar até 60 s parada sem progresso; quando o anchor subir o `rev`
  e usar o destino remoto, a cópia em claro do banco deve ficar mais tempo no disco.
- **Morte do gateway com `PUT` já entregue ao S3** (e parada sem drenagem graciosa): pode
  gravar depois da listagem final do purge e exigir repetir o purge; não medido com processos
  reais.
- **`busy_timeout` durante o `DELETE` de até 900 mil linhas** no purge: não medido; pode dar
  `503` técnico em `PUT` de outras contas no mesmo intervalo.
- **`flock` em NFS, em volume em rede ou entre hosts** não foi medido (entre dois contêineres,
  só num host com volume local, pelo CI do arven); caminhos/namespaces de
  montagem diferentes para o mesmo SQLite quebram a coordenação em silêncio. Só Linux no CI; o
  ramo `#[cfg(not(unix))]` não é compilado no CI (o lock de conta é só Unix); macOS/Windows
  não verificados.
- **Custo de `LIST`** (listagem por páginas chama `LIST` repetidamente; ordem quadrática em
  páginas) e o preço de `LIST`/egress no provedor não foram medidos; o requisito de memória
  (~2× por requisição, pior caso ~8 GiB) e o de banda gateway→S3 (~2,2 MB/s para 256 MiB em
  120 s) são análise, não medição.
- **P-53 residual:** também fecham sem drenar `401`, `413` e o `429` do bloqueio por IP
  (a resposta de um envio grande em curso pode se perder); o `503` do `BodyError::Unavailable`
  (corpo parcialmente lido) e `500` seguem com o mesmo risco; um `PUT` com `Content-Length`
  acima do teto cuja pré-checagem falhe (`507`/`503`/`410`) responde esse erro antes do `413`
  e não drena. **Medido atrás de um `nginx` com TLS e envio sem buffer** (CI do arven, arven#479,
  2026-12-28, corpo de 32 MiB, redes do Docker numa só máquina): `410`, `507`, o `429` da conta e
  o `401` chegam ao cliente. O `403` chegava como `502`; com o P-58 (arca#944, medido no run
  `Deploy` 52404792813 do arven, gateway `39e73d3`) o `403` de token de leitura chegou nas 5
  tentativas. O `429` de token de leitura, o `429` do bloqueio por IP e o `413` do gateway não
  foram medidos.
- **B2 real não medido** (P-50): requisitos de bucket, logs, listagem e consistência em B2
  seguem em aberto; a conferência de Object Lock/versionamento/logs foi só no Garage.
- **P-54 residual:** a recusa das públicas de teste mora só na configuração (`Verifier::new`/
  `Gateway::new` chamados direto continuam aceitando as 3 chaves); a privada antiga segue no
  histórico do git; o lado do arven (`portal/tests/test_issuer.py`,
  `project/vetores/entitlement_token.py`) segue publicando `PRIV1`/`PUB1`; chaves inválidas/não
  canônicas passam na configuração e falham só no `verify`.
- O arquivo SQLite herda `umask` (sem `0600` próprio); restrinja a pasta e faça backup do
  ledger (responsabilidade do operador). Um gateway anterior ao item 9 não respeita tombstone;
  duas instâncias continuam proibidas.
