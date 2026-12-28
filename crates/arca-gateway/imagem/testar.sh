#!/usr/bin/env bash
# Teste da imagem do gateway. Uso: testar.sh <imagem>
# Sobe um Garage descartável e o gateway, com chave e segredos gerados a cada rodada, e junta todas
# as falhas antes de sair. Saída 1: a imagem falhou. Saída 2: a preparação falhou.
# O log do CI é público: segredo do S3 e token não são impressos.
set -u -o pipefail

IMAGE=${1:?uso: testar.sh <imagem>}
# O mesmo digest do job `s3-garage` do rust.yml.
GARAGE='dxflrs/garage:v2.5.0@sha256:677e5b758e4425a325b811c425c026bf35a4bf42f7ddbaa773de3f4fd779a5a5'
SUFFIX=$$
NET=gateway-teste-$SUFFIX
S3=gateway-garage-$SUFFIX
APP=gateway-app-$SUFFIX
VOL=gateway-estado-$SUFFIX
BASE=http://127.0.0.1:8443
STATE=/var/lib/arca-gateway
ACCOUNT=018f4a2b-7c1d-7abc-8def-0123456789ab
WORK=$(mktemp -d)
failures=()

fail() {
    failures+=("$1")
    echo "FALHOU: $1"
}

abort() {
    echo "ABORTOU na preparação: $1"
    exit 2
}

cleanup() {
    docker rm -f "$APP" "$S3" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker volume rm "$VOL" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

b64url() { basenc --base64url -w0 | tr -d '='; }

openssl genpkey -algorithm ed25519 -out "$WORK/chave" 2>/dev/null || abort "gerar a chave"
openssl genpkey -algorithm ed25519 -out "$WORK/chave-alheia" 2>/dev/null || abort "gerar a chave"
public=$(openssl pkey -in "$WORK/chave" -pubout -outform DER | tail -c 32 | b64url) ||
    abort "ler a chave pública"

# token <cota em bytes> [chave que assina]. Roda em `$(...)`: quem chama confere o código.
token() {
    local now header claims input
    now=$(date +%s)
    header=$(printf '{"alg":"EdDSA","typ":"arca-entitlement+jwt","kid":"teste"}' | b64url)
    claims=$(printf '{"iss":"https://conta.invalid","aud":"https://backup.invalid","sub":"%s","exp":%d,"nbf":%d,"iat":%d,"scope":"backup:rw","cota":%d}' \
        "$ACCOUNT" "$((now + 600))" "$now" "$now" "$1" | b64url)
    input=$header.$claims
    printf '%s' "$input" >"$WORK/assinar"
    openssl pkeyutl -sign -inkey "${2:-$WORK/chave}" -rawin -in "$WORK/assinar" \
        -out "$WORK/assinatura" || return 1
    printf '%s.%s' "$input" "$(b64url <"$WORK/assinatura")"
}

docker network create "$NET" >/dev/null || abort "criar a rede"
cat >"$WORK/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$(openssl rand -hex 32)"

[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
root_domain = ".s3.garage.localhost"
EOF
chmod 0444 "$WORK/garage.toml"
docker run -d --name "$S3" --network "$NET" -v "$WORK/garage.toml:/etc/garage.toml:ro" \
    "$GARAGE" >/dev/null || abort "subir o Garage"
for _ in $(seq 30); do
    docker exec "$S3" /garage status >/dev/null 2>&1 && break
    sleep 1
done
node=$(docker exec "$S3" /garage status | awk '/^[0-9a-f]{16}/ {print $1; exit}')
[ -n "$node" ] || abort "o Garage não ficou pronto"
docker exec "$S3" /garage layout assign -z dc1 -c 1G "$node" >/dev/null &&
    docker exec "$S3" /garage layout apply --version 1 >/dev/null &&
    docker exec "$S3" /garage bucket create backup >/dev/null &&
    docker exec "$S3" /garage key create chave-teste >"$WORK/key" ||
    abort "preparar o Garage"
key_id=$(awk '/^Key ID:/ {print $3}' "$WORK/key")
secret=$(awk '/^Secret key:/ {print $3}' "$WORK/key")
[ -n "$key_id" ] && [ -n "$secret" ] || abort "ler a chave do Garage"
# Só dentro do Actions: rodado à mão, a linha imprimiria o segredo.
[ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$secret"
docker exec "$S3" /garage bucket allow --read --write --owner backup --key chave-teste >/dev/null ||
    abort "liberar o bucket"

cat >"$WORK/env" <<EOF
ARCA_GATEWAY_LISTEN=0.0.0.0:8443
ARCA_GATEWAY_LEDGER_PATH=$STATE/ledger.db
ARCA_GATEWAY_TOKEN_ISS=https://conta.invalid
ARCA_GATEWAY_TOKEN_AUD=https://backup.invalid
ARCA_GATEWAY_TOKEN_KEYS=[{"kid":"teste","key":"$public"}]
ARCA_GATEWAY_S3_ENDPOINT=http://$S3:3900
ARCA_GATEWAY_S3_REGION=garage
ARCA_GATEWAY_S3_BUCKET=backup
ARCA_GATEWAY_S3_ACCESS_KEY_ID=$key_id
ARCA_GATEWAY_S3_SECRET_ACCESS_KEY=$secret
ARCA_GATEWAY_S3_ALLOW_HTTP=true
EOF
sed -n 's/^ARCA_GATEWAY_\(LEDGER_PATH\|S3_\)/ARCA_GATEWAY_PURGE_\1/p' "$WORK/env" >"$WORK/purge-env"

# Sem variável nenhuma.
timeout -k 5 30 docker run --rm "$IMAGE" >"$WORK/sem-env" 2>&1
status=$?
[ "$status" = 1 ] || fail "sem variáveis: saiu com $status, não 1"
grep -q 'missing or invalid environment setting' "$WORK/sem-env" ||
    fail "sem variáveis: não disse o que faltou"

start() {
    docker run -d --name "$APP" --network "$NET" -p 127.0.0.1:8443:8443 --env-file "$WORK/env" \
        -v "$VOL:$STATE" "$IMAGE" >/dev/null || fail "subida: o contêiner não iniciou"
    for _ in $(seq 30); do
        curl -s -o /dev/null -m 3 "$BASE/" && break
        sleep 1
    done
}

# Para o gateway e confere que era o SIGKILL num processo vivo, sem esperar o prazo do Docker.
stop() {
    local started seconds code
    [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = true ] ||
        fail "parada: o gateway já não estava rodando"
    started=$(date +%s)
    docker stop "$APP" >/dev/null
    seconds=$(($(date +%s) - started))
    code=$(docker inspect -f '{{.State.ExitCode}}' "$APP")
    echo "docker stop: ${seconds}s, código $code"
    [ "$seconds" -lt 5 ] || fail "parada: levou ${seconds}s"
    [ "$code" = 137 ] || fail "parada: código $code, não 137"
}

# expect <nome> <status> <argumentos do curl...>: o corpo fica em $WORK/body.
expect() {
    local name=$1 want=$2 got
    shift 2
    : >"$WORK/body"
    got=$(curl -s -m 20 -o "$WORK/body" -w '%{http_code}' "$@")
    [ "$got" = "$want" ] || fail "$name: esperava $want, veio $got"
}

start
# Em arquivo: um `grep -q` no cano sairia antes e o `pipefail` contaria o SIGPIPE como falha.
docker logs "$APP" >"$WORK/subida" 2>&1
grep -q 'listening on' "$WORK/subida" || fail "subida: não imprimiu 'listening on'"

# O gateway só aceita um envelope do arca: cabeçalho de 36 bytes ("ARCA", versão 1, algoritmo 1,
# tipo 1 = blob, época 1, nonce) e corpo; o id é o SHA-256 de tudo.
envelope() {
    printf 'ARCA\000\001\001\001\000\000\000\001'
    head -c 588 /dev/urandom
}
envelope >"$WORK/objeto"
envelope >"$WORK/outro"
object=$BASE/arca/v1/objects/blob/$(sha256sum "$WORK/objeto" | cut -d' ' -f1)
other=$BASE/arca/v1/objects/blob/$(sha256sum "$WORK/outro" | cut -d' ' -f1)
# O gateway cobra a cota em blocos de 4096 bytes (`BLOCK_BYTES`): cabe um objeto, não dois.
jwt=$(token 4096) || abort "assinar o token"
forged=$(token 4096 "$WORK/chave-alheia") || abort "assinar o token"
bearer="Authorization: Bearer $jwt"

expect "sem token" 401 "$BASE/arca/v1/objects?kind=blob"
expect "token de outra chave" 401 -H "Authorization: Bearer $forged" "$object"
expect "envio" 204 -X PUT -H "$bearer" --data-binary "@$WORK/objeto" "$object"
expect "leitura" 200 -H "$bearer" "$object"
cmp -s "$WORK/body" "$WORK/objeto" || fail "leitura: os bytes não são os enviados"

process=$(docker top "$APP" -o pid,uid,comm | awk '$3 ~ /^arca-gateway/ {print $2; exit}')
[ "$process" = 10001 ] || fail "usuário: o processo roda como uid '${process}', não 10001"
docker cp "$APP:$STATE" - 2>/dev/null | tar -tv --numeric-owner >"$WORK/estado" 2>/dev/null
grep -qE '^drwx------ 10001/10001 .* arca-gateway/$' "$WORK/estado" ||
    fail "estado: a pasta do ledger não é 0700 do 10001"
grep -qE ' 10001/10001 .* arca-gateway/ledger\.db$' "$WORK/estado" ||
    fail "estado: não há ledger.db do 10001 no volume"

docker logs "$APP" >"$WORK/logs" 2>&1
stop

# Contêiner novo, mesmo volume: o ledger lembra o que a conta já usou.
docker rm "$APP" >/dev/null || abort "remover o contêiner"
VOL=gateway-outro-$SUFFIX
start
expect "depois de recriar: leitura" 200 -H "$bearer" "$object"
cmp -s "$WORK/body" "$WORK/objeto" || fail "depois de recriar: os bytes mudaram"
expect "depois de recriar: a cota já usada" 507 -X PUT -H "$bearer" \
    --data-binary "@$WORK/outro" "$other"

docker logs "$APP" >>"$WORK/logs" 2>&1
stop
docker export "$APP" | tar -tv --numeric-owner >"$WORK/imagem" || abort "listar a imagem"
docker rm "$APP" >/dev/null || abort "remover o contêiner"

# Exclusão da conta com a imagem, como no runbook: gateway parado, mesmo volume, confirmação pela
# entrada padrão.
printf '%s\n' "$ACCOUNT" | timeout -k 5 60 docker run --rm -i --network "$NET" \
    --env-file "$WORK/purge-env" -v "$VOL:$STATE" \
    --entrypoint /usr/local/bin/arca-gateway-purge "$IMAGE" "$ACCOUNT" >"$WORK/purge" 2>&1
status=$?
[ "$status" = 0 ] || fail "purge: saiu com $status, não 0"
grep -q ' deleted=1 ' "$WORK/purge" ||
    fail "purge: esperava deleted=1, veio '$(grep -o 'scanned=.*' "$WORK/purge")'"
start
expect "depois do purge: envio" 410 -X PUT -H "$bearer" --data-binary "@$WORK/objeto" "$object"
expect "depois do purge: leitura" 404 -H "$bearer" "$object"
docker logs "$APP" >>"$WORK/logs" 2>&1

# Premissa: sem uma linha conhecida, a ausência do segredo não diz nada.
grep -q 'token signature is invalid' "$WORK/logs" ||
    fail "logs: a recusa do token de outra chave não apareceu"
leaked=0
cat "$WORK/logs" "$WORK/purge" >"$WORK/todos"
grep -qF "$secret" "$WORK/todos" && { fail "logs: o segredo do S3 apareceu"; leaked=1; }
grep -qF "$jwt" "$WORK/todos" && { fail "logs: o token apareceu"; leaked=1; }
grep -qF "$forged" "$WORK/todos" && { fail "logs: o token recusado apareceu"; leaked=1; }
if [ "$leaked" = 0 ]; then
    echo '--- logs do gateway e do purge ---'
    cat "$WORK/todos"
    echo '--- fim dos logs ---'
fi

# Controle: a listagem é a de um sistema de arquivos.
grep -qE ' etc/passwd$' "$WORK/imagem" || abort "a listagem da imagem não tem /etc/passwd"
# Em qualquer pasta: a variante `:debug` da distroless põe o shell em `/busybox/`.
shells=$(grep -oE '[ /](sh|ash|bash|dash|zsh|busybox)( -> .*| link to .*)?$' "$WORK/imagem" | tr '\n' ' ')
[ -z "$shells" ] || fail "shell: a imagem tem $shells"
grep -qE ' etc/ssl/certs/ca-certificates\.crt$' "$WORK/imagem" ||
    fail "certificados: falta o arquivo de autoridades"
for binary in arca-gateway arca-gateway-purge; do
    grep -qE "^-rwxr-xr-x 0/0 .* usr/local/bin/$binary\$" "$WORK/imagem" ||
        fail "binário: $binary não está em /usr/local/bin, de root e sem escrita para os outros"
done

echo "tamanho da imagem: $(docker image inspect -f '{{.Size}}' "$IMAGE") bytes"
if [ "${#failures[@]}" -gt 0 ]; then
    echo "=== ${#failures[@]} falha(s) ==="
    printf 'FALHOU: %s\n' "${failures[@]}"
    exit 1
fi
echo "=== imagem aprovada ==="
