# Imagem do `arca-gateway` e do `arca-gateway-purge` (ADR 0016 do arven, item 6). Uso e volumes:
# project/runbook.md. Teste: crates/arca-gateway/imagem/testar.sh.
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p arca-gateway && install -d -m 0755 /state/arca-gateway

# Sem shell nem gerenciador de pacotes; já traz as autoridades certificadoras.
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /src/target/release/arca-gateway /src/target/release/arca-gateway-purge /usr/local/bin/
# Ledger e travas. Um volume nomeado montado aqui nasce com este dono e este modo.
COPY --from=build --chown=10001:10001 /state/ /var/lib/
USER 10001:10001
# O gateway não trata sinais: como processo 1, ignora o SIGTERM, segue atendendo até o prazo do
# `docker stop` e morre do mesmo jeito. Não há encerramento que drene um PUT em voo (runbook).
STOPSIGNAL SIGKILL
ENTRYPOINT ["/usr/local/bin/arca-gateway"]
