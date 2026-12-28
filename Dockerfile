# Imagem do `arca-gateway` e do `arca-gateway-purge` (ADR 0016 do arven, item 6). Uso e volumes:
# project/runbook.md. Teste: crates/arca-gateway/imagem/testar.sh.
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p arca-gateway && install -d /state

# Sem shell nem gerenciador de pacotes; já traz as autoridades certificadoras.
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /src/target/release/arca-gateway /src/target/release/arca-gateway-purge /usr/local/bin/
# Ledger e travas. Um volume nomeado montado aqui nasce com este dono e este modo.
COPY --from=build --chown=10001:10001 --chmod=0700 /state /var/lib/arca-gateway
USER 10001:10001
# O gateway não trata sinais e, como processo 1, ignoraria o SIGTERM até o prazo do `docker stop`.
# Não há envio em voo a drenar (runbook); o ledger reconcilia na subida.
STOPSIGNAL SIGKILL
ENTRYPOINT ["/usr/local/bin/arca-gateway"]
