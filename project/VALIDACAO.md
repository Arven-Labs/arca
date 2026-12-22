# Validação: roteiro dos experimentos do MVP

Roteiro para o dono executar os experimentos do `SPEC.md` §10 com a arca dentro do Warden. Escrito na Sessão 225 (2026-12-22) lendo o Warden em `72144d3c` e a arca em `f00dbee` (o `rev` que o Warden fixa). **Nenhum passo foi executado**: o primeiro a rodar é quem confere o roteiro. O que não foi lido no código está marcado "não conferido".

## Antes de começar

1. **Use um cofre descartável, num ambiente separado.** `/arca on` (ou "Turn on arca mode") **não tem volta**, e a partir dele o cofre sai do sync por Arweave e git. Cada "aparelho" do roteiro é outra máquina, uma VM ou um usuário do sistema criado só para isso, nunca a sua conta com o cofre real. Não use senhas, tokens nem notas reais.
2. **Compile da `main`.** A release `v0.1.2` não tem nenhum arquivo da arca. A imagem `ghcr.io/arven-labs/warden-server:latest` provavelmente é dessa release (não conferido), então não serve.
3. **O hub precisa de HTTPS.** A arca recusa `http` para outra máquina (só aceita em `localhost`). O caminho mais simples é o Tailscale.
4. **Use o app desktop nos aparelhos.** Ele usa o hub salvo e o login dele. A CLI pede "o token deste aparelho", e não achei documentação de como obtê-lo.

### Subir o hub

No repositório do Warden, na máquina do homelab, com um `config.toml` numa pasta nova como no `GUIA-DE-USO.md` §3.1:

```bash
export WARDEN_SERVER_AUTH_KEY="$(openssl rand -hex 32)"; echo "$WARDEN_SERVER_AUTH_KEY"
cargo run --release -p warden-server -- --data-dir "$HOME/arca-teste-hub" serve --arca --tailscale-cert --no-embedding-warm-up
```

A linha `arca: storing devices' encrypted objects in …` confirma que as rotas da arca estão ligadas e diz onde os objetos ficam.

### Compilar o desktop

Em cada aparelho, no repositório do Warden:

```bash
cd desktop && npm ci && npm run tauri dev
```

### Preparar o aparelho A (o primeiro)

1. Em **Workspace → Hubs → Add hub**, informe `https://<máquina>.<tailnet>.ts.net:7420` e a chave do passo acima, e entre no hub.
2. Na tela **Sync**, "Start sync on this device" (cria a chave do cofre).
3. "Turn on arca mode" e confirme. Num cofre já pareado no sync antigo o app faz um Pull antes e não liga o modo se ele falhar; um cofre novo, como o deste roteiro, liga sem Pull.
4. Em "Hub for automatic sync", escolha o hub. Clique em "Sync now".

### Parear o aparelho B

1. Em B, salve o mesmo hub. Em "Pair a device with arca", clique em "Start": ele mostra um código.
2. Em A, "Start" na mesma seção, escolha B e digite um código **errado** de propósito: ele deve ser recusado. Anote o texto do erro.
3. Em A, tente de novo e **digite** o código certo (se preciso, recomece nos dois lados; não conferido). Faça o teste do passo 2 antes, porque depois de pareado B tem a chave e só sabe entregá-la, não mostra mais código.
4. A mostra uma impressão da chave. **Digite-a** em B.
5. Em B, ligue o modo arca, escolha o hub e "Sync now".

**Registre:** o código errado foi recusado? B recebeu os arquivos de A?

> O P215 do Warden vai mudar o pareamento (o segundo código passa a levar também o do último manifest). Se os PRs 2 e 3 dele já entraram, as telas pedem mais do que está aqui.

## Experimentos

Para cada um, anote: data, commit do Warden, sistema de cada aparelho, o que fez, o que viu (texto exato do erro) e quanto trabalho manual foi preciso.

### 1. Poucos dispositivos

Com A, B e o hub no ar: crie, edite e apague uma nota em A; depois o mesmo em B. Não clique em nada no outro lado.

- **Esperado:** a mudança aparece sozinha em alguns minutos (`SPEC.md` §12, primeiro critério). Anote o tempo.

### 2. Resiliência

1. Desligue o hub. Edite em A e clique em "Sync now". Anote o aviso.
2. Ligue o hub. **Não** clique em nada e veja se A envia sozinho e B recebe.
3. Desligue A. Edite em B, sincronize, ligue A.

- **Esperado:** nada se perde e nenhuma ação manual além de religar.

### 3. Portabilidade

**3a. Trocar de hub.** O Warden só liga a arca ao hub (os backends de disco solto e S3 da arca não têm tela nem comando). Então "migrar de backend" é levar o volume do hub para outra máquina: pare o hub, copie a pasta `--data-dir` inteira, suba o hub na outra máquina e salve o novo endereço nos aparelhos.

- **Esperado:** os aparelhos sincronizam com o hub novo. Anote se precisou parear ou entrar de novo.

**3b. Restaurar em máquina limpa.** Num aparelho C vazio, pareie com A (ou B) e sincronize.

- **Esperado:** C fica com o cofre igual. Compare a árvore de arquivos e o `sha256sum` de cada um.

**3c. Restaurar só com as 24 palavras: hoje não há caminho no app.** O `SPEC.md` §12 pede restaurar "a partir dos backups e da chave de recuperação". No Warden em `72144d3c`, as 24 palavras só aparecem numa troca de chave e só são aceitas para retomar essa troca; um cofre que nunca trocou de chave nunca as mostrou. A função existe na arca (`Engine::restore`, `VaultKey::from_phrase`), mas não achei chamada dela que sirva a um aparelho sem chave. **Se todos os aparelhos se perderem, este roteiro não sabe recuperar o cofre.** Não execute; registre como falha do critério (P-52 em `PENDING.md`).

### 4. Conflitos

1. Com A e B iguais, desligue o hub.
2. Edite **a mesma nota** nos dois, com textos diferentes.
3. Ligue o hub. "Sync now" em A, depois em B, depois em A de novo.

- **Esperado:** os dois terminam iguais, com a nota e uma cópia com `.conflito-` no nome, e o app avisa "Conflicts settled". Nenhum dos dois textos se perde.
- **Variação:** apague a nota em A e edite em B. Anote quem venceu.

### 5. Custo do backup externo

A arca não envia nada a um backup externo pelo Warden hoje, então o custo é o de copiar o volume do hub para fora.

1. Meça o tamanho do cofre e o de `<data-dir>/arca` depois de alguns dias de uso (`du -sb`). A diferença é, na maior parte, o histórico, que não é apagado (ADR 0011); ela inclui também o acréscimo da cifra e, se ligados, os logins MCP.
2. Pesquise o preço **no dia** para 1 GB, 10 GB e 100 GB.

- **Compare com:** teto de US$ 1/mês (ADR 0007) e gatilho de reavaliação em US$ 0,50/mês (ADR 0017).

### 6. Latência

O §10 pede medir só "leitura de dados não sincronizados ainda". Pelo ciclo lido (`snapshot → pull → merge → apply → push`), o cofre inteiro fica no disco e não há leitura sob demanda, então o experimento **não se aplica** (lido só na descrição do ciclo, não medido). Se quiser um número, cronometre um "Sync now" sem mudanças e um com 100 arquivos novos.

## O que fazer com o resultado

- Os experimentos de 1 a 4, mais o pareamento, cobrem a **condição 2** de "fonte única" (`AMEACAS.md` §4). As condições 1 (P215) e 3 (aceitar a T14) não saem daqui.
- Aviso ou passo que não bate com este roteiro: abra o item no `PENDING.md` do Warden, ou corrija o roteiro se o erro for dele.
