//! Replicação entre armazenamentos (`SPEC-TECNICA.md` §4 e §6, Fase 2a, PR 5).
//!
//! `replicate_limited(origem, destino, max_bytes)` copia bytes opacos: não tem chave e não abre
//! manifest. Não é público (P-32.b): o consumidor usa `Engine::push` (local para o remoto, com
//! `MAX_PUSH_BYTES` por rodada e sem classificar época) e `Engine::pull` (remoto para o local,
//! que recusa o manifest forjado). `replicate(origem, destino)` é o atalho sem teto só dos
//! testes. `replicate(remoto, local)` reabriria o P-32. Quem agenda (segundo plano, retry) é o
//! consumidor; o núcleo não cria tarefas.

use crate::backend::Backend;
use crate::engine::ForeignEpoch;
use crate::envelope::Header;
use crate::object::{ObjectId, ObjectKind};
use crate::seen::{Reason, RejectedCache, Seen};
use crate::store::{verified_fetch, BlobStore, Fetched, StoreError};
use std::collections::HashSet;
use std::io;
use std::sync::Mutex;

/// O que uma chamada de `replicate` fez.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplicateReport {
    /// Objetos (blobs e manifests) gravados no destino agora.
    pub copied: usize,
    /// Objetos que o destino já tinha.
    pub already: usize,
    /// Objetos da origem cujo hash não bate com o id: pulados, nunca gravados.
    pub corrupt: Vec<ObjectId>,
    /// Objetos que a origem listou e não entregou (`get` devolveu "ausente"): pulados. Um blob
    /// assim retém os manifests, como `corrupt`. Um manifest assim **não** retém nada nem liga
    /// `manifests_withheld` (ele sumiu entre o `list` e o `get`, ou a origem mente na lista): só
    /// fica acusado aqui. Quem decide marcar "replicado" olha também esta lista, não só
    /// `manifests_withheld`. Limites: (1) com blob pulado (`blob_gap`) o laço de manifests nem
    /// lê os ids: no `Engine::pull` eles vão para `classify_foreign`, que ignora `Absent` sem
    /// acusar, e no `Engine::push` `classify_foreign` não roda (nada é acusado lá também); então
    /// "acusado aqui" vale só sem blob pulado (e nesse caso `manifests_withheld` já está
    /// ligado); (2) a rodada seguinte só pega
    /// o manifest se a ausência foi transitória: uma origem que lista e nunca entrega o deixa
    /// acusado em toda rodada.
    pub missing: Vec<ObjectId>,
    /// Objetos que a origem listou e falharam no `get` (erro de E/S): pulados. Um blob assim
    /// retém os manifests; um manifest assim não. **Exceção:** recusa sistêmica da origem
    /// (`refusal_aborts`) não vira `unreadable`; a rodada inteira devolve `Err`.
    pub unreadable: Vec<ObjectId>,
    /// Objetos que não começam com um envelope válido do tipo do id (lixo, truncado, tipo
    /// trocado): nunca gravados. Não retêm os manifests por si (nenhum manifest legítimo cita
    /// lixo), mas os bytes lidos gastam o teto de bytes da rodada (`byte_limit_reached`), como
    /// qualquer objeto descartado (P-45). **Não detecta** cabeçalho forjado com corpo aleatório:
    /// isso é do `Engine::pull` (P-32). No `Engine::pull`, o que o mesmo `Engine` já rejeitou e
    /// lembra pode voltar aqui sem ter sido lido nesta rodada (P-56).
    pub malformed: Vec<ObjectId>,
    /// Manifests com envelope válido que o filtro da chamada recusou (em `Engine::pull`: não
    /// abrem com a chave da época do dispositivo, ou seja, forjados ou de outro Vault): nunca
    /// gravados, e não retêm os demais manifests por si; os bytes lidos gastam o teto de bytes
    /// da rodada (P-45). O `replicate` cru e o `Engine::push` não filtram e deixam isto vazio.
    /// Como em `malformed`, o lembrado pode voltar aqui sem ter sido lido.
    pub forged: Vec<ObjectId>,
    /// `true` se algum manifest deixou de ser gravado por causa de blob ou de teto de bytes ou
    /// de objetos. **Não** liga para o manifest que a origem listou e não entregou: esse só entra
    /// em `missing`. Por isso a flag sozinha não diz "rodada completa"; confira também `missing`.
    /// Blob pulado (corrompido ou não entregue; sem a chave não dá para saber qual manifest o
    /// cita) ou blob que não coube em um dos dois tetos: **todos** os manifests ficam retidos.
    /// Manifest que não coube em um dos tetos: ficam retidos só os que faltavam (os da lista
    /// que vieram antes já foram gravados, e os blobs já estavam todos copiados). **`Ok` com isto
    /// ligado não é sucesso**: a rodada ficou incompleta e o consumidor não deve marcar
    /// "replicado".
    pub manifests_withheld: bool,
    /// `true` se a rodada parou por causa do teto de bytes (`MAX_PULL_BYTES` no `Engine::pull`,
    /// `MAX_PUSH_BYTES` no `Engine::push`), em um de dois pontos: o próximo objeto a gravar, ou
    /// um objeto lido e descartado (blob corrompido, malformado, manifest forjado, de outra época
    /// ou corrompido), não cabia no que sobrou do teto (`manifests_withheld` liga, como descrito
    /// lá), ou (só no `pull`: o `push` não classifica época) a leitura de manifests
    /// só para classificar épocas (com os manifests retidos) chegou ao orçamento e sobraram
    /// manifests por ler: a época nova entre eles pode não aparecer em `foreign_epochs` nesta
    /// rodada, e uma rodada seguinte **pode** trazê-la, sem garantia. A gravação recomeça, na
    /// rodada seguinte, do que o destino ainda não tem (idempotente). A classificação **não tem
    /// garantia de progresso**: ela começa num ponto aleatório da lista e dá a volta
    /// (`classify_foreign`).
    /// Ordem de grandeza: com `k` manifests cabendo no orçamento e `n` na lista, a chance de
    /// um `Engine` novo alcançar a época nova numa rodada é cerca de `k / n` (`k >= 1` sempre:
    /// o primeiro é lido antes da conferência do orçamento). Um backend hostil que controla a
    /// ordem e o tamanho da lista pode deixá-la arbitrariamente pequena. O `Engine` que dura
    /// avança: o que já foi julgado sai da lista (`foreign_seen` e `Budget::judged`, com teto
    /// cada um). Na fase de gravação, o forjado e o malformado que o mesmo `Engine` já rejeitou
    /// não são lidos de novo (até 65.536; cheio, para de anotar), então não gastam o teto. O
    /// **corrompido** é lido em toda rodada. **`Ok` com isto ligado não é sucesso**, como em
    /// `manifests_withheld`.
    ///
    /// O teto limita o que é **lido** da origem: o gravado no destino, o **blob corrompido** e
    /// os objetos **lidos e descartados** na fase de gravação (`malformed`, manifest forjado,
    /// de outra época e corrompido; P-45). E, em separado (um orçamento de leitura do mesmo
    /// tamanho), o que é **lido para classificar**.
    /// O objeto (bom ou descartado) que estoura o que sobrou do teto é reportado quando é
    /// descartado, e encerra a rodada: se foi um blob, nenhum manifest é gravado, e os blobs
    /// bons listados depois dele também não. **Custo aceito:** um lixo persistente, ou vários
    /// cuja soma passa do teto, encerra a fase dos blobs e adia os bons (como já valia para o
    /// blob corrompido; P-32/P-45).
    /// Limites conhecidos, que ele **não** cobre: `missing` e `unreadable` (não há contagem dos
    /// bytes, inclusive quando o erro vem depois de leitura parcial), `StoreError::Corrupt` de
    /// backend de terceiros que o `get` devolve direto, o objeto que não coube (já foi lido; cada
    /// fase passa do seu orçamento por no máximo um objeto, e a rodada com os manifests retidos
    /// tem dois orçamentos de `max_bytes`, um na gravação e um na classificação) e o erro de
    /// leitura na classificação (o manifest cujo hash não bate conta os bytes lidos nessa fase).
    /// Uma época estrangeira só
    /// entra no cache negativo (`known`) se `epoch <= mine`, ou se já foi reconhecida, ou se
    /// coube nas 256 pendências: fora disso é lida de novo, e gasta orçamento, a cada rodada.
    /// A leitura para classificar passa do orçamento por no máximo um manifest **que conte**
    /// (até `MAX_MANIFEST_OBJECT_BYTES`): um manifest ilegível (erro de leitura) não conta nessa
    /// fase.
    /// A memória do que já foi julgado tem teto (`MAX_SEEN` ids por cache; passou dele, esquece
    /// o mais antigo). O `<estado>.seen` do `Engine::pull` (só época antiga, P-55) tem outro:
    /// cheio, para de anotar.
    pub byte_limit_reached: bool,
    /// `true` se a rodada parou por causa do teto de **objetos** (`MAX_PULL_OBJECTS` no
    /// `Engine::pull`: `MAX_FILES` = 100 000, palpite não medido). O que conta depende da fase,
    /// em dois orçamentos separados do mesmo tamanho:
    ///
    /// - **Gravação (`replicate_budgeted`):** cada objeto **gravado** (blob ou manifest) e cada
    ///   **blob corrompido** lido, o mesmo critério do teto de bytes. Não contam `already`, o que
    ///   o `known` pula, `malformed`, forjado, de outra época, `missing`, `unreadable` nem
    ///   manifest corrompido (lixo listado antes não gasta o teto de **objetos**; o teto de
    ///   **bytes** conta os bytes lidos desses descartados e pode encerrar a rodada, P-45). O
    ///   objeto que não coube **já foi lido** da origem e volta na rodada seguinte.
    /// - **Classificação de época (`classify_foreign`), só com os manifests retidos:** cada
    ///   manifest cuja leitura devolve bytes, **inclusive** forjado, de outra época e malformado
    ///   com hash válido (o teto de bytes da classificação também conta esses). Não contam objeto
    ///   o que o filtro tira antes (`have`/`already`, `known`, `judged`, `rejected`), `missing`, `unreadable`
    ///   nem o hash que não bate (nesse último os bytes lidos contam no teto de bytes da
    ///   classificação). O orçamento é conferido **antes** da leitura: o próximo que não coube
    ///   **nem foi lido**.
    ///
    /// Em qualquer fase o teto de bytes é conferido antes do de objetos: quando os dois impedem
    /// o mesmo objeto, só `byte_limit_reached` liga. `Ok` com isto ligado não é sucesso, como em
    /// `byte_limit_reached` e `manifests_withheld`. O teto padrão igual a `MAX_FILES` implica que
    /// um snapshot cheio (`MAX_FILES` blobs mais ao menos 1 manifest) precisa de ao menos duas
    /// rodadas com o teto padrão.
    pub object_limit_reached: bool,
    /// Manifests de **outra época** (maior ou menor) que o dispositivo não abre, classificados
    /// pelo cabeçalho em claro nesta rodada: **nunca gravados** (ADR 0018, item 2) e, mesmo com
    /// blobs retidos, ainda classificados. O cabeçalho não é autenticado: é dica, não fato.
    /// Em ordem `(época, hash)`. Os bytes lidos na fase de gravação gastam o teto de bytes da
    /// rodada (P-45). O `replicate` cru e o `Engine::push` não classificam (`classify_foreign` é
    /// falso no push) e deixam isto vazio. No `Engine::pull`, um já lembrado não volta a aparecer:
    /// pelo mesmo `Engine`; com `with_state`, por um novo também — o de época antiga pelo
    /// `<estado>.seen` (P-55) e o de época mais nova já anotado no `<estado>.foreign` (reconhecido
    /// ou pendente, P-56 (2)). Um antigo lido numa rodada que abortou é lembrado **sem ter
    /// aparecido em relatório nenhum** (P-56); o de época mais nova também, pelo mesmo `Engine`,
    /// e quem precisa saber dele lê `Engine::foreign_epochs`, não o relatório.
    pub foreign_epochs: Vec<ForeignEpoch>,
}

/// Em quantos locais um objeto está (ADR 0007: aviso abaixo de 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicaStatus {
    pub present: usize,
    pub total: usize,
}

impl ReplicaStatus {
    /// Menos de 2 cópias: um único disco ou provedor perdido leva o dado.
    pub fn warn(&self) -> bool {
        self.present < 2
    }
}

/// De onde vem a origem: o `PermissionDenied` de um `get` da origem significa coisas diferentes
/// nos dois lados.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// Origem local (`Engine::push`): um blob sem permissão é só `unreadable` daquele objeto e
    /// retém os manifests; um manifest sem permissão fica `unreadable` e não retém os outros,
    /// como diz `ReplicateReport::unreadable`.
    Local,
    /// Origem remota (`Engine::pull` e `Engine::verify`, para qualquer `R: BlobStore`):
    /// `PermissionDenied` é a recusa de autenticação do hub (`401` depois do refresh, `403`,
    /// `410`) e recusa a rodada inteira. Vale também para `S3Store` (um `403` de um objeto
    /// aborta) e para um `pull` ou `verify` com `DiskStore` (um arquivo sem permissão aborta):
    /// limite registrado no P-53 (d).
    Remote,
}

/// Se o erro de leitura de UM objeto da origem encerra a rodada em vez de marcar o objeto como
/// `unreadable`. É pelo `ErrorKind` de `StoreError::Unavailable`, não por um backend:
/// `WouldBlock` (o `429` do gateway/hub depois da repetição única de `send_authed` quando há
/// `Retry-After` ≤ 60 s; qualquer backend que devolva esse kind também aborta) em qualquer
/// origem; e `PermissionDenied` só quando a origem é remota (recusa de autenticação do hub:
/// `401` depois do refresh, `403`, `410`). Os demais `Unavailable` são falha daquele objeto e
/// seguem por objeto (P-32: um objeto ilegível não trava o lote; P-53 (d)). `Engine::pull` e
/// `Engine::verify` usam `Origin::Remote`.
pub(crate) fn refusal_aborts(error: &StoreError, origin: Origin) -> bool {
    match error {
        StoreError::Unavailable(io::ErrorKind::WouldBlock) => true,
        StoreError::Unavailable(io::ErrorKind::PermissionDenied) => origin == Origin::Remote,
        _ => false,
    }
}

/// Como a rodada trata a origem: o que o chamador decide dos manifests (`known`, `classify`) e de
/// onde ela vem (`origin`). Genérica nas closures para preservar os auto-traits delas: o futuro de
/// `Engine::pull`/`Engine::push` continua `Send` (um trait object `&dyn Fn` sem `+ Sync` o tornaria
/// `!Send`). Existe também para não dar 8 argumentos a `classify_foreign`.
pub(crate) struct SourcePolicy<'a, K, C> {
    /// Id já classificado como de outra época (cache negativo): nem é baixado de novo.
    pub(crate) known: &'a K,
    /// O que o chamador decide de um manifest da época (o `replicate` cru aceita tudo).
    pub(crate) classify: &'a C,
    /// Local no `push`, remota no `pull` (ver `refusal_aborts`).
    pub(crate) origin: Origin,
    /// `true` no `Engine::pull`: classifica os manifests retidos (`classify_foreign`). No push
    /// (`Engine::push`/`replicate`) é `false`: não há época a classificar (o push aceita tudo) e
    /// ler os manifests retidos só para um veredito que ninguém usa gastaria orçamento e poderia
    /// ligar `byte_limit_reached` numa rodada que parou por blob, não pelo teto. Efeito colateral
    /// registrado no P-45: um `Unavailable(WouldBlock)` de um manifest retido, que no pull é
    /// recusa sistêmica (`classify_foreign` aborta a rodada), no push não é lido e não aborta.
    pub(crate) classify_foreign: bool,
}

/// Copia para `to` os blobs e depois os manifests que `from` tem e `to` não tem, sem teto de
/// bytes (`u64::MAX`). Só os testes usam este atalho; o `Engine::push` usa `replicate_limited`.
/// Idempotente e retomável.
#[cfg(test)]
pub(crate) async fn replicate<A: BlobStore, B: BlobStore>(
    from: &A,
    to: &B,
) -> Result<ReplicateReport, StoreError> {
    replicate_limited(from, to, u64::MAX).await
}

/// `replicate` com o teto de bytes da rodada (`Engine::push` usa `MAX_PUSH_BYTES`): a origem é
/// local e não tem classificação de época (`classify_foreign` não roda). O teto conta os bytes
/// lidos da origem, gravados no destino ou descartados (blob corrompido, malformado, manifest
/// corrompido); ao estourar, `ReplicateReport::byte_limit_reached`
/// fica ligado e a rodada seguinte continua do que falta.
pub(crate) async fn replicate_limited<A: BlobStore, B: BlobStore>(
    from: &A,
    to: &B,
    max_bytes: u64,
) -> Result<ReplicateReport, StoreError> {
    let judged = Mutex::new(Seen::new(0));
    let rejected = Mutex::new(RejectedCache::new(0));
    let budget = Budget {
        max_bytes,
        max_objects: usize::MAX,
        rejected: &rejected,
        judged: &judged,
        start: StartAt::Zero,
    };
    let known = |_: &ObjectId| false;
    let classify = |_: &[u8]| Verdict::Accept;
    let policy = SourcePolicy {
        known: &known,
        classify: &classify,
        origin: Origin::Local,
        classify_foreign: false,
    };
    replicate_budgeted(from, to, &policy, &budget).await
}

/// O teto de bytes de uma rodada de `replicate_budgeted` e a memória do que a leitura para
/// classificar já julgou.
pub(crate) struct Budget<'a> {
    /// Teto de bytes lidos da origem (gravados no destino, mais os descartados: blob corrompido,
    /// malformado, manifest forjado, de outra época ou corrompido) e, em separado, de bytes lidos
    /// para classificar.
    pub(crate) max_bytes: u64,
    /// Teto de objetos: cada objeto gravado (mais cada blob corrompido) e, em separado, cada
    /// manifest lido para classificar (`classify_foreign`). `usize::MAX` desliga (o `push`).
    pub(crate) max_objects: usize,
    /// Ids de manifests lidos para classificar que **não** são de outra época (da própria época,
    /// aceitos ou forjados, ou malformados): o veredito depende só dos bytes (o id é o hash) e das
    /// chaves do `Engine`, então não muda. Só memória, com teto (`MAX_SEEN`; passou dele, esquece o
    /// mais antigo). Um `Engine` novo, como o do `begin_epoch`, nasce com ele vazio. Só a leitura
    /// para classificar o consulta; a fase de gravação usa o `rejected`.
    pub(crate) judged: &'a Mutex<Seen>,
    /// O que a fase de gravação já rejeitou: não é baixado de novo (P-56). Só ela o preenche.
    /// Ela continua a listá-lo em `forged` ou `malformed`; a leitura para classificar também o
    /// consulta e só o pula.
    pub(crate) rejected: &'a Mutex<RejectedCache>,
    /// Por onde a leitura para classificar começa na lista (ver `classify_foreign`).
    pub(crate) start: StartAt,
}

/// Onde, na lista de manifests por classificar, a leitura começa (e dá a volta até ali).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartAt {
    /// Do primeiro da lista.
    Zero,
    /// Do `n`-ésimo (módulo o tamanho da lista): só os testes constroem isto.
    #[cfg_attr(not(test), allow(dead_code))]
    Fixed(usize),
    /// De um ponto aleatório (produção; a falha da fonte de aleatório vira `Zero`).
    Random,
}

/// Teto de bytes de uma rodada de `Engine::pull` (1 GiB). **Valor de palpite, não medido**: não
/// vem de medição de Vault real. Vale para os bytes **lidos** da origem: os **gravados** no
/// destino, os **descartados** na gravação (blob corrompido, malformado, manifest forjado, de
/// outra época ou corrompido; P-45) e, com o mesmo tamanho e em separado, os bytes de manifests
/// **lidos só para classificar épocas** quando os manifests estão retidos. Ao estourar, a rodada
/// para (`ReplicateReport::byte_limit_reached`) e a seguinte continua do que falta; o que o teto
/// não cobre está nesse campo.
pub(crate) const MAX_PULL_BYTES: u64 = 1024 * 1024 * 1024;

/// Teto de objetos de uma rodada de `Engine::pull` (`MAX_FILES` = 100 000, o teto de arquivos do
/// manifest). **Valor de palpite, não medido.** Gravação: conta cada objeto gravado no destino
/// (blob ou manifest) e cada blob corrompido lido; `already`, o que o `known` pula, malformado,
/// forjado, de outra época, manifest corrompido, `missing` e `unreadable` não contam (lixo
/// listado antes não gasta o teto de objetos; o de bytes conta os bytes lidos desses descartados,
/// P-45). Classificação de época (`classify_foreign`), em orçamento separado do mesmo tamanho:
/// conta cada manifest cuja leitura devolve bytes, inclusive forjado, de outra época e malformado
/// com hash válido; não contam `have`/`already`, `known`, `judged`, rejeitados nem os que não
/// devolvem bytes.
/// Como o padrão é `MAX_FILES`, um snapshot cheio (`MAX_FILES` blobs mais ao menos 1 manifest)
/// precisa de ao menos duas rodadas com o teto padrão. O `push` não tem teto de contagem
/// (`usize::MAX`). Ao estourar, a rodada para (`ReplicateReport::object_limit_reached`) e a
/// seguinte continua do que falta.
pub(crate) const MAX_PULL_OBJECTS: usize = crate::manifest::MAX_FILES;

// O primeiro objeto de uma rodada com o teto padrão sempre cabe.
const _: () = assert!(MAX_PULL_OBJECTS >= 1);

/// Teto de bytes de uma rodada de `Engine::push` (1 GiB, o mesmo palpite do `MAX_PULL_BYTES`,
/// não medido): conta os bytes **lidos** da origem local: os **gravados** no destino e os
/// **descartados** na gravação (blob corrompido, malformado, manifest corrompido; o push não
/// classifica época). Ao estourar, a rodada para (`ReplicateReport::byte_limit_reached`) e a
/// seguinte continua do que falta; o que o teto não cobre está em
/// `ReplicateReport::byte_limit_reached`.
pub(crate) const MAX_PUSH_BYTES: u64 = 1024 * 1024 * 1024;

// O primeiro objeto de uma rodada tem de caber, ou o `pull`/`push` nunca sai do lugar: vale para
// os dois tetos de objeto, o do blob e o do manifest.
const _: () = assert!(
    MAX_PULL_BYTES >= crate::server::MAX_BLOB_OBJECT_BYTES
        && MAX_PULL_BYTES >= crate::server::MAX_MANIFEST_OBJECT_BYTES
        && MAX_PUSH_BYTES >= crate::server::MAX_BLOB_OBJECT_BYTES
        && MAX_PUSH_BYTES >= crate::server::MAX_MANIFEST_OBJECT_BYTES
);

/// O que `Engine::pull` decide de um manifest de `from` (os bytes já são um envelope de manifest
/// com o hash certo).
pub(crate) enum Verdict {
    /// Abre com as chaves do dispositivo: é gravado.
    Accept,
    /// Da época do dispositivo e não abre (forjado, corrompido, de outro Vault): não é gravado e
    /// vai para `forged`; não retém os demais por si (os bytes lidos gastam o teto de bytes da
    /// rodada, P-45).
    Forged,
    /// De outra época (a do cabeçalho): não dá para verificar, nunca é gravado e vai para
    /// `foreign_epochs` (ADR 0018, item 2).
    Foreign(u32),
}

/// Como `replicate`, mas só grava um manifest que `classify` aceitar. `known(id)` diz que o id
/// já foi classificado antes como de outra época (cache negativo): nem é baixado de novo.
/// `Engine::pull` usa `replicate_partial`, que tem as mesmas regras, com a chave do dispositivo
/// (P-32, P-47b), com a classificação de
/// épocas e com o teto de bytes da rodada (`budget.max_bytes`, `MAX_PULL_BYTES`); o
/// `Engine::push` (`replicate_limited`) usa a mesma função com `Origin::Local`, sem classificação
/// (`SourcePolicy::classify_foreign`) e com o teto dele (`MAX_PUSH_BYTES`). Os testes usam um
/// teto pequeno.
///
/// O teto conta os bytes **lidos** da origem: os dos objetos **gravados** no destino (blobs e
/// manifests) e os dos **descartados** na gravação (P-45): blob com o hash errado, objeto sem
/// envelope do tipo (malformado), manifest recusado pelo `classify` (forjado) ou de outra época,
/// e manifest com o hash errado. O que o destino já tinha, o que foi pulado antes de ler (`known`)
/// e o erro de leitura (`missing`/`unreadable`; os bytes não são contados) não gastam. O objeto
/// que não cabe no que sobrou do teto não é gravado (ou é descartado) e **encerra** a rodada (um
/// objeto menor, mais adiante na lista, não é lido no lugar dele): se foi um blob (bom ou
/// corrompido, que entra em `corrupt`), nenhum manifest é gravado, pelo mesmo caminho de um blob
/// pulado, **e os blobs bons listados depois dele também não**; se foi um manifest, os que faltam
/// ficam para a próxima rodada. Com os manifests
/// retidos e `classify_foreign` ligado (`Engine::pull`), os que o destino não tem são lidos só
/// para classificar épocas (`classify_foreign`), com um orçamento de leitura próprio, também de
/// `max_bytes`, e o que já foi julgado não é lido de novo (`Budget::judged`). O objeto que não
/// coube já foi lido da origem: a próxima rodada o lê de novo, salvo se foi rejeitado como
/// forjado ou malformado (`budget.rejected`: anotado no ponto da rejeição, listado sem ler nas
/// rodadas seguintes, P-56). Os outros limites conhecidos estão em
/// `ReplicateReport::byte_limit_reached`.
///
/// O teto de objetos (`budget.max_objects`) gasta **um por objeto gravado** (blob ou manifest) e
/// **um por blob corrompido** lido, independente do teto de bytes: o que o destino já tinha, o
/// que foi descartado e o erro de leitura não gastam objeto. O de bytes é conferido antes, então
/// com os dois estourados para o mesmo objeto vale `byte_limit_reached`. Os limites conhecidos
/// estão em `ReplicateReport::object_limit_reached`.
///
/// Recusa sistêmica da origem (`refusal_aborts`: `Unavailable(WouldBlock)` em qualquer origem e
/// `Unavailable(PermissionDenied)` com `Origin::Remote`) aborta a rodada com `Err`, em vez de
/// virar `unreadable` de UM objeto. `list` e o destino já abortavam por `?`.
pub(crate) async fn replicate_budgeted<A: BlobStore, B: BlobStore, K, C>(
    from: &A,
    to: &B,
    policy: &SourcePolicy<'_, K, C>,
    budget: &Budget<'_>,
) -> Result<ReplicateReport, StoreError>
where
    K: Fn(&ObjectId) -> bool,
    C: Fn(&[u8]) -> Verdict,
{
    let (report, round) = replicate_partial(from, to, policy, budget).await;
    round.map(|()| report)
}

/// Como `replicate_budgeted`, mas o relatório volta também quando a rodada aborta: o que foi
/// acumulado até o erro (sem ordenar `foreign_epochs`). `Engine::pull` anota o que já tinha
/// lido: a pendência de época mais nova e o `<estado>.seen` (P-56).
pub(crate) async fn replicate_partial<A: BlobStore, B: BlobStore, K, C>(
    from: &A,
    to: &B,
    policy: &SourcePolicy<'_, K, C>,
    budget: &Budget<'_>,
) -> (ReplicateReport, Result<(), StoreError>)
where
    K: Fn(&ObjectId) -> bool,
    C: Fn(&[u8]) -> Verdict,
{
    let mut report = ReplicateReport::default();
    let round = replicate_into(from, to, policy, budget, &mut report).await;
    (report, round)
}

/// O corpo da rodada. `report` tem de chegar **vazio**: `blob_gap` é calculado dele.
async fn replicate_into<A: BlobStore, B: BlobStore, K, C>(
    from: &A,
    to: &B,
    policy: &SourcePolicy<'_, K, C>,
    budget: &Budget<'_>,
    report: &mut ReplicateReport,
) -> Result<(), StoreError>
where
    K: Fn(&ObjectId) -> bool,
    C: Fn(&[u8]) -> Verdict,
{
    let max_bytes = budget.max_bytes;
    let max_objects = budget.max_objects;
    let mut spent_bytes: u64 = 0;
    let mut spent_objects: usize = 0;
    // Os manifests são listados ANTES de copiar os blobs: um manifest que a origem publicar
    // durante a rodada fica para a próxima, em vez de chegar sem os blobs que a lista de
    // blobs (já tirada) não viu.
    let manifests = from.list(ObjectKind::Manifest).await?;
    // blobs primeiro: o destino nunca recebe manifest antes dos blobs que ele pode citar
    for (kind, ids) in [
        (ObjectKind::Blob, from.list(ObjectKind::Blob).await?),
        (ObjectKind::Manifest, manifests),
    ] {
        // blob pulado, ou rodada encerrada por um teto antes de todos os blobs
        let blob_gap = !(report.corrupt.is_empty()
            && report.missing.is_empty()
            && report.unreadable.is_empty())
            || report.byte_limit_reached
            || report.object_limit_reached;
        let have: HashSet<ObjectId> = to.list(kind).await?.into_iter().collect();
        if kind == ObjectKind::Manifest && blob_gap {
            report.manifests_withheld = true;
            // nada é gravado, mas uma rotação não pode ficar escondida atrás de um blob ruim
            if policy.classify_foreign {
                classify_foreign(from, ids, &have, policy, budget, report).await?;
            }
            break;
        }
        let mut seen = HashSet::new();
        for id in ids {
            // a origem não é confiável: id repetido na lista não multiplica leitura nem escrita
            if !seen.insert(id) {
                continue;
            }
            if have.contains(&id) {
                report.already += 1;
                continue;
            }
            if kind == ObjectKind::Manifest && (policy.known)(&id) {
                continue;
            }
            // já rejeitado por este `Engine`: não baixa nem gasta, mas continua no relatório
            let reason = budget.rejected.lock().unwrap().get(&id);
            if let Some(reason) = reason {
                match reason {
                    Reason::Forged => report.forged.push(id),
                    Reason::Malformed => report.malformed.push(id),
                }
                continue;
            }
            match verified_fetch(from, &id).await {
                Ok(Fetched::Bytes(bytes)) => {
                    let len = bytes.len() as u64;
                    // o cabeçalho é em claro: dá para barrar lixo sem chave. Um cabeçalho
                    // forjado com corpo aleatório só o `classify` (com chave) barra.
                    // anotado já aqui, antes do teto: o que encerra a rodada também não volta,
                    // e uma rodada que abortar depois não o esquece
                    let discarded = if !is_envelope_of(kind, &bytes) {
                        budget
                            .rejected
                            .lock()
                            .unwrap()
                            .insert(id, Reason::Malformed);
                        report.malformed.push(id);
                        true
                    } else if kind == ObjectKind::Manifest {
                        match (policy.classify)(&bytes) {
                            Verdict::Accept => false,
                            Verdict::Forged => {
                                budget.rejected.lock().unwrap().insert(id, Reason::Forged);
                                report.forged.push(id);
                                true
                            }
                            Verdict::Foreign(epoch) => {
                                report.foreign_epochs.push(ForeignEpoch { epoch, id });
                                true
                            }
                        }
                    } else {
                        false
                    };
                    // Todo objeto que a origem entregou gasta o teto de bytes, gravado ou
                    // descartado: um hub hostil não faz cada rodada baixar lixo sem teto (P-45).
                    // O descartado não gasta objeto nem ocupa o lugar do bom.
                    if !spend(&mut spent_bytes, len, max_bytes) {
                        stop_at_limit(report, kind, Limit::Bytes);
                        break;
                    }
                    if discarded {
                        continue;
                    }
                    if !spend_object(&mut spent_objects, max_objects) {
                        stop_at_limit(report, kind, Limit::Objects);
                        break;
                    }
                    to.put(&id, &bytes).await?;
                    report.copied += 1;
                }
                // listado e não entregue: um blob assim pode ser citado por algum manifest, e
                // `blob_gap` o lê na volta dos manifests
                Ok(Fetched::Absent) if kind == ObjectKind::Blob => report.missing.push(id),
                // manifest que sumiu entre o `list` e o `get` (ou que a origem só listou): fica
                // acusado em `missing`, sem reter os outros nem ligar `manifests_withheld`; a
                // próxima rodada só o pega se a ausência for transitória (origem que lista e
                // nunca entrega o acusa em toda rodada)
                Ok(Fetched::Absent) => report.missing.push(id),
                // o hash não bate. O objeto lido gasta o teto de bytes (blob ou manifest) e,
                // só se for blob, o de objetos: estourar encerra a fase e os blobs bons listados
                // depois dele não são copiados (custo aceito; os manifests já ficavam retidos
                // por ele, `blob_gap`)
                Ok(Fetched::Corrupt { read }) => {
                    report.corrupt.push(id);
                    if !spend(&mut spent_bytes, read, max_bytes) {
                        stop_at_limit(report, kind, Limit::Bytes);
                        break;
                    }
                    if kind == ObjectKind::Blob && !spend_object(&mut spent_objects, max_objects) {
                        stop_at_limit(report, kind, Limit::Objects);
                        break;
                    }
                }
                // inalcançável com os backends do repo (disco, S3, `HubStore`: nenhum devolve
                // `Corrupt` de `get`, e `verified_fetch` não o devolve). Um backend de
                // terceiros que o devolva cai aqui como na `main`: acusado, sem gasto
                Err(StoreError::Corrupt) => report.corrupt.push(id),
                // recusa sistêmica da origem não é daquele objeto: para a rodada (P-53 (d))
                Err(e @ StoreError::Unavailable(_)) if refusal_aborts(&e, policy.origin) => {
                    return Err(e);
                }
                // falha ao ler UM objeto da origem não trava o lote; erro do destino aborta
                Err(StoreError::Unavailable(_)) => report.unreadable.push(id),
                Err(e) => return Err(e),
            }
        }
    }
    report.foreign_epochs.sort_by_key(|f| (f.epoch, f.id.hash));
    Ok(())
}

/// Gasta `len` bytes do teto da rodada. `false` (e nada gasto) se não cabem no que sobrou: quem
/// chama encerra a rodada.
fn spend(spent_bytes: &mut u64, len: u64, max_bytes: u64) -> bool {
    let total = spent_bytes.saturating_add(len);
    if total > max_bytes {
        return false;
    }
    *spent_bytes = total;
    true
}

/// Qual dos dois tetos encerrou a rodada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    Bytes,
    Objects,
}

/// Gasta um objeto do teto da rodada. `false` (e nada gasto) se não cabe no que sobrou: quem
/// chama encerra a rodada.
fn spend_object(spent_objects: &mut usize, max_objects: usize) -> bool {
    if *spent_objects >= max_objects {
        return false;
    }
    *spent_objects += 1;
    true
}

/// Registra que a rodada parou por um dos tetos (bytes ou objetos). Um blob que não coube vira
/// `blob_gap` na volta dos manifests; um manifest que não coube deixa os seguintes para a próxima
/// rodada.
fn stop_at_limit(report: &mut ReplicateReport, kind: ObjectKind, limit: Limit) {
    match limit {
        Limit::Bytes => report.byte_limit_reached = true,
        Limit::Objects => report.object_limit_reached = true,
    }
    if kind == ObjectKind::Manifest {
        report.manifests_withheld = true;
    }
}

/// Com os manifests retidos (blob pulado), só lê os que o destino não tem e anota os de outra
/// época. Falha de leitura de um manifest é ignorada: aqui nada é gravado nem acusado.
///
/// Lê no máximo `budget.max_bytes` de manifests (os bytes que a origem entregou contam, inclusive
/// quando o hash não bate; só o erro de leitura não conta). É um orçamento só desta fase, que não
/// desconta o que a fase de gravação já gastou: uma rotação não pode ficar escondida por o teto
/// da gravação ter acabado. O orçamento é conferido **antes** de cada leitura, então com
/// `max_bytes >= 1` o primeiro manifest é lido (com 0, nenhum) e a fase passa do orçamento em no
/// máximo um manifest (até `MAX_MANIFEST_OBJECT_BYTES`). Ao chegar ao orçamento com manifests
/// ainda por ler, liga `byte_limit_reached` e para: a época nova entre os que ficaram sem ler só
/// aparece numa rodada seguinte.
///
/// O teto de objetos (`budget.max_objects`) é outro orçamento próprio: conta cada manifest cuja
/// leitura devolve bytes, **inclusive** forjado, de outra época e malformado com hash válido (o
/// teto de bytes daqui também conta esses); não contam o que os pulos filtram (`have`/`already`,
/// `known`, `judged`, `rejected`), `missing`, `unreadable` nem o hash que não bate (nesse último os bytes
/// lidos contam no teto de bytes, não o objeto).
/// A conferência é **antes** da leitura: ao chegar nele com manifests ainda por ler, liga
/// `object_limit_reached` e para (com `max_objects >= 1` o primeiro é lido; com 0, nenhum); o
/// que não coube nem foi lido. O teto de bytes é conferido antes do de objetos: com os dois
/// estourados, só `byte_limit_reached` liga.
///
/// A lista a ler é a de `ids` sem repetidos, sem o que o destino tem, sem o que o chamador já
/// classificou como de outra época (`known`), sem o que já foi julgado (`budget.judged`) e sem o
/// que já foi rejeitado (`budget.rejected`), **nesta ordem de pulos, e todos antes dos
/// orçamentos**: um já julgado ou rejeitado nunca liga nenhum dos dois.
/// A leitura começa num ponto dessa lista dado por `budget.start` (aleatório em produção) e dá a
/// volta até ele, cada id no máximo uma vez.
///
/// Por que a janela gira: o `judged` só vive no `Engine` que o criou, e o Warden cria um `Engine`
/// por ciclo. Com um blob ruim persistente e manifests próprios que somam mais que o orçamento
/// no começo da lista, uma leitura sempre do começo gastaria o orçamento neles em toda rodada e
/// nunca chegaria à época nova. Começando num ponto aleatório, cada rodada tem alguma chance de
/// chegar a ela. **Não é garantia**: o progresso entre rodadas, e entre `Engine`s novos, é
/// probabilístico. Ordem de grandeza: com `k` manifests cabendo no orçamento (`k >= 1` sempre: o
/// primeiro é lido antes da conferência) e `n` na lista, a chance por rodada de um `Engine` novo
/// alcançar a época nova é cerca de `k / n`; um backend hostil que controla a ordem e o tamanho
/// da lista pode torná-la arbitrariamente pequena. Num `Engine` que dura, o `judged` e o `known`
/// tiram da lista o que já foi lido, então a leitura avança, mas só até os tetos deles
/// (`MAX_SEEN` cada um). Com `with_state`, os de época antiga também saem da lista de um `Engine`
/// novo (`<estado>.seen`, P-55), e os de época maior já anotados no `<estado>.foreign`
/// (reconhecidos ou pendentes) saem pelo `known` (P-56 (2)).
///
/// O `known` do `Engine::pull` só recebe uma época estrangeira se `epoch <= mine`, ou se já foi
/// reconhecida, ou se coube nas 256 pendências (no mesmo `Engine`, ou num novo com `with_state`
/// pelo `<estado>.foreign`, P-56 (2)); fora disso ela é lida de novo, e gasta orçamento,
/// a cada rodada. O que a gravação deste `Engine` pôs em `budget.rejected` sai da lista, até o
/// teto do cache. Malformado e próprio (aceito ou forjado) vão para `budget.judged`. Objeto que
/// falha na leitura não entra em nenhum e não conta bytes; o que falha no hash conta os bytes
/// lidos e não entra em nenhum. Recusa sistêmica da
/// origem (`refusal_aborts`) devolve `Err` e encerra a rodada; os demais erros de leitura seguem
/// pulando o manifest.
async fn classify_foreign<A: BlobStore, K, C>(
    from: &A,
    ids: Vec<ObjectId>,
    have: &HashSet<ObjectId>,
    policy: &SourcePolicy<'_, K, C>,
    budget: &Budget<'_>,
    report: &mut ReplicateReport,
) -> Result<(), StoreError>
where
    K: Fn(&ObjectId) -> bool,
    C: Fn(&[u8]) -> Verdict,
{
    let mut seen = HashSet::new();
    let pending: Vec<ObjectId> = ids
        .into_iter()
        .filter(|id| {
            seen.insert(*id)
                && !have.contains(id)
                && !(policy.known)(id)
                && !budget.judged.lock().unwrap().contains(id)
                // o que a gravação já rejeitou (forjado ou malformado) não é época nova: o id é o
                // hash dos bytes e as chaves deste `Engine` não mudam, então o veredito não muda
                // (P-56 3)
                && budget.rejected.lock().unwrap().get(id).is_none()
        })
        .collect();
    let offset = start_offset(budget.start, pending.len());
    let mut read_bytes: u64 = 0;
    let mut read_objects: usize = 0;
    for id in pending[offset..].iter().chain(&pending[..offset]).copied() {
        if read_bytes >= budget.max_bytes {
            report.byte_limit_reached = true;
            break;
        }
        if read_objects >= budget.max_objects {
            report.object_limit_reached = true;
            break;
        }
        match verified_fetch(from, &id).await {
            Ok(Fetched::Bytes(bytes)) => {
                read_bytes = read_bytes.saturating_add(bytes.len() as u64);
                read_objects = read_objects.saturating_add(1);
                if is_envelope_of(ObjectKind::Manifest, &bytes) {
                    if let Verdict::Foreign(epoch) = (policy.classify)(&bytes) {
                        report.foreign_epochs.push(ForeignEpoch { epoch, id });
                        continue;
                    }
                }
                budget.judged.lock().unwrap().insert(id);
            }
            // bytes que a origem entregou sem o hash do id: gastam o orçamento de leitura (não
            // contam objeto nem entram no cache de julgados: uma leitura futura pode ser válida)
            Ok(Fetched::Corrupt { read }) => {
                read_bytes = read_bytes.saturating_add(read);
            }
            Ok(Fetched::Absent) => {}
            Err(e) if refusal_aborts(&e, policy.origin) => return Err(e),
            Err(_) => {}
        }
    }
    Ok(())
}

/// O índice, em `0..len`, por onde a leitura de `classify_foreign` começa. Falha da fonte de
/// aleatório: 0 (o `pull` não aborta por isso; só perde a rotação nesta rodada).
fn start_offset(start: StartAt, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    match start {
        StartAt::Zero => 0,
        StartAt::Fixed(n) => n % len,
        StartAt::Random => {
            let mut bytes = [0u8; 8];
            match getrandom::fill(&mut bytes) {
                // o desvio do `%` é desprezível aqui: só escolhe por onde começar
                Ok(()) => (u64::from_le_bytes(bytes) % len as u64) as usize,
                Err(_) => 0,
            }
        }
    }
}

/// O objeto começa com um cabeçalho de envelope válido e do tipo esperado.
fn is_envelope_of(kind: ObjectKind, bytes: &[u8]) -> bool {
    matches!(Header::decode(bytes), Ok((header, _)) if header.kind == kind)
}

/// Quantos dos `locations` têm o objeto `id`. Erro de qualquer local aborta.
pub async fn replica_status(
    id: &ObjectId,
    locations: &[Backend],
) -> Result<ReplicaStatus, StoreError> {
    let mut present = 0;
    for location in locations {
        if location.has(id).await? {
            present += 1;
        }
    }
    Ok(ReplicaStatus {
        present,
        total: locations.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{EpochKeys, VaultKey};
    use crate::disk::DiskStore;
    use crate::engine::{Engine, EngineError, MergeOutcome, Roots, Snapshot};
    use crate::envelope::{Alg, Header, NONCE_LEN};
    use crate::server::MAX_BLOB_OBJECT_BYTES;
    use crate::store::Capabilities;
    use crate::testutil::TempDir;
    use crate::FORMAT_VERSION;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    // ---------- ajudantes ----------

    fn disk(tmp: &TempDir, name: &str) -> Backend {
        Backend::Disk(DiskStore::open(tmp.path().join(name)).unwrap())
    }

    /// Objeto com cabeçalho de envelope válido (o corpo é opaco: o `replicate` não decifra).
    fn object(kind: ObjectKind, content: &[u8]) -> (ObjectId, Vec<u8>) {
        let header = Header {
            format_version: FORMAT_VERSION as u16,
            alg: Alg::XChaCha20Poly1305,
            kind,
            key_epoch: 1,
            nonce: [7u8; NONCE_LEN],
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(content);
        (ObjectId::of(kind, &bytes), bytes)
    }

    /// Bytes que não são um envelope, sob o id certo (o hash bate; só o formato é lixo).
    fn junk(kind: ObjectKind, content: &[u8]) -> (ObjectId, Vec<u8>) {
        (ObjectId::of(kind, content), content.to_vec())
    }

    async fn put_all(store: &Backend, objects: &[(ObjectId, Vec<u8>)]) {
        for (id, bytes) in objects {
            store.put(id, bytes).await.unwrap();
        }
    }

    async fn count(store: &Backend, kind: ObjectKind) -> usize {
        store.list(kind).await.unwrap().len()
    }

    /// Backend de teste: registra a ordem dos `put`s e pode falhar de propósito.
    #[derive(Clone)]
    struct Probe {
        inner: Backend,
        puts: Arc<Mutex<Vec<ObjectKind>>>,
        fail_put: Option<ObjectKind>,
        /// Falha o n-ésimo `put` (a partir de 0) que seria feito.
        fail_put_nth: Option<usize>,
        fail_get: Option<ObjectId>,
        fail_list: bool,
        deletes: Arc<Mutex<usize>>,
        /// Ids pedidos em `get`, na ordem (para provar o que o `pull` não baixa de novo).
        gets: Arc<Mutex<Vec<ObjectId>>>,
    }

    impl Probe {
        fn new(inner: Backend) -> Probe {
            Probe {
                inner,
                gets: Arc::new(Mutex::new(Vec::new())),
                puts: Arc::new(Mutex::new(Vec::new())),
                fail_put: None,
                fail_put_nth: None,
                fail_get: None,
                fail_list: false,
                deletes: Arc::new(Mutex::new(0)),
            }
        }
    }

    impl BlobStore for Probe {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            let done = self.puts.lock().unwrap().len();
            if self.fail_put == Some(id.kind) || self.fail_put_nth == Some(done) {
                return Err(StoreError::Unavailable(io::ErrorKind::TimedOut));
            }
            self.puts.lock().unwrap().push(id.kind);
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            self.gets.lock().unwrap().push(*id);
            if self.fail_get == Some(*id) {
                return Err(StoreError::Unavailable(io::ErrorKind::PermissionDenied));
            }
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            if self.fail_list {
                return Err(StoreError::Unavailable(io::ErrorKind::ConnectionRefused));
            }
            self.inner.list(kind).await
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            *self.deletes.lock().unwrap() += 1;
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
    }

    /// Origem de leitura falsa, em ordem fixa, que falha o `get` de um id com o erro dado e
    /// registra cada id pedido (na ordem).
    struct Refuser {
        inner: Backend,
        order: Vec<ObjectId>,
        fail: Option<(ObjectId, StoreError)>,
        /// Total de `get`s atendidos; além dele a origem recusa como um limite de taxa.
        quota: Option<usize>,
        gets: Arc<Mutex<Vec<ObjectId>>>,
    }

    impl Refuser {
        fn new(
            inner: Backend,
            order: Vec<ObjectId>,
            fail: Option<(ObjectId, StoreError)>,
        ) -> Refuser {
            Refuser {
                inner,
                order,
                fail,
                quota: None,
                gets: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn gets(&self) -> Vec<ObjectId> {
            self.gets.lock().unwrap().clone()
        }
    }

    impl BlobStore for Refuser {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            self.gets.lock().unwrap().push(*id);
            if let Some(fail) = self.fail.as_ref().filter(|(failed, _)| failed == id) {
                return Err(fail.1.clone());
            }
            let asked = self.gets.lock().unwrap().len();
            if self.quota.is_some_and(|quota| asked > quota) {
                return Err(StoreError::Unavailable(io::ErrorKind::WouldBlock));
            }
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(self
                .order
                .iter()
                .copied()
                .filter(|id| id.kind == kind)
                .collect())
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
    }

    // ---------- replicate ----------

    #[tokio::test]
    async fn copies_only_what_is_missing_and_a_second_call_copies_nothing() {
        let tmp = TempDir::new();
        let (from, to) = (disk(&tmp, "origem"), disk(&tmp, "destino"));
        let blobs = [
            object(ObjectKind::Blob, b"b1"),
            object(ObjectKind::Blob, b"b2"),
            object(ObjectKind::Blob, b"b3"),
        ];
        let manifests = [
            object(ObjectKind::Manifest, b"m1"),
            object(ObjectKind::Manifest, b"m2"),
        ];
        put_all(&from, &blobs).await;
        put_all(&from, &manifests).await;
        put_all(&to, &blobs[..1]).await; // o destino já tem b1

        let first = replicate(&from, &to).await.unwrap();
        assert_eq!(
            first,
            ReplicateReport {
                copied: 4,
                already: 1,
                corrupt: vec![],
                missing: vec![],
                unreadable: vec![],
                malformed: vec![],
                forged: vec![],
                manifests_withheld: false,
                byte_limit_reached: false,
                object_limit_reached: false,
                foreign_epochs: vec![]
            }
        );
        assert_eq!(count(&to, ObjectKind::Blob).await, 3);
        assert_eq!(count(&to, ObjectKind::Manifest).await, 2);

        let second = replicate(&from, &to).await.unwrap();
        assert_eq!(
            second,
            ReplicateReport {
                copied: 0,
                already: 5,
                corrupt: vec![],
                missing: vec![],
                unreadable: vec![],
                malformed: vec![],
                forged: vec![],
                manifests_withheld: false,
                byte_limit_reached: false,
                object_limit_reached: false,
                foreign_epochs: vec![]
            }
        );
    }

    #[tokio::test]
    async fn never_deletes_and_never_touches_what_only_the_destination_has() {
        let tmp = TempDir::new();
        let (from, to) = (
            Probe::new(disk(&tmp, "origem")),
            Probe::new(disk(&tmp, "destino")),
        );
        let only_there = object(ObjectKind::Manifest, b"so-no-destino");
        let shared = object(ObjectKind::Blob, b"comum");
        to.put(&only_there.0, &only_there.1).await.unwrap();
        from.put(&shared.0, &shared.1).await.unwrap();
        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.copied, 1);
        assert_eq!(to.has(&only_there.0).await, Ok(true));
        assert_eq!(
            (*from.deletes.lock().unwrap(), *to.deletes.lock().unwrap()),
            (0, 0)
        );
    }

    #[tokio::test]
    async fn a_destination_that_drops_in_the_middle_of_the_blobs_keeps_what_was_written_and_a_retry_completes(
    ) {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let blobs: Vec<_> = (0..5u8).map(|i| object(ObjectKind::Blob, &[i])).collect();
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&from, &blobs).await;
        from.put(&manifest.0, &manifest.1).await.unwrap();
        let target = disk(&tmp, "destino");

        let mut flaky = Probe::new(target.clone());
        flaky.fail_put_nth = Some(2); // o terceiro `put` cai
        assert_eq!(
            replicate(&from, &flaky).await,
            Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
        );
        assert_eq!(count(&target, ObjectKind::Blob).await, 2);
        assert_eq!(count(&target, ObjectKind::Manifest).await, 0);

        let retry = replicate(&from, &target).await.unwrap();
        assert_eq!((retry.copied, retry.already), (4, 2));
        assert_eq!(count(&target, ObjectKind::Blob).await, 5);
        assert_eq!(count(&target, ObjectKind::Manifest).await, 1);
    }

    #[tokio::test]
    async fn an_unreadable_blob_is_reported_and_withholds_the_manifests_but_the_rest_is_copied() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let (b1, b2, b3) = (
            object(ObjectKind::Blob, b"1"),
            object(ObjectKind::Blob, b"2"),
            object(ObjectKind::Blob, b"3"),
        );
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(
            &from,
            &[b1.clone(), b2.clone(), b3.clone(), manifest.clone()],
        )
        .await;
        let mut source = Probe::new(from);
        source.fail_get = Some(b2.0);
        let to = disk(&tmp, "destino");

        let report = replicate(&source, &to).await.unwrap();
        assert_eq!(report.unreadable, vec![b2.0]);
        assert!(report.manifests_withheld);
        assert_eq!(report.copied, 2); // o resto do lote não fica refém de um objeto
        assert_eq!(to.has(&b1.0).await, Ok(true));
        assert_eq!(to.has(&b3.0).await, Ok(true));
        assert_eq!(to.has(&b2.0).await, Ok(false));
        assert_eq!(to.has(&manifest.0).await, Ok(false));
    }

    #[tokio::test]
    async fn an_unreadable_manifest_is_reported_but_does_not_stop_the_other_manifests() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let (m1, m2) = (
            object(ObjectKind::Manifest, b"1"),
            object(ObjectKind::Manifest, b"2"),
        );
        put_all(&from, &[m1.clone(), m2.clone()]).await;
        let mut source = Probe::new(from);
        source.fail_get = Some(m1.0);
        let to = disk(&tmp, "destino");

        let report = replicate(&source, &to).await.unwrap();
        assert_eq!(report.unreadable, vec![m1.0]);
        assert!(!report.manifests_withheld);
        assert_eq!(to.has(&m2.0).await, Ok(true));
    }

    /// `WouldBlock` é a recusa sistêmica de taxa (429 depois da repetição de `send_authed`,
    /// P-53 (d)): encerra a rodada em vez de virar `unreadable` e ler o resto.
    #[tokio::test]
    async fn would_block_reading_the_source_aborts_the_round_and_does_not_read_the_rest() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let (b1, b2, b3) = (
            object(ObjectKind::Blob, b"1"),
            object(ObjectKind::Blob, b"2"),
            object(ObjectKind::Blob, b"3"),
        );
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(
            &inner,
            &[b1.clone(), b2.clone(), b3.clone(), manifest.clone()],
        )
        .await;
        let from = Refuser::new(
            inner,
            vec![b1.0, b2.0, b3.0, manifest.0],
            Some((b2.0, StoreError::Unavailable(io::ErrorKind::WouldBlock))),
        );
        let to = disk(&tmp, "destino");

        assert_eq!(
            replicate(&from, &to).await,
            Err(StoreError::Unavailable(io::ErrorKind::WouldBlock))
        );
        // premissa: b1 já foi escrito; b3 e o manifest nunca foram pedidos
        assert_eq!(from.gets(), vec![b1.0, b2.0]);
        assert_eq!(to.has(&b1.0).await, Ok(true));
        assert_eq!(to.has(&b2.0).await, Ok(false));
        assert_eq!(to.has(&b3.0).await, Ok(false));
        assert_eq!(to.has(&manifest.0).await, Ok(false));
    }

    #[tokio::test]
    async fn objects_that_are_not_an_envelope_of_their_kind_are_never_written() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let good_blob = object(ObjectKind::Blob, b"bom");
        let good_manifest = object(ObjectKind::Manifest, b"bom");
        // lixo puro, curto demais, e um blob que se passa por manifest (o hash cobre só os bytes)
        let garbage = junk(ObjectKind::Manifest, b"lixo");
        let short = junk(ObjectKind::Blob, b"ARCA");
        let (_, blob_bytes) = object(ObjectKind::Blob, b"outro");
        let wrong_kind = (ObjectId::of(ObjectKind::Manifest, &blob_bytes), blob_bytes);
        put_all(
            &from,
            &[
                good_blob.clone(),
                good_manifest.clone(),
                garbage.clone(),
                short.clone(),
                wrong_kind.clone(),
            ],
        )
        .await;
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        let mut malformed = report.malformed.clone();
        malformed.sort_by_key(|id| id.to_string());
        let mut expected = vec![garbage.0, short.0, wrong_kind.0];
        expected.sort_by_key(|id| id.to_string());
        assert_eq!(malformed, expected);
        assert_eq!(report.copied, 2);
        // lixo não é blob corrompido: não retém os manifests legítimos
        assert!(!report.manifests_withheld);
        for (id, _) in [&garbage, &short, &wrong_kind] {
            assert_eq!(to.has(id).await, Ok(false));
        }
        assert_eq!(to.has(&good_manifest.0).await, Ok(true));
    }

    #[tokio::test]
    async fn blobs_are_written_before_any_manifest() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        for i in 0..4u8 {
            let (id, bytes) = object(ObjectKind::Blob, &[i]);
            from.put(&id, &bytes).await.unwrap();
            let (id, bytes) = object(ObjectKind::Manifest, &[100 + i]);
            from.put(&id, &bytes).await.unwrap();
        }
        let to = Probe::new(disk(&tmp, "destino"));
        replicate(&from, &to).await.unwrap();
        let order = to.puts.lock().unwrap().clone();
        assert_eq!(order.len(), 8);
        let first_manifest = order
            .iter()
            .position(|k| *k == ObjectKind::Manifest)
            .unwrap();
        assert!(
            order[first_manifest..]
                .iter()
                .all(|k| *k == ObjectKind::Manifest),
            "{order:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_manifest_write_leaves_blobs_only_and_a_retry_finishes_the_job() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let blob = object(ObjectKind::Blob, b"b");
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&from, &[blob.clone(), manifest.clone()]).await;
        let target = disk(&tmp, "destino");

        let mut flaky = Probe::new(target.clone());
        flaky.fail_put = Some(ObjectKind::Manifest);
        assert_eq!(
            replicate(&from, &flaky).await,
            Err(StoreError::Unavailable(io::ErrorKind::TimedOut))
        );
        // o destino nunca tem manifest sem os blobs
        assert_eq!(target.has(&blob.0).await, Ok(true));
        assert_eq!(target.has(&manifest.0).await, Ok(false));

        let retry = replicate(&from, &target).await.unwrap();
        assert_eq!((retry.copied, retry.already), (1, 1));
        assert_eq!(target.has(&manifest.0).await, Ok(true));
    }

    #[tokio::test]
    async fn an_unavailable_source_or_destination_is_an_error_and_writes_nothing() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let blob = object(ObjectKind::Blob, b"b");
        from.put(&blob.0, &blob.1).await.unwrap();
        let target = disk(&tmp, "destino");

        let mut down_source = Probe::new(from.clone());
        down_source.fail_list = true;
        assert!(matches!(
            replicate(&down_source, &target).await,
            Err(StoreError::Unavailable(_))
        ));
        let mut down_target = Probe::new(target.clone());
        down_target.fail_list = true;
        assert!(matches!(
            replicate(&from, &down_target).await,
            Err(StoreError::Unavailable(_))
        ));
        assert_eq!(count(&target, ObjectKind::Blob).await, 0);
    }

    fn corrupt_on_disk(tmp: &TempDir, store: &str, id: &ObjectId) {
        fs::write(tmp.path().join(store).join(id.to_string()), b"adulterado").unwrap();
    }

    #[tokio::test]
    async fn a_corrupt_manifest_is_skipped_and_reported_but_the_rest_is_copied() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let blob = object(ObjectKind::Blob, b"b");
        let good = object(ObjectKind::Manifest, b"bom");
        let bad = object(ObjectKind::Manifest, b"ruim");
        put_all(&from, &[blob.clone(), good.clone(), bad.clone()]).await;
        corrupt_on_disk(&tmp, "origem", &bad.0);
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.corrupt, vec![bad.0]);
        assert_eq!(report.copied, 2);
        assert!(!report.manifests_withheld);
        assert_eq!(to.has(&bad.0).await, Ok(false)); // nunca gravado
        assert_eq!(to.has(&good.0).await, Ok(true));
    }

    #[tokio::test]
    async fn a_corrupt_blob_withholds_every_manifest_so_none_can_cite_a_missing_blob() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let good_blob = object(ObjectKind::Blob, b"bom");
        let bad_blob = object(ObjectKind::Blob, b"ruim");
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(
            &from,
            &[good_blob.clone(), bad_blob.clone(), manifest.clone()],
        )
        .await;
        corrupt_on_disk(&tmp, "origem", &bad_blob.0);
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.corrupt, vec![bad_blob.0]);
        assert!(report.manifests_withheld);
        assert_eq!(to.has(&good_blob.0).await, Ok(true));
        assert_eq!(to.has(&bad_blob.0).await, Ok(false));
        assert_eq!(to.has(&manifest.0).await, Ok(false));
    }

    /// Origem que mente na lista: anuncia blobs que não entrega e repete ids.
    struct Liar {
        inner: Backend,
        ghosts: Vec<ObjectId>,
        repeat: usize,
        gets: Arc<Mutex<usize>>,
    }

    impl BlobStore for Liar {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            *self.gets.lock().unwrap() += 1;
            if self.ghosts.contains(id) {
                return Ok(None);
            }
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            let mut ids = self.inner.list(kind).await?;
            if kind == ObjectKind::Blob {
                ids.extend(self.ghosts.iter().copied());
            }
            let once = ids.clone();
            for _ in 1..self.repeat {
                ids.extend(once.iter().copied());
            }
            Ok(ids)
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
    }

    #[tokio::test]
    async fn a_listed_blob_that_cannot_be_read_withholds_the_manifests() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let manifest = object(ObjectKind::Manifest, b"cita-o-fantasma");
        inner.put(&manifest.0, &manifest.1).await.unwrap();
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");
        let from = Liar {
            inner,
            ghosts: vec![ghost],
            repeat: 1,
            gets: Arc::default(),
        };
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.missing, vec![ghost]);
        assert!(report.manifests_withheld);
        assert_eq!(to.has(&manifest.0).await, Ok(false));
    }

    #[tokio::test]
    async fn ids_repeated_by_the_source_are_read_and_written_once() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let blob = object(ObjectKind::Blob, b"b");
        let bad = object(ObjectKind::Blob, b"ruim");
        put_all(&inner, &[blob.clone(), bad.clone()]).await;
        corrupt_on_disk(&tmp, "origem", &bad.0);
        let gets = Arc::new(Mutex::new(0));
        let from = Liar {
            inner,
            ghosts: vec![],
            repeat: 50,
            gets: gets.clone(),
        };
        let to = Probe::new(disk(&tmp, "destino"));

        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.copied, 1);
        assert_eq!(report.corrupt, vec![bad.0]);
        assert_eq!(*gets.lock().unwrap(), 2); // um por objeto distinto
        assert_eq!(to.puts.lock().unwrap().len(), 1);
    }

    // ---------- teto de bytes por rodada ----------

    /// Bytes do objeto como são gravados: é o que o teto de bytes da rodada conta.
    fn len_of(object: &(ObjectId, Vec<u8>)) -> u64 {
        object.1.len() as u64
    }

    async fn budgeted_with<A: BlobStore, B: BlobStore>(
        from: &A,
        to: &B,
        max_bytes: u64,
        max_objects: usize,
    ) -> ReplicateReport {
        let judged = Mutex::new(Seen::new(16));
        let rejected = Mutex::new(RejectedCache::new(16));
        let budget = Budget {
            max_bytes,
            max_objects,
            rejected: &rejected,
            judged: &judged,
            start: StartAt::Zero,
        };
        replicate_budgeted(
            from,
            to,
            &SourcePolicy {
                known: &|_: &ObjectId| false,
                classify: &|_: &[u8]| Verdict::Accept,
                origin: Origin::Remote,
                classify_foreign: true,
            },
            &budget,
        )
        .await
        .unwrap()
    }

    async fn budgeted<A: BlobStore, B: BlobStore>(
        from: &A,
        to: &B,
        max_bytes: u64,
    ) -> ReplicateReport {
        budgeted_with(from, to, max_bytes, usize::MAX).await
    }

    #[tokio::test]
    async fn the_byte_limit_stops_at_the_first_blob_that_does_not_fit_and_withholds_every_manifest()
    {
        let tmp = TempDir::new();
        // três blobs do mesmo tamanho (`s`) e um manifest menor (`m`): os tamanhos diferem de
        // propósito, para um teto que confunde um com o outro não passar por coincidência
        let blobs: Vec<_> = (0..3u8)
            .map(|i| object(ObjectKind::Blob, &[i; 100]))
            .collect();
        let manifest = object(ObjectKind::Manifest, b"m");
        let (s, m) = (len_of(&blobs[0]), len_of(&manifest));
        assert!(blobs.iter().all(|b| len_of(b) == s) && m < s);

        // (teto, copiados, `byte_limit_reached`, `manifests_withheld`, blobs e manifests no destino)
        let cases = [
            (3 * s + m, (4, false, false, 3, 1)), // cabe tudo, no byte exato
            (3 * s + m - 1, (3, true, true, 3, 0)), // falta 1 byte para o manifest
            (3 * s, (3, true, true, 3, 0)),       // os blobs cabem; o manifest não
            (3 * s - 1, (2, true, true, 2, 0)),   // falta 1 byte para o 3º blob
            (2 * s, (2, true, true, 2, 0)),
            (s - 1, (0, true, true, 0, 0)), // nem o 1º blob cabe
            (0, (0, true, true, 0, 0)),
        ];
        let mut wrong = Vec::new();
        for (n, (limit, expected)) in cases.into_iter().enumerate() {
            let from = disk(&tmp, &format!("origem-{n}"));
            let to = disk(&tmp, &format!("destino-{n}"));
            put_all(&from, &blobs).await;
            from.put(&manifest.0, &manifest.1).await.unwrap();

            let report = budgeted(&from, &to, limit).await;
            let got = (
                report.copied,
                report.byte_limit_reached,
                report.manifests_withheld,
                count(&to, ObjectKind::Blob).await,
                count(&to, ObjectKind::Manifest).await,
            );
            if got != expected {
                wrong.push(format!("teto {limit}: veio {got:?}, esperado {expected:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_second_round_continues_where_the_byte_limit_stopped_and_a_third_copies_nothing() {
        let tmp = TempDir::new();
        let (from, to) = (disk(&tmp, "origem"), disk(&tmp, "destino"));
        let blobs: Vec<_> = (0..4u8)
            .map(|i| object(ObjectKind::Blob, &[i; 100]))
            .collect();
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&from, &blobs).await;
        from.put(&manifest.0, &manifest.1).await.unwrap();
        let s = len_of(&blobs[0]);

        // 2,5 blobs: o teto não é múltiplo do tamanho de um blob
        let first = budgeted(&from, &to, 2 * s + s / 2).await;
        assert_eq!(
            (
                first.copied,
                first.byte_limit_reached,
                first.manifests_withheld
            ),
            (2, true, true)
        );
        assert_eq!(count(&to, ObjectKind::Blob).await, 2);
        assert_eq!(to.has(&manifest.0).await, Ok(false));

        let second = budgeted(&from, &to, u64::MAX).await;
        assert_eq!(
            (
                second.copied,
                second.already,
                second.byte_limit_reached,
                second.manifests_withheld
            ),
            (3, 2, false, false)
        );
        for (id, _) in blobs.iter().chain([&manifest]) {
            assert_eq!(to.has(id).await, Ok(true), "{id}");
        }

        let third = budgeted(&from, &to, u64::MAX).await;
        assert_eq!(
            (third.copied, third.already, third.byte_limit_reached),
            (0, 5, false)
        );
    }

    // ---------- teto de objetos por rodada ----------

    #[tokio::test]
    async fn the_object_limit_stops_at_the_first_blob_that_does_not_fit_and_withholds_every_manifest(
    ) {
        let tmp = TempDir::new();
        let blobs: Vec<_> = (0..3u8)
            .map(|i| object(ObjectKind::Blob, &[i; 100]))
            .collect();
        let manifest = object(ObjectKind::Manifest, b"m");

        // (teto de objetos, copiados, `object_limit_reached`, `manifests_withheld`, blobs, manifests)
        let cases = [
            (4, (4, false, false, 3, 1)), // cabe tudo, no teto exato
            (3, (3, true, true, 3, 0)),   // os blobs cabem; o manifest não
            (2, (2, true, true, 2, 0)),
            (1, (1, true, true, 1, 0)),
            (0, (0, true, true, 0, 0)), // nem o 1º blob cabe
        ];
        let mut wrong = Vec::new();
        for (n, (limit, expected)) in cases.into_iter().enumerate() {
            let from = disk(&tmp, &format!("origem-{n}"));
            let to = disk(&tmp, &format!("destino-{n}"));
            put_all(&from, &blobs).await;
            from.put(&manifest.0, &manifest.1).await.unwrap();

            let report = budgeted_with(&from, &to, u64::MAX, limit).await;
            let got = (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld,
                count(&to, ObjectKind::Blob).await,
                count(&to, ObjectKind::Manifest).await,
            );
            if got != expected || report.byte_limit_reached {
                wrong.push(format!(
                    "teto {limit}: veio {got:?} (byte_limit={}), esperado {expected:?}",
                    report.byte_limit_reached
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_second_round_continues_where_the_object_limit_stopped_and_a_third_copies_nothing() {
        let tmp = TempDir::new();
        let (from, to) = (disk(&tmp, "origem"), disk(&tmp, "destino"));
        let blobs: Vec<_> = (0..4u8)
            .map(|i| object(ObjectKind::Blob, &[i; 100]))
            .collect();
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&from, &blobs).await;
        from.put(&manifest.0, &manifest.1).await.unwrap();

        let first = budgeted_with(&from, &to, u64::MAX, 2).await;
        assert_eq!(
            (
                first.copied,
                first.object_limit_reached,
                first.manifests_withheld,
                first.byte_limit_reached
            ),
            (2, true, true, false)
        );
        assert_eq!(count(&to, ObjectKind::Blob).await, 2);
        assert_eq!(to.has(&manifest.0).await, Ok(false));

        let second = budgeted(&from, &to, u64::MAX).await;
        assert_eq!(
            (
                second.copied,
                second.already,
                second.object_limit_reached,
                second.manifests_withheld
            ),
            (3, 2, false, false)
        );
        for (id, _) in blobs.iter().chain([&manifest]) {
            assert_eq!(to.has(id).await, Ok(true), "{id}");
        }

        let third = budgeted(&from, &to, u64::MAX).await;
        assert_eq!(
            (
                third.copied,
                third.already,
                third.object_limit_reached,
                third.manifests_withheld
            ),
            (0, 5, false, false)
        );
    }

    #[tokio::test]
    async fn an_object_limit_on_the_blobs_withholds_the_manifests_even_if_the_destination_has_them()
    {
        let tmp = TempDir::new();
        let blobs: Vec<_> = (0..2u8)
            .map(|i| object(ObjectKind::Blob, &[i; 100]))
            .collect();
        let manifest = object(ObjectKind::Manifest, b"m");
        let from = disk(&tmp, "origem");
        put_all(&from, &blobs).await;
        from.put(&manifest.0, &manifest.1).await.unwrap();
        let to = disk(&tmp, "destino");
        to.put(&manifest.0, &manifest.1).await.unwrap();

        // a rodada para no 2º blob pelo teto de objetos; o manifest já está no destino, mas a
        // rodada continua incompleta e `manifests_withheld` liga (como no teto de bytes)
        let report = budgeted_with(&from, &to, u64::MAX, 1).await;
        assert_eq!(
            (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (1, true, true)
        );
        // a origem é um `DiskStore` (ordem do `read_dir` não especificada): exatamente um dos
        // dois blobs foi copiado, sem depender de qual
        let copied_blob = to.list(ObjectKind::Blob).await.unwrap();
        assert_eq!(copied_blob.len(), 1, "{copied_blob:?}");
        assert!(
            copied_blob[0] == blobs[0].0 || copied_blob[0] == blobs[1].0,
            "{copied_blob:?}"
        );
    }

    #[tokio::test]
    async fn the_object_limit_counts_a_corrupt_blob_as_one_object() {
        let tmp = TempDir::new();
        let bad_blob = object(ObjectKind::Blob, b"blob-ruim");
        let good_blob = object(ObjectKind::Blob, b"blob-bom");
        let inner = disk(&tmp, "origem");
        put_all(&inner, &[bad_blob.clone(), good_blob.clone()]).await;
        corrupt_on_disk(&tmp, "origem", &bad_blob.0);
        let from = Ordered {
            inner,
            order: vec![bad_blob.0, good_blob.0],
        };

        // teto 1: o blob ruim gasta o único objeto da rodada e o blob bom (listado depois)
        // não é copiado
        let to = disk(&tmp, "destino");
        let report = budgeted_with(&from, &to, u64::MAX, 1).await;
        assert_eq!(report.corrupt, vec![bad_blob.0]);
        assert_eq!(
            (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (0, true, true)
        );
        assert_eq!(to.has(&good_blob.0).await, Ok(false));

        // controle com teto 2: o blob ruim conta uma vez só e o blob bom cabe
        let roomy = disk(&tmp, "destino-folgado");
        let report = budgeted_with(&from, &roomy, u64::MAX, 2).await;
        assert_eq!(
            (
                report.copied,
                report.corrupt,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (1, vec![bad_blob.0], false, true) // `manifests_withheld` por causa do blob ruim
        );
        assert_eq!(roomy.has(&good_blob.0).await, Ok(true));
    }

    #[tokio::test]
    async fn the_object_limit_does_not_count_a_corrupt_manifest() {
        let tmp = TempDir::new();
        let good_blob = object(ObjectKind::Blob, b"blob-bom");
        let bad_manifest = object(ObjectKind::Manifest, b"manifest-ruim");
        let good_manifest = object(ObjectKind::Manifest, b"manifest-bom");
        let inner = disk(&tmp, "origem");
        put_all(
            &inner,
            &[
                good_blob.clone(),
                bad_manifest.clone(),
                good_manifest.clone(),
            ],
        )
        .await;
        corrupt_on_disk(&tmp, "origem", &bad_manifest.0);
        let from = Ordered {
            inner,
            // o manifest ruim vem antes do bom
            order: vec![good_blob.0, bad_manifest.0, good_manifest.0],
        };

        // teto 2: o blob bom gasta um, o manifest ruim não gasta objeto (os bytes lidos dele
        // gastam o teto de bytes, que aqui é u64::MAX) e o manifest bom gasta o outro
        let to = disk(&tmp, "destino");
        let report = budgeted_with(&from, &to, u64::MAX, 2).await;
        assert_eq!(report.corrupt, vec![bad_manifest.0]);
        assert_eq!(
            (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (2, false, false)
        );
        assert_eq!(to.has(&good_manifest.0).await, Ok(true));
    }

    #[tokio::test]
    async fn the_object_limit_does_not_spend_on_already_present_or_malformed_objects() {
        let tmp = TempDir::new();
        let already_blob = object(ObjectKind::Blob, b"ja-tem");
        let junk_blob = junk(ObjectKind::Blob, b"sem-envelope");
        let good_blob = object(ObjectKind::Blob, b"bom");
        let good_manifest = object(ObjectKind::Manifest, b"manifest-bom");
        let inner = disk(&tmp, "origem");
        put_all(
            &inner,
            &[already_blob.clone(), junk_blob.clone(), good_blob.clone()],
        )
        .await;
        inner.put(&good_manifest.0, &good_manifest.1).await.unwrap();
        let from = Ordered {
            inner,
            order: vec![already_blob.0, junk_blob.0, good_blob.0, good_manifest.0],
        };
        let to = disk(&tmp, "destino");
        to.put(&already_blob.0, &already_blob.1).await.unwrap();

        // teto 2: o já-presente e o malformado passam sem gastar; só o blob bom e o manifest
        // bom contam, então a rodada completa
        let report = budgeted_with(&from, &to, u64::MAX, 2).await;
        assert_eq!(report.malformed, vec![junk_blob.0]);
        assert_eq!(
            (
                report.copied,
                report.already,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (2, 1, false, false)
        );
        assert_eq!(to.has(&good_blob.0).await, Ok(true));
        assert_eq!(to.has(&good_manifest.0).await, Ok(true));
    }

    #[tokio::test]
    async fn the_object_limit_does_not_spend_on_missing_or_unreadable_blobs() {
        let tmp = TempDir::new();
        let good_blob = object(ObjectKind::Blob, b"bom");
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");

        // missing: o blob listado e não entregue passa sem gastar; o bom (listado depois) é
        // copiado com o teto 1
        let inner = disk(&tmp, "origem");
        inner.put(&good_blob.0, &good_blob.1).await.unwrap();
        let from = Ordered {
            inner,
            order: vec![ghost, good_blob.0],
        };
        let to = disk(&tmp, "destino-missing");
        let report = budgeted_with(&from, &to, u64::MAX, 1).await;
        assert_eq!(report.missing, vec![ghost]);
        assert_eq!(
            (report.copied, report.object_limit_reached),
            (1, false),
            "{report:?}"
        );
        assert_eq!(to.has(&good_blob.0).await, Ok(true));

        // unreadable: o erro de leitura de um objeto não é sistêmico (Origin::Remote só aborta
        // em WouldBlock e PermissionDenied) e não gasta; o bom é copiado com o teto 1
        let unreadable = ObjectId::of(ObjectKind::Blob, b"ilegivel");
        let origin = disk(&tmp, "origem-unreadable");
        origin.put(&good_blob.0, &good_blob.1).await.unwrap();
        let from = Refuser::new(
            origin,
            vec![unreadable, good_blob.0],
            Some((unreadable, StoreError::Unavailable(io::ErrorKind::Other))),
        );
        let to = disk(&tmp, "destino-unreadable");
        let report = budgeted_with(&from, &to, u64::MAX, 1).await;
        assert_eq!(report.unreadable, vec![unreadable]);
        assert_eq!(
            (report.copied, report.object_limit_reached),
            (1, false),
            "{report:?}"
        );
        assert_eq!(to.has(&good_blob.0).await, Ok(true));
    }

    #[tokio::test]
    async fn the_byte_limit_wins_when_both_limits_block_the_same_object_in_the_write_phase() {
        let tmp = TempDir::new();
        let blob = object(ObjectKind::Blob, &[1u8; 10]);
        let manifest = object(ObjectKind::Manifest, &[2u8; 20]);
        let (blob_len, manifest_len) = (len_of(&blob), len_of(&manifest));
        assert!(manifest_len > blob_len + 1, "{blob_len} {manifest_len}");
        let from = disk(&tmp, "origem");
        put_all(&from, &[blob.clone(), manifest.clone()]).await;

        // blob: os dois tetos impedem o único blob; o de bytes é conferido primeiro (origem só
        // com o blob, para a classificação de manifests não ter nada por ler)
        let only_blob = disk(&tmp, "origem-so-blob");
        only_blob.put(&blob.0, &blob.1).await.unwrap();
        let to = disk(&tmp, "destino-blob");
        let report = budgeted_with(&only_blob, &to, blob_len - 1, 0).await;
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (0, true, false, true)
        );
        let to = disk(&tmp, "destino-blob-objetos");
        let report = budgeted_with(&only_blob, &to, u64::MAX, 0).await;
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (0, false, true, true)
        );

        // manifest: o blob cabe (gasta bytes e um objeto); o manifest estoura os dois
        let to = disk(&tmp, "destino-manifest");
        let report = budgeted_with(&from, &to, blob_len, 1).await;
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (1, true, false, true)
        );
        let to = disk(&tmp, "destino-manifest-objetos");
        let report = budgeted_with(&from, &to, u64::MAX, 1).await;
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (1, false, true, true)
        );

        // blob corrompido: os dois tetos estouram no mesmo objeto lido
        let bad = object(ObjectKind::Blob, &[3u8; 10]);
        let inner = disk(&tmp, "origem-corrompido");
        inner.put(&bad.0, &bad.1).await.unwrap();
        corrupt_on_disk(&tmp, "origem-corrompido", &bad.0);
        let from = Ordered {
            inner,
            order: vec![bad.0],
        };
        let to = disk(&tmp, "destino-corrompido");
        let report = budgeted_with(&from, &to, 0, 0).await;
        assert_eq!(report.corrupt, vec![bad.0]);
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached
            ),
            (0, true, false)
        );
        let to = disk(&tmp, "destino-corrompido-objetos");
        let report = budgeted_with(&from, &to, u64::MAX, 0).await;
        assert_eq!(report.corrupt, vec![bad.0]);
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.object_limit_reached
            ),
            (0, false, true)
        );
    }

    // ---------- o teto de bytes também paga o objeto lido e descartado (P-45) ----------

    #[tokio::test]
    async fn malformed_blobs_spend_the_round_byte_limit_and_end_the_round() {
        let tmp = TempDir::new();
        // quatro blobs malformados de 40 bytes (hash certo, sem envelope); teto para dois e meio
        let bads: Vec<_> = (1..=4u8)
            .map(|n| junk(ObjectKind::Blob, &[n; 40]))
            .collect();
        let from = disk(&tmp, "origem");
        put_all(&from, &bads).await;
        let order: Vec<ObjectId> = bads.iter().map(|(id, _)| *id).collect();
        let source = Refuser::new(from, order.clone(), None);
        let to = disk(&tmp, "destino");

        let report = budgeted_with(&source, &to, 100, usize::MAX).await;

        // lê 3 (40 + 40 + 40 passa de 100 no 3º, que é reportado); o 4º nem é lido
        let read = order[..3].to_vec();
        assert_eq!(source.gets(), read, "{report:?}");
        assert_eq!(report.malformed, read, "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
        assert!(!report.object_limit_reached, "{report:?}");
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(count(&to, ObjectKind::Blob).await, 0);
    }

    #[tokio::test]
    async fn malformed_objects_that_fit_exactly_do_not_flag_and_one_byte_over_does() {
        let tmp = TempDir::new();
        // 50 + 50 = 100, exatamente o teto: lê os dois e não liga nada
        let exact: Vec<_> = (1..=2u8)
            .map(|n| junk(ObjectKind::Blob, &[n; 50]))
            .collect();
        let from = disk(&tmp, "origem-exato");
        put_all(&from, &exact).await;
        let order: Vec<ObjectId> = exact.iter().map(|(id, _)| *id).collect();
        let source = Refuser::new(from, order.clone(), None);
        let to = disk(&tmp, "destino-exato");
        let report = budgeted_with(&source, &to, 100, usize::MAX).await;
        assert_eq!(source.gets(), order, "{report:?}");
        assert_eq!(report.malformed, order, "{report:?}");
        assert!(
            !report.byte_limit_reached && !report.manifests_withheld,
            "{report:?}"
        );

        // mais um malformado de 1 byte: o terceiro passa do teto e encerra a rodada
        let one_more = junk(ObjectKind::Blob, &[0xFF]);
        let mut all = exact.clone();
        all.push(one_more);
        let from = disk(&tmp, "origem-excedeu");
        put_all(&from, &all).await;
        let order: Vec<ObjectId> = all.iter().map(|(id, _)| *id).collect();
        let source = Refuser::new(from, order.clone(), None);
        let to = disk(&tmp, "destino-excedeu");
        let report = budgeted_with(&source, &to, 100, usize::MAX).await;
        assert_eq!(source.gets(), order, "{report:?}");
        assert_eq!(report.malformed, order, "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn forged_manifests_spend_the_round_byte_limit_and_end_the_round() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // três forjados do mesmo tamanho; o teto cabe dois
        let forged: Vec<_> = (1..=3u8)
            .map(|n| object(ObjectKind::Manifest, &[n; 60]))
            .collect();
        put_all(&remote, &forged).await;
        let per = len_of(&forged[0]);
        assert!(forged.iter().all(|o| len_of(o) == per));
        let mut order: Vec<ObjectId> = forged.iter().map(|(id, _)| *id).collect();
        order.push(base);
        let source = Refuser::new(remote, order.clone(), None);

        let report = b
            .engine
            .with_pull_limit(2 * per)
            .pull(&source)
            .await
            .unwrap();

        // lê os 3 forjados (2 per cabem; o 3º passa) e não chega ao manifest legítimo
        assert_eq!(source.gets(), order[..3].to_vec(), "{report:?}");
        assert_eq!(report.forged, order[..3].to_vec(), "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(b.local.has(&base).await, Ok(false));
    }

    #[tokio::test]
    async fn foreign_manifests_spend_the_round_byte_limit_and_end_the_round() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let foreign = [
            header_of_epoch(2, b"a"),
            header_of_epoch(2, b"b"),
            header_of_epoch(2, b"c"),
        ];
        put_all(&remote, &foreign).await;
        let per = len_of(&foreign[0]);
        assert!(foreign.iter().all(|o| len_of(o) == per));
        let mut order: Vec<ObjectId> = foreign.iter().map(|(id, _)| *id).collect();
        order.push(base);
        let source = Refuser::new(remote, order.clone(), None);

        let report = b
            .engine
            .with_pull_limit(2 * per)
            .pull(&source)
            .await
            .unwrap();

        assert_eq!(source.gets(), order[..3].to_vec(), "{report:?}");
        let mut expected: Vec<ForeignEpoch> = foreign.iter().map(|o| at(2, o)).collect();
        expected.sort_by_key(|f| (f.epoch, f.id.hash));
        assert_eq!(report.foreign_epochs, expected, "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(b.local.has(&base).await, Ok(false));
    }

    #[tokio::test]
    async fn corrupt_manifests_spend_the_round_byte_limit_and_end_the_round() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let good = object(ObjectKind::Manifest, b"bom");
        let bads: Vec<_> = (1..=3u8)
            .map(|n| object(ObjectKind::Manifest, &[n; 60]))
            .collect();
        let mut all = bads.clone();
        all.push(good.clone());
        put_all(&from, &all).await;
        for (id, _) in &bads {
            corrupt_on_disk(&tmp, "origem", id);
        }
        // `corrupt_on_disk` grava o texto adulterado: o tamanho lido vem da fonte
        let read = std::fs::metadata(tmp.path().join("origem").join(bads[0].0.to_string()))
            .unwrap()
            .len();
        let mut order: Vec<ObjectId> = bads.iter().map(|(id, _)| *id).collect();
        order.push(good.0);
        let source = Refuser::new(from, order.clone(), None);
        let to = disk(&tmp, "destino");

        let report = budgeted_with(&source, &to, 2 * read, usize::MAX).await;

        // dois adulterados cabem no teto; o 3º passa e o manifest legítimo depois nem é lido
        assert_eq!(source.gets(), order[..3].to_vec(), "{report:?}");
        assert_eq!(report.corrupt.len(), 3, "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(count(&to, ObjectKind::Manifest).await, 0);
    }

    #[tokio::test]
    async fn classify_foreign_counts_corrupt_manifest_reads_in_the_read_budget() {
        let tmp = TempDir::new();
        // blob fantasma (ausente, não gasta) segura os manifests; na classificação, os manifests
        // servidos com o hash errado também gastam os bytes que a origem entregou
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");
        // caso 1: 3 adulterados de 60 bytes, teto 100 -> lê 2 e para antes do 3º
        let bads: Vec<_> = (1..=3u8)
            .map(|n| object(ObjectKind::Manifest, &[n; 60]))
            .collect();
        let remote = disk(&tmp, "remoto-3");
        put_all(&remote, &bads).await;
        for (n, (id, _)) in bads.iter().enumerate() {
            fs::write(
                tmp.path().join("remoto-3").join(id.to_string()),
                vec![0xA0 + n as u8; 60],
            )
            .unwrap();
        }
        let mut order = vec![ghost];
        order.extend(bads.iter().map(|(id, _)| *id));
        let source = Refuser::new(remote, order, None);
        let to = disk(&tmp, "destino-3");
        let report = budgeted_with(&source, &to, 100, usize::MAX).await;
        assert_eq!(
            source.gets(),
            vec![ghost, bads[0].0, bads[1].0],
            "{report:?}"
        );
        assert_eq!(report.missing, vec![ghost], "{report:?}");
        assert!(report.manifests_withheld, "{report:?}");
        assert!(report.byte_limit_reached, "{report:?}");
        assert_eq!(report.copied, 0, "{report:?}");

        // controle: 2 adulterados de 60 bytes e teto 120: lê os dois, nada sobra, sem flag
        let bads: Vec<_> = (1..=2u8)
            .map(|n| object(ObjectKind::Manifest, &[n; 60]))
            .collect();
        let remote = disk(&tmp, "remoto-2");
        put_all(&remote, &bads).await;
        for (n, (id, _)) in bads.iter().enumerate() {
            fs::write(
                tmp.path().join("remoto-2").join(id.to_string()),
                vec![0xA0 + n as u8; 60],
            )
            .unwrap();
        }
        let mut order = vec![ghost];
        order.extend(bads.iter().map(|(id, _)| *id));
        let source = Refuser::new(remote, order.clone(), None);
        let to = disk(&tmp, "destino-2");
        let report = budgeted_with(&source, &to, 120, usize::MAX).await;
        assert_eq!(source.gets(), order, "{report:?}");
        assert!(
            !report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn unreadable_and_missing_objects_do_not_spend_the_round_byte_limit() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");
        let bad = object(ObjectKind::Blob, b"ilegivel");
        let good = object(ObjectKind::Blob, &[7u8; 60]);
        put_all(&from, &[bad.clone(), good.clone()]).await;
        let source = Refuser::new(
            from,
            vec![ghost, bad.0, good.0],
            Some((bad.0, StoreError::Unavailable(io::ErrorKind::TimedOut))),
        );
        let to = disk(&tmp, "destino");

        let report = budgeted_with(&source, &to, len_of(&good), usize::MAX).await;

        assert_eq!(source.gets(), vec![ghost, bad.0, good.0], "{report:?}");
        assert_eq!(report.missing, vec![ghost], "{report:?}");
        assert_eq!(report.unreadable, vec![bad.0], "{report:?}");
        assert_eq!(report.copied, 1, "{report:?}");
        assert!(!report.byte_limit_reached, "{report:?}");
        assert!(report.manifests_withheld, "{report:?}");
        assert_eq!(to.has(&good.0).await, Ok(true));
    }

    #[tokio::test]
    async fn malformed_manifests_spend_the_round_byte_limit_and_withhold_the_rest() {
        let tmp = TempDir::new();
        // três manifests sem envelope de 60 bytes; o teto cabe um e o segundo já passa
        let bads: Vec<_> = (1..=3u8)
            .map(|n| junk(ObjectKind::Manifest, &[n; 60]))
            .collect();
        let from = disk(&tmp, "origem");
        put_all(&from, &bads).await;
        let order: Vec<ObjectId> = bads.iter().map(|(id, _)| *id).collect();
        let source = Refuser::new(from, order.clone(), None);
        let to = disk(&tmp, "destino");

        let report = budgeted_with(&source, &to, 100, usize::MAX).await;

        assert_eq!(source.gets(), order[..2].to_vec(), "{report:?}");
        assert_eq!(report.malformed, order[..2].to_vec(), "{report:?}");
        assert!(
            report.byte_limit_reached && report.manifests_withheld,
            "{report:?}"
        );
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(count(&to, ObjectKind::Manifest).await, 0);
    }

    /// `Err(StoreError::Corrupt)` devolvido direto pelo `get` de um backend de terceiros é
    /// acusado sem gastar bytes nem encerrar a rodada (os backends do repo não o produzem).
    #[tokio::test]
    async fn a_third_party_corrupt_error_is_reported_without_spending_the_limit() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let bad = object(ObjectKind::Blob, b"ilegivel");
        let good = object(ObjectKind::Blob, &[7u8; 60]);
        put_all(&from, &[bad.clone(), good.clone()]).await;
        let source = Refuser::new(
            from,
            vec![bad.0, good.0],
            Some((bad.0, StoreError::Corrupt)),
        );
        let to = disk(&tmp, "destino");

        let report = budgeted_with(&source, &to, len_of(&good), usize::MAX).await;

        assert_eq!(source.gets(), vec![bad.0, good.0], "{report:?}");
        assert_eq!(report.corrupt, vec![bad.0], "{report:?}");
        assert_eq!(report.copied, 1, "{report:?}");
        assert!(!report.byte_limit_reached, "{report:?}");
        assert!(report.manifests_withheld, "{report:?}");
        assert_eq!(to.has(&good.0).await, Ok(true));
    }

    /// `replicate_limited` (o caminho do `Engine::push`) paga o objeto local malformado no teto
    /// de bytes, como o `pull`.
    #[tokio::test]
    async fn push_spends_the_round_byte_limit_on_malformed_objects() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let junk_blob = junk(ObjectKind::Blob, &[3u8; 60]);
        // 36 bytes de cabeçalho + 14 de corpo = 50 bytes
        let good = object(ObjectKind::Blob, &[4u8; 14]);
        put_all(&from, &[junk_blob.clone(), good.clone()]).await;
        let source = Ordered {
            inner: from,
            order: vec![junk_blob.0, good.0],
        };
        let to = disk(&tmp, "destino");

        let report = replicate_limited(&source, &to, 100).await.unwrap();

        // 60 do lixo cabe; o bom de 50 levaria a 110 e encerra a rodada antes de gravar
        assert_eq!(report.malformed, vec![junk_blob.0], "{report:?}");
        assert!(report.byte_limit_reached, "{report:?}");
        assert_eq!(report.copied, 0, "{report:?}");
        assert_eq!(count(&to, ObjectKind::Blob).await, 0);
    }

    #[tokio::test]
    async fn classify_foreign_corrupt_manifests_do_not_count_the_object_budget() {
        let tmp = TempDir::new();
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");
        let corrupt: Vec<_> = (1..=2u8)
            .map(|n| object(ObjectKind::Manifest, &[n; 60]))
            .collect();
        let remote = disk(&tmp, "remoto");
        put_all(&remote, &corrupt).await;
        for (n, (id, _)) in corrupt.iter().enumerate() {
            fs::write(
                tmp.path().join("remoto").join(id.to_string()),
                vec![0xA0 + n as u8; 60],
            )
            .unwrap();
        }
        let mut order = vec![ghost];
        order.extend(corrupt.iter().map(|(id, _)| *id));
        let source = Refuser::new(remote, order.clone(), None);
        let to = disk(&tmp, "destino");

        // orçamento de objetos 1: os dois corruptos são lidos e nenhum conta objeto
        let report = budgeted_with(&source, &to, u64::MAX, 1).await;

        assert_eq!(source.gets(), order, "{report:?}");
        assert_eq!(report.missing, vec![ghost], "{report:?}");
        assert!(report.manifests_withheld, "{report:?}");
        assert!(
            !report.object_limit_reached && !report.byte_limit_reached,
            "{report:?}"
        );
    }

    /// O manifest de outra época cujo hash não bate na classificação não entra no `judged`: quando
    /// o hub o corrige, a rodada seguinte no mesmo `Engine` o classifica.
    #[tokio::test]
    async fn a_corrupt_manifest_in_the_classification_is_read_again_when_the_hub_fixes_it() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b = Device::new(&tmp, "b", false);
        let bad_blob = object(ObjectKind::Blob, b"ruim");
        let foreign = header_of_epoch(2, b"rotacao");
        put_all(&remote, &[bad_blob.clone(), foreign.clone()]).await;
        corrupt_on_disk(&tmp, "remoto", &bad_blob.0);
        corrupt_on_disk(&tmp, "remoto", &foreign.0);

        // 1ª rodada: o blob continua ruim, e o manifest de época 2 é servido com o hash errado
        let first = b.engine.pull(&remote).await.unwrap();
        assert_eq!(first.corrupt, vec![bad_blob.0], "{first:?}");
        assert!(first.manifests_withheld, "{first:?}");
        assert!(first.foreign_epochs.is_empty(), "{first:?}");
        assert_eq!(first.copied, 0, "{first:?}");

        // o hub conserta os bytes do manifest (o blob ruim continua ruim)
        remote.put(&foreign.0, &foreign.1).await.unwrap();
        let second = b.engine.pull(&remote).await.unwrap();
        assert_eq!(second.corrupt, vec![bad_blob.0], "{second:?}");
        assert_eq!(second.foreign_epochs, vec![at(2, &foreign)], "{second:?}");
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &foreign)]));
    }

    /// Origem cuja `list` devolve uma ordem fixa: a do disco (`read_dir`) não é especificada.
    struct Ordered {
        inner: Backend,
        order: Vec<ObjectId>,
    }

    impl BlobStore for Ordered {
        async fn put(&self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner.put(id, bytes).await
        }
        async fn get(&self, id: &ObjectId) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get(id).await
        }
        async fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
            self.inner.has(id).await
        }
        async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectId>, StoreError> {
            Ok(self
                .order
                .iter()
                .copied()
                .filter(|id| id.kind == kind)
                .collect())
        }
        async fn delete(&self, id: &ObjectId) -> Result<(), StoreError> {
            self.inner.delete(id).await
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
    }

    #[tokio::test]
    async fn a_smaller_blob_listed_after_one_that_does_not_fit_is_not_copied_in_its_place() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let big = object(ObjectKind::Blob, &[1u8; 200]);
        let small = object(ObjectKind::Blob, &[2u8; 10]);
        put_all(&inner, &[big.clone(), small.clone()]).await;
        let from = Ordered {
            inner,
            order: vec![big.0, small.0], // o grande vem primeiro
        };
        // com espaço para os dois, os dois são copiados: o efeito existe
        let roomy = disk(&tmp, "destino-folgado");
        assert_eq!(budgeted(&from, &roomy, u64::MAX).await.copied, 2);

        // o teto cabe o pequeno e não cabe o grande
        let limit = len_of(&small) + 1;
        assert!(limit < len_of(&big));
        let to = disk(&tmp, "destino");
        let report = budgeted(&from, &to, limit).await;
        assert_eq!((report.copied, report.byte_limit_reached), (0, true));
        assert_eq!(to.has(&small.0).await, Ok(false));
        assert_eq!(to.has(&big.0).await, Ok(false));
    }

    /// Um manifest que a origem lista e não entrega, sem nenhum blob faltando: o blob listado é
    /// copiado (o efeito existe) e o relatório ainda acusa o id do manifest em `missing`, para o
    /// consumidor não marcar "replicado" só pela flag `manifests_withheld`.
    #[tokio::test]
    async fn a_listed_manifest_that_is_not_delivered_is_reported_missing_even_with_no_blob_gap() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let blob = object(ObjectKind::Blob, b"bom");
        inner.put(&blob.0, &blob.1).await.unwrap();
        let ghost = ObjectId::of(ObjectKind::Manifest, b"manifest-fantasma");
        let from = Ordered {
            inner,
            order: vec![blob.0, ghost],
        };
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        // premissas: o blob foi copiado, nada de blob ficou para trás e o fantasma não foi gravado
        assert_eq!(report.copied, 1);
        assert_eq!(to.has(&blob.0).await, Ok(true));
        assert_eq!(to.has(&ghost).await, Ok(false));
        assert!(report.corrupt.is_empty() && report.unreadable.is_empty());
        assert!(report.malformed.is_empty() && report.forged.is_empty());
        // o manifest ausente é acusado, e só ele (um blob não é o que falta)
        assert_eq!(report.missing, vec![ghost]);
        // decisão: o manifest ausente não liga `manifests_withheld` (a rodada seguinte o pega)
        assert!(!report.manifests_withheld);
    }

    /// O manifest ausente não para o laço: o outro manifest listado é copiado, venha ele antes ou
    /// depois do ausente, e só o ausente é acusado.
    #[tokio::test]
    async fn an_absent_manifest_among_two_listed_does_not_stop_the_other_from_being_copied() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let present = object(ObjectKind::Manifest, b"presente");
        inner.put(&present.0, &present.1).await.unwrap();
        let ghost = ObjectId::of(ObjectKind::Manifest, b"manifest-fantasma");
        let last = Ordered {
            inner: inner.clone(),
            order: vec![present.0, ghost],
        };
        let first = Ordered {
            inner,
            order: vec![ghost, present.0],
        };

        let to_last = disk(&tmp, "destino-ausente-por-ultimo");
        let report = replicate(&last, &to_last).await.unwrap();
        assert_eq!(report.copied, 1);
        assert_eq!(to_last.has(&present.0).await, Ok(true));
        assert_eq!(to_last.has(&ghost).await, Ok(false));
        assert_eq!(report.missing, vec![ghost]);
        assert!(!report.manifests_withheld);

        let to_first = disk(&tmp, "destino-ausente-primeiro");
        let report = replicate(&first, &to_first).await.unwrap();
        assert_eq!(report.copied, 1);
        assert_eq!(to_first.has(&present.0).await, Ok(true));
        assert_eq!(to_first.has(&ghost).await, Ok(false));
        assert_eq!(report.missing, vec![ghost]);
        assert!(!report.manifests_withheld);
    }

    /// Caracterização: a origem não é confiável, então o id ausente repetido na lista é acusado
    /// uma vez só (a deduplicação por `seen` vale também para o ramo `Absent`).
    #[tokio::test]
    async fn an_absent_manifest_repeated_in_the_list_is_reported_once() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let present = object(ObjectKind::Manifest, b"presente");
        inner.put(&present.0, &present.1).await.unwrap();
        let ghost = ObjectId::of(ObjectKind::Manifest, b"manifest-fantasma");
        let from = Ordered {
            inner,
            order: vec![ghost, present.0, ghost, ghost],
        };
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        // premissa: o outro manifest foi copiado, então a rodada de manifests rodou
        assert_eq!(report.copied, 1);
        assert_eq!(to.has(&present.0).await, Ok(true));
        assert_eq!(report.missing, vec![ghost]);
        assert!(!report.manifests_withheld);
    }

    /// Caracterização: com um blob listado e não entregue (`blob_gap`), os manifests não são
    /// gravados e vão para `classify_foreign`, que ignora `Absent` sem acusar. Só o blob fica em
    /// `missing`, e `manifests_withheld` já está ligado.
    #[tokio::test]
    async fn an_absent_manifest_next_to_an_absent_blob_is_not_reported_but_the_round_is_withheld() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "origem");
        let present = object(ObjectKind::Manifest, b"presente");
        inner.put(&present.0, &present.1).await.unwrap();
        let blob_ghost = ObjectId::of(ObjectKind::Blob, b"blob-fantasma");
        let manifest_ghost = ObjectId::of(ObjectKind::Manifest, b"manifest-fantasma");
        let from = Ordered {
            inner,
            order: vec![blob_ghost, present.0, manifest_ghost],
        };
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        // premissa: o blob ausente reteve os manifests, inclusive o que a origem entrega
        assert_eq!(report.copied, 0);
        assert_eq!(to.has(&present.0).await, Ok(false));
        assert!(report.manifests_withheld);
        // o manifest ausente não é acusado nesta rodada: só o blob
        assert_eq!(report.missing, vec![blob_ghost]);
    }

    #[tokio::test]
    async fn a_blob_over_the_disk_cap_is_unreadable_not_corrupt_and_withholds_the_manifests() {
        let tmp = TempDir::new();
        let from = disk(&tmp, "origem");
        let good = object(ObjectKind::Blob, b"bom");
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&from, &[good.clone(), manifest.clone()]).await;
        // o arquivo existe e é um byte maior que o teto do blob; o conteúdo (zeros, esparso)
        // não importa: o disco não pode nem lê-lo
        let huge = ObjectId::of(ObjectKind::Blob, b"gigante");
        let file = fs::File::create(tmp.path().join("origem").join(huge.to_string())).unwrap();
        file.set_len(MAX_BLOB_OBJECT_BYTES + 1).unwrap();
        assert_eq!(from.has(&huge).await, Ok(true));
        let to = disk(&tmp, "destino");

        let report = replicate(&from, &to).await.unwrap();
        assert_eq!(report.unreadable, vec![huge]);
        assert!(report.corrupt.is_empty() && report.missing.is_empty());
        assert!(report.manifests_withheld);
        assert_eq!(report.copied, 1);
        assert_eq!(to.has(&good.0).await, Ok(true));
        assert_eq!(to.has(&manifest.0).await, Ok(false));
    }

    // ---------- replica_status ----------

    #[tokio::test]
    async fn status_warns_below_two_locations_and_stops_at_two() {
        let tmp = TempDir::new();
        let (a, b, c) = (disk(&tmp, "a"), disk(&tmp, "b"), disk(&tmp, "c"));
        let m = object(ObjectKind::Manifest, b"ponta");
        a.put(&m.0, &m.1).await.unwrap();
        let all = [a.clone(), b.clone(), c.clone()];

        let one = replica_status(&m.0, &all).await.unwrap();
        assert_eq!(
            one,
            ReplicaStatus {
                present: 1,
                total: 3
            }
        );
        assert!(one.warn());

        b.put(&m.0, &m.1).await.unwrap();
        let two = replica_status(&m.0, &all).await.unwrap();
        assert_eq!(
            two,
            ReplicaStatus {
                present: 2,
                total: 3
            }
        );
        assert!(!two.warn());

        let none = replica_status(&m.0, &[c]).await.unwrap();
        assert_eq!(
            none,
            ReplicaStatus {
                present: 0,
                total: 1
            }
        );
        assert!(none.warn());
    }

    // ---------- ponta a ponta: dois dispositivos e um remoto ----------

    fn keys() -> EpochKeys {
        EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1)
    }

    struct Device {
        name: &'static str,
        local: Backend,
        engine: Engine<Backend>,
        roots: Roots,
        vault: PathBuf,
        config: PathBuf,
    }

    impl Device {
        fn new(tmp: &TempDir, name: &'static str, with_state: bool) -> Device {
            let local = disk(tmp, &format!("{name}-store"));
            let base = tmp.path().join(format!("{name}-pastas"));
            let (vault, config) = (base.join("vault"), base.join("config"));
            fs::create_dir_all(&vault).unwrap();
            fs::create_dir_all(&config).unwrap();
            // a classificação começa sempre do primeiro da lista: os testes não dependem do acaso
            let mut engine = Engine::new(local.clone(), keys(), name)
                .unwrap()
                .with_pull_start(StartAt::Zero);
            if with_state {
                engine = engine.with_state(tmp.path().join(format!("{name}-estado.json")));
            }
            Device {
                name,
                local,
                engine,
                roots: Roots {
                    vault: Some(vault.clone()),
                    config: Some(config.clone()),
                    secret: None,
                },
                vault,
                config,
            }
        }

        async fn snapshot(&self, now: u64) -> crate::object::ObjectId {
            match self.engine.snapshot(&self.roots, now).await.unwrap() {
                Snapshot::Created { id, .. } => id,
                other => panic!("{}: esperava Created, veio {other:?}", self.name),
            }
        }

        async fn tips(&self) -> Vec<ObjectId> {
            let heads = self.engine.heads().await.unwrap();
            assert!(
                heads.rejected.is_empty(),
                "{}: {:?}",
                self.name,
                heads.rejected
            );
            heads.tips.iter().map(|t| t.id).collect()
        }
    }

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), &rel, out);
                } else {
                    out.insert(rel, fs::read(entry.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, "", &mut out);
        out
    }

    /// Funde, só com o que o dispositivo já tem, até sobrar uma ponta. Devolve os conflitos
    /// vistos. Não aplica na pasta (o teste aplica de propósito).
    async fn merge_locally(device: &Device, now: u64) -> Vec<crate::merge::Conflict> {
        let mut conflicts = Vec::new();
        loop {
            match device.engine.merge(now).await.unwrap() {
                MergeOutcome::Nothing { .. } => break,
                MergeOutcome::Merged {
                    conflicts: found,
                    tips_after,
                    ..
                } => {
                    conflicts.extend(found);
                    if tips_after <= 1 {
                        break;
                    }
                }
            }
        }
        conflicts
    }

    #[tokio::test]
    async fn two_devices_diverge_offline_exchange_through_a_remote_and_converge() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        converge_through(&tmp, remote).await;
    }

    /// O mesmo cenário, com o remoto sendo um hub HTTP de verdade (2b-1): o hub de referência
    /// do contrato `/arca/v1/`, autenticado pelo token de cada dispositivo.
    #[cfg(feature = "hub")]
    #[tokio::test]
    async fn the_same_two_devices_converge_through_an_http_hub() {
        use crate::hub::HubStore;
        use crate::hub_testserver::TestHub;
        let tmp = TempDir::new();
        let hub = TestHub::start().await;
        hub.approve("token-de-teste");
        let remote = Backend::Hub(HubStore::new(&hub.url, "token-de-teste").unwrap());
        converge_through(&tmp, remote).await;
        // o hub só guardou objetos, e cada um com envelope válido
        assert!(hub.object_count() > 0);
    }

    /// Dois dispositivos divergem offline, trocam objetos por `remote`, fundem e convergem.
    async fn converge_through(tmp: &TempDir, remote: Backend) {
        let (a, b) = (Device::new(tmp, "a", false), Device::new(tmp, "b", false));

        // A cria o Vault e publica; B baixa e aplica o mesmo estado
        write(&a.vault, "notas/comum.md", b"comum");
        write(&a.vault, "notas/partilhada.md", b"base");
        write(&a.config, "app.toml", b"tema = 'base'");
        let base = a.snapshot(1).await;
        replicate(&a.local, &remote).await.unwrap();
        replicate(&remote, &b.local).await.unwrap();
        b.engine.apply(None, &base, &b.roots).await.unwrap();
        assert_eq!(tree(&a.vault), tree(&b.vault));

        // offline: os dois editam o mesmo arquivo (vault e config) e cada um cria um novo
        write(&a.vault, "notas/partilhada.md", b"do A");
        write(&a.vault, "notas/so-a.md", b"so a");
        write(&a.config, "app.toml", b"tema = 'a'");
        let tip_a = a.snapshot(10_000).await;
        write(&b.vault, "notas/partilhada.md", b"do B");
        write(&b.vault, "notas/so-b.md", b"so b");
        write(&b.config, "app.toml", b"tema = 'b'");
        let tip_b = b.snapshot(20_000).await;

        // troca pelo remoto: cada um fica com duas pontas
        replicate(&a.local, &remote).await.unwrap();
        replicate(&b.local, &remote).await.unwrap();
        replicate(&remote, &a.local).await.unwrap();
        replicate(&remote, &b.local).await.unwrap();
        assert_eq!(a.tips().await.len(), 2);
        assert_eq!(b.tips().await.len(), 2);

        // cada um funde sozinho (ids diferentes, nonce aleatório) e troca de novo
        let conflicts_a = merge_locally(&a, 30).await;
        let conflicts_b = merge_locally(&b, 31).await;
        assert_ne!(a.tips().await, b.tips().await); // duas fusões gêmeas, ids diferentes
        replicate(&a.local, &remote).await.unwrap();
        replicate(&b.local, &remote).await.unwrap();
        replicate(&remote, &a.local).await.unwrap();
        replicate(&remote, &b.local).await.unwrap();

        // as duas fusões gêmeas contam como uma ponta só, a mesma nos dois
        let (tips_a, tips_b) = (a.tips().await, b.tips().await);
        assert_eq!(tips_a.len(), 1, "{tips_a:?}");
        assert_eq!(tips_a, tips_b);
        assert!(!conflicts_a.is_empty() && !conflicts_b.is_empty());
        let merged = tips_a[0];

        // aplicar leva as duas pastas ao mesmo conteúdo
        a.engine
            .apply(Some(&tip_a), &merged, &a.roots)
            .await
            .unwrap();
        b.engine
            .apply(Some(&tip_b), &merged, &b.roots)
            .await
            .unwrap();
        assert_eq!(tree(&a.vault), tree(&b.vault));
        assert_eq!(tree(&a.config), tree(&b.config));

        let vault = tree(&a.vault);
        // o mais novo (B, 20) fica no lugar; o do A é preservado numa cópia .conflito-
        assert_eq!(vault["notas/partilhada.md"], b"do B");
        assert_eq!(vault["notas/so-a.md"], b"so a");
        assert_eq!(vault["notas/so-b.md"], b"so b");
        assert_eq!(vault["notas/comum.md"], b"comum");
        // nome da spec: <path>.conflito-<dispositivo>-<created_at do perdedor, UTC>.md
        assert_eq!(
            vault["notas/partilhada.md.conflito-a-19700101T000010Z.md"],
            b"do A"
        );
        assert_eq!(vault.len(), 5, "{:?}", vault.keys().collect::<Vec<_>>());

        // config conflitado: o perdedor (A) vai para fora das pastas das classes
        assert_eq!(tree(&a.config)["app.toml"], b"tema = 'b'");
        let losers = tmp.path().join("perdedores");
        a.engine
            .save_conflict_losers(&conflicts_a, &losers, &a.roots)
            .await
            .unwrap();
        let saved = tree(&losers);
        assert_eq!(saved.len(), 1, "{:?}", saved.keys().collect::<Vec<_>>());
        let (path, content) = saved.iter().next().unwrap();
        assert!(path.starts_with("config/app.toml.conflito-a-"), "{path}");
        assert_eq!(content, b"tema = 'a'");
    }

    #[tokio::test]
    async fn replication_never_makes_a_device_forget_and_a_rolled_back_store_is_refused() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let stale = disk(&tmp, "remoto-velho");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", true));

        write(&a.vault, "x.md", b"v1");
        let v1 = a.snapshot(1).await;
        replicate(&a.local, &remote).await.unwrap();
        replicate(&remote, &stale).await.unwrap(); // foto do remoto no tempo de v1
        replicate(&remote, &b.local).await.unwrap();
        b.engine.apply(None, &v1, &b.roots).await.unwrap();

        write(&a.vault, "x.md", b"v2");
        let v2 = a.snapshot(2).await;
        replicate(&a.local, &remote).await.unwrap();
        replicate(&remote, &b.local).await.unwrap();
        b.engine.apply(Some(&v1), &v2, &b.roots).await.unwrap(); // B aceitou v2

        // o remoto volta no tempo e B puxa dele: replicar só soma, B continua em v2
        replicate(&stale, &b.local).await.unwrap();
        assert_eq!(b.tips().await, vec![v2]);

        // mas se o armazenamento do próprio B for trocado por uma cópia velha, é Rollback
        let reset = disk(&tmp, "b-resetado");
        replicate(&stale, &reset).await.unwrap();
        let again = Engine::new(reset, keys(), "b")
            .unwrap()
            .with_state(tmp.path().join("b-estado.json"));
        write(&b.vault, "y.md", b"nova");
        assert_eq!(
            again.snapshot(&b.roots, 3).await.map(|_| ()),
            Err(EngineError::Rollback)
        );
    }

    // ---------- pull filtrado com chave (P-32, item 1) ----------

    fn sample_manifest(epoch: u32) -> crate::manifest::Manifest {
        crate::manifest::Manifest {
            format_version: FORMAT_VERSION as u16,
            key_epoch: epoch,
            base_version: None,
            merged_from: vec![],
            counter: 1,
            device: "x".to_string(),
            created_at: 0,
            files: vec![],
        }
    }

    /// Cabeçalho perfeito (época 1, tipo manifest) e corpo sem tag válida: o que o `replicate`
    /// cru deixa passar.
    fn forged_manifest() -> (ObjectId, Vec<u8>) {
        object(ObjectKind::Manifest, b"corpo aleatorio sem tag valida")
    }

    /// Manifest legítimo de **outro Vault**, na mesma época: envelope e tag perfeitos, mas a
    /// tag não confere com a chave deste dispositivo.
    fn foreign_manifest() -> (ObjectId, Vec<u8>) {
        let other = EpochKeys::derive(&VaultKey::from_bytes([9u8; 32]), 1);
        let sealed = sample_manifest(1).seal(&other).unwrap();
        (sealed.id, sealed.bytes)
    }

    /// `a` cria o Vault e publica em `remote`; devolve o id do manifest.
    async fn publish_base(a: &Device, remote: &Backend) -> ObjectId {
        write(&a.vault, "x.md", b"1");
        let base = a.snapshot(1).await;
        replicate(&a.local, remote).await.unwrap();
        base
    }

    #[tokio::test]
    async fn pull_skips_a_forged_manifest_keeps_the_real_ones_and_leaves_the_device_unblocked() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();

        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(report.forged, vec![forged.0]);
        assert!(report.malformed.is_empty() && report.corrupt.is_empty());
        assert!(!report.manifests_withheld);
        assert_eq!(b.local.has(&forged.0).await, Ok(false));
        assert_eq!(b.local.has(&base).await, Ok(true));

        // `tips()` falha se houver `rejected`: o armazenamento local está limpo
        assert_eq!(b.tips().await, vec![base]);
        b.engine.apply(None, &base, &b.roots).await.unwrap();
        write(&b.vault, "y.md", b"2");
        b.snapshot(2).await; // não dá Diverged
    }

    /// Contraste: é por isso que o pull existe. O `replicate` cru copia o forjado e o
    /// armazenamento local passa a recusar o `snapshot`.
    #[tokio::test]
    async fn the_raw_replicate_still_copies_a_forged_manifest_and_that_blocks_the_snapshot() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        publish_base(&a, &remote).await;
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();

        let report = replicate(&remote, &b.local).await.unwrap();
        assert!(report.forged.is_empty());
        assert_eq!(b.local.has(&forged.0).await, Ok(true));
        write(&b.vault, "y.md", b"2");
        assert_eq!(
            b.engine.snapshot(&b.roots, 2).await.map(|_| ()),
            Err(EngineError::Diverged {
                tips: 1,
                rejected: 1
            })
        );
    }

    #[tokio::test]
    async fn pull_skips_a_manifest_sealed_with_another_vault_key_in_the_same_epoch() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let foreign = foreign_manifest();
        remote.put(&foreign.0, &foreign.1).await.unwrap();

        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(report.forged, vec![foreign.0]);
        assert_eq!(b.local.has(&foreign.0).await, Ok(false));
        assert_eq!(b.tips().await, vec![base]);
    }

    #[tokio::test]
    async fn a_second_pull_copies_nothing_and_still_lists_the_forged_one() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        publish_base(&a, &remote).await;
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();

        let first = b.engine.pull(&remote).await.unwrap();
        assert!(first.copied > 0);
        let second = b.engine.pull(&remote).await.unwrap();
        assert_eq!(second.copied, 0);
        assert_eq!(second.already, first.copied);
        assert_eq!(second.forged, vec![forged.0]);
    }

    #[tokio::test]
    async fn pull_aborts_on_would_block_at_a_manifest_and_does_not_read_the_rest() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b1 = object(ObjectKind::Blob, b"1");
        let b2 = object(ObjectKind::Blob, b"2");
        let m1 = object(ObjectKind::Manifest, b"m1");
        let m2 = object(ObjectKind::Manifest, b"m2");
        put_all(&remote, &[b1.clone(), b2.clone(), m1.clone(), m2.clone()]).await;
        let source = Refuser::new(
            remote,
            vec![b1.0, b2.0, m1.0, m2.0],
            Some((m1.0, StoreError::Unavailable(io::ErrorKind::WouldBlock))),
        );
        let b = Device::new(&tmp, "b", false);

        assert_eq!(
            b.engine.pull(&source).await.map(|_| ()),
            Err(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::WouldBlock
            )))
        );
        // os blobs foram gravados; m1 falhou e m2 não foi pedido
        assert_eq!(source.gets(), vec![b1.0, b2.0, m1.0]);
        assert_eq!(b.local.has(&b1.0).await, Ok(true));
        assert_eq!(b.local.has(&b2.0).await, Ok(true));
        assert_eq!(b.local.has(&m1.0).await, Ok(false));
        assert_eq!(b.local.has(&m2.0).await, Ok(false));
    }

    #[tokio::test]
    async fn pull_aborts_on_permission_denied_and_does_not_read_the_rest() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b1 = object(ObjectKind::Blob, b"1");
        let b2 = object(ObjectKind::Blob, b"2");
        let manifest = object(ObjectKind::Manifest, b"m");
        put_all(&remote, &[b1.clone(), b2.clone(), manifest.clone()]).await;
        let source = Refuser::new(
            remote,
            vec![b1.0, b2.0, manifest.0],
            Some((
                b2.0,
                StoreError::Unavailable(io::ErrorKind::PermissionDenied),
            )),
        );
        let b = Device::new(&tmp, "b", false);

        assert_eq!(
            b.engine.pull(&source).await.map(|_| ()),
            Err(EngineError::Store(StoreError::Unavailable(
                io::ErrorKind::PermissionDenied
            )))
        );
        // b1 foi gravado; b2 falhou e o manifest nunca foi pedido
        assert_eq!(source.gets(), vec![b1.0, b2.0]);
        assert_eq!(b.local.has(&b1.0).await, Ok(true));
        assert_eq!(b.local.has(&b2.0).await, Ok(false));
        assert_eq!(b.local.has(&manifest.0).await, Ok(false));
    }

    /// Os demais `Unavailable` são falha de UM objeto: a rodada segue e os bons são copiados.
    #[tokio::test]
    async fn pull_keeps_other_unavailable_kinds_as_per_object_unreadable() {
        let kinds = [
            io::ErrorKind::Other,
            io::ErrorKind::TimedOut,
            io::ErrorKind::InvalidData,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::ConnectionRefused,
        ];
        let mut wrong = Vec::new();
        for kind in kinds {
            let tmp = TempDir::new();
            let remote = disk(&tmp, "remoto");
            let (b1, b2, b3) = (
                object(ObjectKind::Blob, b"1"),
                object(ObjectKind::Blob, b"2"),
                object(ObjectKind::Blob, b"3"),
            );
            let manifest = object(ObjectKind::Manifest, b"m");
            put_all(
                &remote,
                &[b1.clone(), b2.clone(), b3.clone(), manifest.clone()],
            )
            .await;
            let source = Refuser::new(
                remote,
                vec![b1.0, b2.0, b3.0, manifest.0],
                Some((b2.0, StoreError::Unavailable(kind))),
            );
            let b = Device::new(&tmp, "b", false);
            let got = match b.engine.pull(&source).await {
                Ok(report) => (
                    report.unreadable.clone(),
                    report.copied,
                    report.manifests_withheld,
                    b.local.has(&manifest.0).await,
                    source.gets(),
                ),
                Err(e) => {
                    wrong.push(format!("{kind:?}: Err {e:?}"));
                    continue;
                }
            };
            let expected = (
                vec![b2.0],
                2usize,
                true,
                Ok(false),
                vec![b1.0, b2.0, b3.0, manifest.0],
            );
            if got != expected {
                wrong.push(format!("{kind:?}: veio {got:?}, esperado {expected:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Com `blob_gap` a rodada chama `classify_foreign`, que também para na recusa sistêmica em
    /// vez de pular o manifest e pedir os seguintes.
    #[tokio::test]
    async fn pull_aborts_in_classify_foreign_on_a_systemic_refusal() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::PermissionDenied] {
            let tmp = TempDir::new();
            let remote = disk(&tmp, "remoto");
            let good_blob = object(ObjectKind::Blob, b"bom");
            let bad_blob = ObjectId::of(ObjectKind::Blob, b"corrompido");
            let m1 = object(ObjectKind::Manifest, b"m1");
            let m2 = object(ObjectKind::Manifest, b"m2");
            put_all(&remote, &[good_blob.clone(), m1.clone(), m2.clone()]).await;
            // pré-condição: o blob corrompido liga `blob_gap` e chama `classify_foreign`
            corrupt_on_disk(&tmp, "remoto", &bad_blob);
            assert_eq!(remote.has(&bad_blob).await, Ok(true));
            let source = Refuser::new(
                remote,
                vec![good_blob.0, bad_blob, m1.0, m2.0],
                Some((m1.0, StoreError::Unavailable(kind))),
            );
            let b = Device::new(&tmp, "b", false);

            assert_eq!(
                b.engine.pull(&source).await.map(|_| ()),
                Err(EngineError::Store(StoreError::Unavailable(kind))),
                "{kind:?}"
            );
            assert_eq!(source.gets(), vec![good_blob.0, bad_blob, m1.0], "{kind:?}");
        }
    }

    /// Contrato assíncrono: os futuros públicos de `pull` e `push` têm de ser `Send` (os
    /// consumidores podem os pôr em `tokio::spawn`); `SourcePolicy` é genérica nas closures para
    /// preservar os auto-traits delas.
    #[test]
    fn pull_and_push_futures_are_send() {
        fn assert_send<T: Send>(_: T) {}
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b = Device::new(&tmp, "b", false);
        assert_send(b.engine.pull(&remote));
        assert_send(b.engine.push(&remote));
    }

    /// O contraste do aborto: em `classify_foreign`, um erro NÃO sistêmico de um manifest segue
    /// pulando para o seguinte (aqui o de outra época aparece em `foreign_epochs`).
    #[tokio::test]
    async fn classify_foreign_skips_a_non_systemic_error_and_keeps_reading() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let bad_blob = ObjectId::of(ObjectKind::Blob, b"corrompido");
        let m1 = object(ObjectKind::Manifest, b"m1");
        let m2 = header_of_epoch(2, b"rotacao");
        put_all(&remote, &[m1.clone(), m2.clone()]).await;
        // pré-condição: um blob corrompido liga `blob_gap` e chama `classify_foreign`
        corrupt_on_disk(&tmp, "remoto", &bad_blob);
        assert_eq!(remote.has(&bad_blob).await, Ok(true));
        let source = Refuser::new(
            remote,
            vec![bad_blob, m1.0, m2.0],
            Some((m1.0, StoreError::Unavailable(io::ErrorKind::TimedOut))),
        );
        let b = Device::new(&tmp, "b", false);

        let report = b.engine.pull(&source).await.unwrap();
        assert_eq!(report.corrupt, vec![bad_blob]);
        assert!(report.manifests_withheld);
        assert_eq!(report.foreign_epochs, vec![at(2, &m2)]);
        assert_eq!(source.gets(), vec![bad_blob, m1.0, m2.0]);
        assert_eq!(b.local.has(&m1.0).await, Ok(false));
        assert_eq!(b.local.has(&m2.0).await, Ok(false));
    }

    // ---------- época estrangeira no pull (ADR 0018, P-47b) ----------

    /// Manifest de `epoch` que o dispositivo não abre: cabeçalho em claro com a época dada e
    /// corpo que `tag` torna único (ids distintos). Não é autenticável sem a chave dela.
    fn header_of_epoch(epoch: u32, tag: &[u8]) -> (ObjectId, Vec<u8>) {
        let header = Header {
            format_version: FORMAT_VERSION as u16,
            alg: Alg::XChaCha20Poly1305,
            kind: ObjectKind::Manifest,
            key_epoch: epoch,
            nonce: [7u8; NONCE_LEN],
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(b"nao da para verificar ");
        bytes.extend_from_slice(tag);
        (ObjectId::of(ObjectKind::Manifest, &bytes), bytes)
    }

    fn at(epoch: u32, (id, _): &(ObjectId, Vec<u8>)) -> ForeignEpoch {
        ForeignEpoch { epoch, id: *id }
    }

    fn sorted(mut list: Vec<ForeignEpoch>) -> Vec<ForeignEpoch> {
        list.sort_by_key(|f| (f.epoch, f.id.hash));
        list
    }

    fn state_of(tmp: &TempDir, name: &str) -> PathBuf {
        tmp.path().join(format!("{name}-estado.json"))
    }

    fn needs_new_key(found: u32) -> Result<(), EngineError> {
        Err(EngineError::NeedsNewKey { have: 1, found })
    }

    /// Cria um Vault em `a`, publica em `remote` e faz `b` puxar e aplicar a base: `b` fica com
    /// a pasta igual e pronto para um `snapshot`.
    async fn synced(
        tmp: &TempDir,
        remote: &Backend,
        b_with_state: bool,
    ) -> (Device, Device, ObjectId) {
        let (a, b) = (
            Device::new(tmp, "a", false),
            Device::new(tmp, "b", b_with_state),
        );
        let base = publish_base(&a, remote).await;
        b.engine.pull(remote).await.unwrap();
        b.engine.apply(None, &base, &b.roots).await.unwrap();
        (a, b, base)
    }

    async fn snapshot_of_b(b: &Device) -> Result<(), EngineError> {
        write(&b.vault, "novo.md", b"conteudo novo");
        b.engine.snapshot(&b.roots, 9).await.map(|_| ())
    }

    #[tokio::test]
    async fn pull_never_writes_a_manifest_of_another_epoch_and_reports_it_by_epoch_and_id() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", true));
        let base = publish_base(&a, &remote).await;
        let (older, newer, newest) = (
            header_of_epoch(0, b"velho"),
            header_of_epoch(2, b"novo"),
            header_of_epoch(3, b"novissimo"),
        );
        put_all(&remote, &[older.clone(), newer.clone(), newest.clone()]).await;

        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            report.foreign_epochs,
            sorted(vec![at(0, &older), at(2, &newer), at(3, &newest)])
        );
        assert!(report.forged.is_empty() && !report.manifests_withheld);
        for (id, _) in [&older, &newer, &newest] {
            assert_eq!(b.local.has(id).await, Ok(false));
        }
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn an_older_epoch_manifest_is_reported_but_never_blocks_a_device_of_a_newer_epoch() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "novo");
        let keys2 = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 2);
        let engine = Engine::new(local.clone(), keys2, "pc")
            .unwrap()
            .with_state(state_of(&tmp, "pc"));
        let old = sample_manifest(1).seal(&keys()).unwrap();
        remote.put(&old.id, &old.bytes).await.unwrap();

        let report = engine.pull(&remote).await.unwrap();
        assert_eq!(
            report.foreign_epochs,
            vec![ForeignEpoch {
                epoch: 1,
                id: old.id
            }]
        );
        assert_eq!(local.has(&old.id).await, Ok(false));
        assert_eq!(engine.foreign_epochs().await, Ok(vec![]));
        assert!(engine.heads().await.is_ok());
    }

    #[tokio::test]
    async fn a_corrupt_blob_does_not_hide_a_newer_epoch_and_nothing_is_written() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", true));
        let base = publish_base(&a, &remote).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let bad = object(ObjectKind::Blob, b"ruim");
        remote.put(&bad.0, &bad.1).await.unwrap();
        corrupt_on_disk(&tmp, "remoto", &bad.0);

        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(report.corrupt, vec![bad.0]);
        assert!(report.manifests_withheld);
        assert_eq!(report.foreign_epochs, vec![at(2, &newer)]);
        assert_eq!(b.local.has(&base).await, Ok(false));
        assert_eq!(b.local.has(&newer.0).await, Ok(false));
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    // ---------- ids de época antiga lembrados em disco (P-55) ----------

    /// Manifest de época 0 com cerca de 2 KB (bem maior que um manifest real pequeno).
    fn old_manifest(n: u8) -> (ObjectId, Vec<u8>) {
        header_of_epoch(0, &[n; 2000])
    }

    /// Um `Engine` novo (como o Warden cria a cada ciclo) sobre o mesmo armazenamento e estado.
    fn fresh_engine(tmp: &TempDir, local: &Backend, epoch: u32) -> Engine<Backend> {
        let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), epoch);
        Engine::new(local.clone(), keys, "pc")
            .unwrap()
            .with_state(state_of(tmp, "pc"))
            .with_pull_start(StartAt::Zero)
    }

    fn seen_file(tmp: &TempDir) -> PathBuf {
        tmp.path().join("pc-estado.json.seen")
    }

    /// As épocas anotadas no `<estado>.seen`; `None` sem arquivo ou fora do formato.
    fn seen_epochs(tmp: &TempDir) -> Option<Vec<u64>> {
        let bytes = fs::read(seen_file(tmp)).ok()?;
        let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        json["seen"]
            .as_array()?
            .iter()
            .map(|e| e["epoch"].as_u64())
            .collect()
    }

    /// Puxa com um `Engine` novo de época 1 e devolve os ids pedidos à origem.
    async fn pull_once(
        tmp: &TempDir,
        local: &Backend,
        remote: &Backend,
        order: &[ObjectId],
    ) -> Vec<ObjectId> {
        let source = Refuser::new(remote.clone(), order.to_vec(), None);
        fresh_engine(tmp, local, 1).pull(&source).await.unwrap();
        source.gets()
    }

    #[tokio::test]
    async fn old_history_bigger_than_a_round_does_not_starve_a_new_engine_per_cycle() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let old: Vec<_> = (1..=3u8).map(old_manifest).collect();
        put_all(&remote, &old).await;
        let order = vec![blob, old[0].0, old[1].0, old[2].0, base];
        // cabem o blob e dois antigos; o terceiro não
        let limit = remote.get(&blob).await.unwrap().unwrap().len() as u64
            + 2 * len_of(&old[0])
            + len_of(&old[0]) / 2;
        assert!(remote.get(&base).await.unwrap().unwrap().len() as u64 <= len_of(&old[0]) / 2 * 3);

        let source = Refuser::new(remote.clone(), order, None);
        let first = fresh_engine(&tmp, &local, 1)
            .with_pull_limit(limit)
            .pull(&source)
            .await
            .unwrap();
        assert!(first.byte_limit_reached, "{first:?}");
        assert_eq!(local.has(&base).await, Ok(false), "{first:?}");

        let second = fresh_engine(&tmp, &local, 1)
            .with_pull_limit(limit)
            .pull(&source)
            .await
            .unwrap();
        assert_eq!(local.has(&base).await, Ok(true), "{second:?}");
    }

    #[tokio::test]
    async fn a_new_engine_does_not_download_again_what_it_already_saw_as_old() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;

        assert_eq!(
            pull_once(&tmp, &local, &remote, &[old.0]).await,
            vec![old.0]
        );
        assert_eq!(pull_once(&tmp, &local, &remote, &[old.0]).await, vec![]);
    }

    #[tokio::test]
    async fn a_remembered_manifest_is_read_again_by_a_device_of_that_same_epoch() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let keys0 = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 0);
        let mine = sample_manifest(0).seal(&keys0).unwrap();
        remote.put(&mine.id, &mine.bytes).await.unwrap();

        // a chave nova (época 1) o anota como antigo
        fresh_engine(&tmp, &local, 1).pull(&remote).await.unwrap();
        assert_eq!(local.has(&mine.id).await, Ok(false));
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));

        // com a chave de época 0 de volta ele é o próprio histórico
        fresh_engine(&tmp, &local, 0).pull(&remote).await.unwrap();
        assert_eq!(local.has(&mine.id).await, Ok(true));
    }

    /// Lembrado como antigo por uma chave mais nova, ele é MAIS NOVO para uma chave mais velha:
    /// tem de ser lido de novo e voltar a bloquear.
    #[tokio::test]
    async fn a_remembered_manifest_newer_than_the_key_is_read_again_and_becomes_pending() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(1, b"rotacao");
        put_all(&remote, std::slice::from_ref(&newer)).await;
        fresh_engine(&tmp, &local, 2).pull(&remote).await.unwrap();
        assert_eq!(seen_epochs(&tmp), Some(vec![1]));

        let source = Refuser::new(remote.clone(), vec![newer.0], None);
        let engine = fresh_engine(&tmp, &local, 0);
        engine.pull(&source).await.unwrap();

        assert_eq!(source.gets(), vec![newer.0]);
        assert_eq!(engine.foreign_epochs().await, Ok(vec![at(1, &newer)]));
    }

    #[tokio::test]
    async fn without_a_state_file_nothing_is_written_and_a_new_engine_reads_it_again() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;

        for _ in 0..2 {
            let source = Refuser::new(remote.clone(), vec![old.0], None);
            let engine = Engine::new(local.clone(), keys(), "pc").unwrap();
            let report = engine.pull(&source).await.unwrap();
            assert_eq!(report.foreign_epochs, vec![at(0, &old)]);
            assert_eq!(source.gets(), vec![old.0]);
        }

        let written: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().ends_with(".seen"))
            .collect();
        assert!(written.is_empty(), "{written:?}");
    }

    /// Sem `with_state` não há arquivo onde gravar o `.seen`: o mesmo `Engine` lembra os antigos
    /// na memória (`foreign_seen`, teto `MAX_SEEN` — o teto não é exercitado aqui) enquanto o id
    /// não sai dela; um `Engine` novo relê
    /// (`without_a_state_file_nothing_is_written_and_a_new_engine_reads_it_again`). É limite
    /// estrutural do `Engine` sem estado, não bug (P-56 (1)).
    #[tokio::test]
    async fn without_state_the_same_engine_remembers_the_old_manifest_it_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;
        let engine = Engine::new(local, keys(), "pc").unwrap();

        let first = Refuser::new(remote.clone(), vec![old.0], None);
        let report = engine.pull(&first).await.unwrap();
        assert_eq!(report.foreign_epochs, vec![at(0, &old)]);
        assert_eq!(first.gets(), vec![old.0]);

        let second = Refuser::new(remote, vec![old.0], None);
        let report = engine.pull(&second).await.unwrap();
        assert!(report.foreign_epochs.is_empty(), "{report:?}");
        assert!(second.gets().is_empty(), "{:?}", second.gets());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_pull_with_nothing_new_does_not_rewrite_the_seen_file() {
        use std::os::unix::fs::MetadataExt;
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        put_all(&remote, &[old_manifest(1)]).await;
        fresh_engine(&tmp, &local, 1).pull(&remote).await.unwrap();
        // um link rígido segura o inode: uma regravação (rename) daria outro
        fs::hard_link(seen_file(&tmp), tmp.path().join("antes")).unwrap();
        let before = fs::metadata(seen_file(&tmp)).unwrap().ino();

        fresh_engine(&tmp, &local, 1).pull(&remote).await.unwrap();

        assert_eq!(fs::metadata(seen_file(&tmp)).unwrap().ino(), before);
    }

    #[tokio::test]
    async fn only_older_epochs_are_written_to_the_seen_file() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let (older, newer) = (old_manifest(1), header_of_epoch(2, b"novo"));
        put_all(&remote, &[older, newer]).await;

        fresh_engine(&tmp, &local, 1).pull(&remote).await.unwrap();

        assert_eq!(seen_epochs(&tmp), Some(vec![0]));
    }

    #[tokio::test]
    async fn a_broken_seen_file_counts_as_empty_and_is_written_again() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;
        fs::write(seen_file(&tmp), b"nao e json").unwrap();

        assert_eq!(
            pull_once(&tmp, &local, &remote, &[old.0]).await,
            vec![old.0]
        );
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_place_of_the_seen_file_is_not_followed() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;
        // um arquivo válido, com o id, do outro lado do link
        pull_once(&tmp, &local, &remote, &[old.0]).await;
        let elsewhere = tmp.path().join("outro.json");
        fs::rename(seen_file(&tmp), &elsewhere).unwrap();
        let before = fs::read(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, seen_file(&tmp)).unwrap();

        assert_eq!(
            pull_once(&tmp, &local, &remote, &[old.0]).await,
            vec![old.0]
        );
        assert_eq!(fs::read(&elsewhere).unwrap(), before);
        assert!(fs::symlink_metadata(seen_file(&tmp)).unwrap().is_file());
    }

    #[tokio::test]
    async fn a_folder_in_place_of_the_seen_file_does_not_fail_the_pull() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"rotacao");
        put_all(&remote, &[old_manifest(1), newer.clone()]).await;
        fs::create_dir(seen_file(&tmp)).unwrap();
        let engine = fresh_engine(&tmp, &local, 1);

        let result = engine.pull(&remote).await;

        assert!(result.is_ok(), "{result:?}");
        // a pendência da chave nova é bloqueio: a falha do cache não a perde
        assert_eq!(engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    // ---------- teto de bytes por rodada, pelo `Engine::pull` ----------

    /// O tamanho do objeto, como está no armazenamento.
    async fn stored_len(store: &Backend, id: &ObjectId) -> u64 {
        store.get(id).await.unwrap().unwrap().len() as u64
    }

    #[tokio::test]
    async fn pull_stops_at_the_engines_byte_limit_keeps_the_manifests_and_a_round_with_room_finishes(
    ) {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        assert_eq!(b.engine.pull_max_bytes, MAX_PULL_BYTES);
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let blob_len = stored_len(&remote, &blob).await;

        b.engine = b.engine.with_pull_limit(blob_len - 1); // nem o único blob cabe
        let first = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            (
                first.copied,
                first.byte_limit_reached,
                first.manifests_withheld
            ),
            (0, true, true)
        );
        assert_eq!(b.local.has(&blob).await, Ok(false));
        assert_eq!(b.local.has(&base).await, Ok(false));

        b.engine = b.engine.with_pull_limit(MAX_PULL_BYTES);
        let second = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            (
                second.copied,
                second.byte_limit_reached,
                second.manifests_withheld
            ),
            (2, false, false)
        );
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn a_byte_limit_on_the_blobs_does_not_hide_a_newer_epoch() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        // dois blobs do mesmo tamanho: o teto cabe um e não cabe o outro
        write(&a.vault, "x.md", b"1");
        write(&a.vault, "y.md", b"2");
        let base = a.snapshot(1).await;
        replicate(&a.local, &remote).await.unwrap();
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let blobs = remote.list(ObjectKind::Blob).await.unwrap();
        assert_eq!(blobs.len(), 2);
        let blob_len = stored_len(&remote, &blobs[0]).await;
        assert_eq!(stored_len(&remote, &blobs[1]).await, blob_len);
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blobs[0], blobs[1], newer.0, base],
        };

        b.engine = b.engine.with_pull_limit(blob_len);
        let report = b.engine.pull(&from).await.unwrap();
        assert_eq!(
            (
                report.copied,
                report.byte_limit_reached,
                report.manifests_withheld
            ),
            (1, true, true)
        );
        // o orçamento da escrita acabou, e a época nova aparece mesmo assim
        assert_eq!(report.foreign_epochs, vec![at(2, &newer)]);
        assert_eq!(b.local.has(&newer.0).await, Ok(false));
        assert_eq!(b.local.has(&base).await, Ok(false));
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    #[tokio::test]
    async fn a_manifest_over_the_byte_limit_delays_a_newer_epoch_listed_after_it_by_one_round() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let room = stored_len(&remote, &blob).await + stored_len(&remote, &base).await;
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blob, base, newer.0], // a época nova vem depois do manifest que estoura
        };

        b.engine = b.engine.with_pull_limit(room - 1); // o blob cabe; o manifest, por 1 byte, não
        let first = b.engine.pull(&from).await.unwrap();
        assert_eq!(
            (
                first.copied,
                first.byte_limit_reached,
                first.manifests_withheld
            ),
            (1, true, true)
        );
        assert_eq!(b.local.has(&blob).await, Ok(true));
        assert_eq!(b.local.has(&base).await, Ok(false));
        // o limite conhecido, FIXADO DE PROPÓSITO: a rodada parou antes de ler a época nova, que
        // só aparece na seguinte. Melhorar isso (classificar o resto da lista mesmo depois do
        // manifest que estourou) muda esta asserção: o teste tem de ser reescrito junto.
        assert!(first.foreign_epochs.is_empty());

        b.engine = b.engine.with_pull_limit(MAX_PULL_BYTES);
        let second = b.engine.pull(&from).await.unwrap();
        assert_eq!(
            (
                second.copied,
                second.already,
                second.byte_limit_reached,
                second.manifests_withheld
            ),
            (1, 1, false, false)
        );
        assert_eq!(second.foreign_epochs, vec![at(2, &newer)]);
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn manifests_of_the_own_epoch_listed_first_do_not_hide_a_newer_epoch_from_later_rounds() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // o blob corrompido continua ruim em toda rodada: os manifests ficam retidos sempre
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let (n2, n3) = (
            header_of_epoch(2, b"rotacao-a"),
            header_of_epoch(3, b"rotacao-b"),
        );
        put_all(&remote, &[n2.clone(), n3.clone()]).await;
        let from = Ordered {
            inner: remote.clone(),
            // o manifest da própria época vem antes das épocas novas e gasta todo o orçamento
            order: vec![blob, base, n2.0, n3.0],
        };

        let limit = stored_len(&remote, &base).await;
        assert!(limit > len_of(&n2) && len_of(&n2) == len_of(&n3));
        b.engine = b.engine.with_pull_limit(limit);
        let first = b.engine.pull(&from).await.unwrap();
        assert!(first.manifests_withheld && first.byte_limit_reached);
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![]));

        // a rodada 2 não pode repetir a 1: o manifest próprio já foi julgado, as duas épocas
        // novas cabem no orçamento e não sobra nada por ler
        let second = b.engine.pull(&from).await.unwrap();
        assert_eq!(
            (
                second.foreign_epochs.clone(),
                second.manifests_withheld,
                second.byte_limit_reached
            ),
            (vec![at(2, &n2), at(3, &n3)], true, false)
        );
        assert_eq!(
            b.engine.foreign_epochs().await,
            Ok(vec![at(2, &n2), at(3, &n3)])
        );
    }

    /// O Warden cria um `Engine` novo por ciclo: o cache do que já foi julgado nasce vazio e
    /// não ajuda. Com um blob ruim persistente e manifests próprios que somam mais que o
    /// orçamento listados antes da época nova, só o ponto de partida da leitura a alcança.
    #[tokio::test]
    async fn a_new_engine_each_round_reaches_a_newer_epoch_only_when_the_start_is_past_its_own_manifests(
    ) {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        // três manifests próprios (três snapshots) e os blobs deles
        let mut own = Vec::new();
        for (now, content) in [(1, b"1"), (2, b"2"), (3, b"3")] {
            write(&a.vault, "x.md", content);
            own.push(a.snapshot(now).await);
        }
        replicate(&a.local, &remote).await.unwrap();
        let blobs = remote.list(ObjectKind::Blob).await.unwrap();
        corrupt_on_disk(&tmp, "remoto", &blobs[0]); // ruim em toda rodada: manifests retidos
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let limit = 100;
        for id in &own {
            assert!(stored_len(&remote, id).await >= limit);
        }
        assert!(len_of(&newer) < limit);
        let from = Ordered {
            inner: remote.clone(),
            order: [blobs.clone(), own.clone(), vec![newer.0]].concat(),
        };

        // (início, a época nova aparece?): um início que cai antes dela não prova a rotação.
        // A lista de manifests por classificar tem `len` itens (os próprios e a época nova).
        // Em `Fixed(own.len())` a leitura começa na época nova e dá a volta: o que prova a volta
        // (`.chain(&pending[..offset])`) é a condição `!report.byte_limit_reached` abaixo, porque
        // sem ela a rodada acabaria depois da época nova, sem nada por ler.
        let len = own.len() + 1;
        let cases = [
            (StartAt::Zero, false),
            (StartAt::Zero, false), // outro `Engine` novo: nada muda
            (StartAt::Fixed(1), false),
            (StartAt::Fixed(own.len()), true), // o índice da época nova na lista de manifests
            // 7 em 4: o `% len` o leva a 3; sem ele, `pending[7..]` entraria em pânico
            (StartAt::Fixed(own.len() + len), true),
        ];
        let mut wrong = Vec::new();
        for (start, appears) in cases {
            let engine = Engine::new(b.local.clone(), keys(), "b")
                .unwrap()
                .with_pull_limit(limit)
                .with_pull_start(start);
            let report = engine.pull(&from).await.unwrap();
            let found = engine.foreign_epochs().await.unwrap();
            if report.foreign_epochs.contains(&at(2, &newer)) != appears
                || found.contains(&at(2, &newer)) != appears
                || !report.byte_limit_reached
            {
                wrong.push(format!("{start:?}: {report:?} {found:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");

        // o filtro vem ANTES do deslocamento: o mesmo `Engine` (o cache de julgados fica) em
        // duas rodadas. A 1ª começa em 0, lê o primeiro próprio e o julga. Na 2ª a lista é
        // `[own1, own2, newer]` (3 itens), e `Fixed(2)` mira a época nova. Se o deslocamento
        // fosse sobre os 4 ids da listagem, `Fixed(2)` cairia em `own2` e a época não apareceria
        let mut engine = Engine::new(b.local.clone(), keys(), "b")
            .unwrap()
            .with_pull_limit(limit)
            .with_pull_start(StartAt::Fixed(0));
        let first = engine.pull(&from).await.unwrap();
        assert!(first.foreign_epochs.is_empty() && first.byte_limit_reached);
        engine = engine.with_pull_start(StartAt::Fixed(2));
        let second = engine.pull(&from).await.unwrap();
        assert_eq!(second.foreign_epochs, vec![at(2, &newer)]);
    }

    /// O destino que já tem o manifest próprio não gasta o orçamento de leitura relendo-o:
    /// o filtro `have` tira o próprio da lista antes do orçamento. O controle é um destino que
    /// não o tem: com o mesmo teto, ele gasta o orçamento no próprio e não chega à época nova.
    #[tokio::test]
    async fn a_manifest_the_destination_already_has_does_not_spend_the_read_budget() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b, c) = (
            Device::new(&tmp, "a", false),
            Device::new(&tmp, "b", false),
            Device::new(&tmp, "c", false),
        );
        let base = publish_base(&a, &remote).await;
        // o blob corrompido continua ruim em toda rodada: os manifests ficam retidos sempre
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        // `b` já tem o manifest próprio (sem o blob, que a origem não consegue entregar)
        let base_bytes = remote
            .get(&base)
            .await
            .unwrap()
            .expect("manifest na origem");
        b.local.put(&base, &base_bytes).await.unwrap();
        assert_eq!(b.local.has(&base).await, Ok(true));
        assert_eq!(c.local.has(&base).await, Ok(false));
        let from = Ordered {
            inner: remote.clone(),
            // o manifest da própria época vem antes da época nova e, lido, esgota o orçamento
            order: vec![blob, base, newer.0],
        };
        let limit = stored_len(&remote, &base).await;
        assert!(limit > 0 && base_bytes.len() as u64 == limit);

        // controle: sem o manifest no destino, a leitura gasta o teto no próprio e para antes
        // da época nova (a premissa que torna o teste de `b` capaz de falhar)
        let control = c.engine.with_pull_limit(limit).pull(&from).await.unwrap();
        assert_eq!(
            (
                control.foreign_epochs.clone(),
                control.corrupt.clone(),
                control.manifests_withheld,
                control.byte_limit_reached
            ),
            (vec![], vec![blob], true, true),
            "controle: {control:?}"
        );

        // com o manifest no destino, o próprio é pulado sem gastar orçamento: a época nova é
        // lida e nada fica por ler
        let report = b.engine.with_pull_limit(limit).pull(&from).await.unwrap();
        assert_eq!(
            (
                report.foreign_epochs.clone(),
                report.corrupt.clone(),
                report.copied,
                report.manifests_withheld,
                report.byte_limit_reached
            ),
            (vec![at(2, &newer)], vec![blob], 0, true, false),
            "{report:?}"
        );
    }

    #[test]
    fn the_random_start_stays_inside_the_list_and_does_vary() {
        assert_eq!(start_offset(StartAt::Random, 0), 0);
        assert_eq!(start_offset(StartAt::Random, 1), 0);
        // 200 sorteios em 4 posições: a chance de um falso vermelho (todos iguais) é 4^-199
        let seen: HashSet<usize> = (0..200).map(|_| start_offset(StartAt::Random, 4)).collect();
        assert!(seen.iter().all(|n| *n < 4), "{seen:?}");
        assert!(seen.len() > 1, "{seen:?}");
    }

    #[tokio::test]
    async fn past_the_pending_cap_with_the_manifests_retained_the_rest_is_classified_later() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let planted: Vec<_> = (0..300u32)
            .map(|n| header_of_epoch(2, format!("forjado {n}").as_bytes()))
            .collect();
        put_all(&remote, &planted).await;

        let report = b.engine.pull(&remote).await.unwrap();
        assert!(report.manifests_withheld);
        let first = b.engine.foreign_epochs().await.unwrap();
        assert_eq!(first.len(), 256);

        // os 44 que não coube nas pendências não podem ter ido para os "já julgados"
        b.engine.acknowledge_foreign(&first).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        let rest = b.engine.foreign_epochs().await.unwrap();
        assert_eq!(rest.len(), 44);
        assert!(rest.iter().all(|f| !first.contains(f)));
    }

    #[tokio::test]
    async fn a_judged_manifest_does_not_turn_on_the_flag_when_the_budget_is_already_spent() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let judged = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let limit = len_of(&newer); // cada um dos dois manifests, sozinho, esgota o orçamento
        assert!(stored_len(&remote, &judged).await >= limit);
        b.engine = b.engine.with_pull_limit(limit);

        // rodada 1: lê o próprio (julga) e esgota o orçamento antes da época nova
        let first_order = Ordered {
            inner: remote.clone(),
            order: vec![blob, judged, newer.0],
        };
        let first = b.engine.pull(&first_order).await.unwrap();
        assert!(first.byte_limit_reached && first.foreign_epochs.is_empty());

        // rodada 2: a época nova esgota o orçamento e só sobra o já julgado, que é pulado antes
        // da conferência do orçamento: nada ficou por ler, então o flag não liga
        let second_order = Ordered {
            inner: remote.clone(),
            order: vec![blob, newer.0, judged],
        };
        let second = b.engine.pull(&second_order).await.unwrap();
        assert_eq!(second.foreign_epochs, vec![at(2, &newer)]);
        assert!(second.manifests_withheld && !second.byte_limit_reached);
    }

    #[tokio::test]
    async fn a_forged_manifest_judged_while_withheld_is_still_reported_once_the_blob_is_fixed() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let good = remote.get(&blob).await.unwrap().unwrap();
        corrupt_on_disk(&tmp, "remoto", &blob);
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();

        // com o blob ruim, o forjado é lido só para classificar (e julgado): nada é reportado
        let first = b.engine.pull(&remote).await.unwrap();
        assert!(first.manifests_withheld && first.forged.is_empty());

        // blob consertado: a fase de gravação não consulta o que foi julgado e acusa o forjado
        remote.put(&blob, &good).await.unwrap();
        let second = b.engine.pull(&remote).await.unwrap();
        assert!(!second.manifests_withheld);
        assert_eq!(second.forged, vec![forged.0]);
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    /// P-56 (3): o que este `Engine` já rejeitou não volta a gastar o orçamento da classificação,
    /// que é o que revela uma troca de chave escondida atrás de um blob ruim.
    #[tokio::test]
    async fn the_classification_does_not_read_again_what_the_engine_already_rejected() {
        let tmp = TempDir::new();
        let mut b = Device::new(&tmp, "b", false);
        let remote = disk(&tmp, "remoto");
        let forged = forged_manifest();
        let malformed = junk(ObjectKind::Manifest, b"lixo sem cabecalho");
        put_all(&remote, &[forged.clone(), malformed.clone()]).await;
        let source = Refuser::new(remote.clone(), vec![forged.0, malformed.0], None);
        let first = b.engine.pull(&source).await.unwrap();
        assert_eq!(first.forged, vec![forged.0], "{first:?}");
        assert_eq!(first.malformed, vec![malformed.0], "{first:?}");

        let bad_blob = object(ObjectKind::Blob, b"ruim");
        let newer = header_of_epoch(2, b"rotacao");
        put_all(&remote, &[bad_blob.clone(), newer.clone()]).await;
        corrupt_on_disk(&tmp, "remoto", &bad_blob.0);
        // um rejeitado antes e outro depois da época nova: o pulo tem de vir antes do orçamento
        let order = vec![bad_blob.0, forged.0, newer.0, malformed.0];
        let source = Refuser::new(remote, order, None);
        // cabe a leitura da época nova; o forjado, maior que ela, esgotaria o orçamento antes
        assert!(len_of(&forged) >= len_of(&newer));
        b.engine = b.engine.with_pull_limit(len_of(&newer));

        let second = b.engine.pull(&source).await.unwrap();

        assert_eq!(source.gets(), vec![bad_blob.0, newer.0], "{second:?}");
        assert_eq!(second.foreign_epochs, vec![at(2, &newer)], "{second:?}");
        assert!(second.manifests_withheld, "{second:?}");
        assert!(!second.byte_limit_reached, "{second:?}");
        assert!(
            second.forged.is_empty() && second.malformed.is_empty(),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn the_classification_reads_stop_at_the_byte_limit_and_the_next_round_continues() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // o blob corrompido retém os manifests: nada é gravado, só classificado
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let (n2, n3) = (
            header_of_epoch(2, b"rotacao-a"),
            header_of_epoch(3, b"rotacao-b"),
        );
        put_all(&remote, &[n2.clone(), n3.clone()]).await;
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blob, n2.0, n3.0, base],
        };

        // cabe a leitura de um manifest de época nova (têm o mesmo tamanho), não a de dois
        b.engine = b.engine.with_pull_limit(len_of(&n2));
        assert_eq!(len_of(&n2), len_of(&n3));
        let first = b.engine.pull(&from).await.unwrap();
        assert_eq!(first.corrupt, vec![blob]);
        assert!(first.manifests_withheld && first.byte_limit_reached);
        assert_eq!(first.foreign_epochs, vec![at(2, &n2)]);

        let second = b.engine.pull(&from).await.unwrap();
        assert!(second.byte_limit_reached);
        assert_eq!(second.foreign_epochs, vec![at(3, &n3)]);
        assert_eq!(
            b.engine.foreign_epochs().await,
            Ok(vec![at(2, &n2), at(3, &n3)])
        );
    }

    #[tokio::test]
    async fn the_block_after_a_pull_comes_from_the_pending_and_not_from_the_local_store() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        assert_eq!(b.local.has(&newer.0).await, Ok(false));
        assert_eq!(snapshot_of_b(&b).await, needs_new_key(2));
    }

    #[tokio::test]
    async fn a_newer_epoch_seen_by_pull_blocks_the_snapshot_and_survives_a_restart() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();

        b.engine.pull(&remote).await.unwrap();
        assert_eq!(snapshot_of_b(&b).await, needs_new_key(2));
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));

        // o processo reinicia: novo `Engine` sobre o mesmo armazenamento e o mesmo estado
        let again = Engine::new(b.local.clone(), keys(), "b")
            .unwrap()
            .with_state(state_of(&tmp, "b"));
        assert_eq!(again.foreign_epochs().await, Ok(vec![at(2, &newer)]));
        assert_eq!(
            again.snapshot(&b.roots, 10).await.map(|_| ()),
            needs_new_key(2)
        );
    }

    #[tokio::test]
    async fn acknowledging_releases_the_block_and_a_new_id_of_the_same_epoch_blocks_again() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let first = header_of_epoch(2, b"forjado");
        remote.put(&first.0, &first.1).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        b.engine
            .acknowledge_foreign(&[at(2, &first)])
            .await
            .unwrap();
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![]));
        snapshot_of_b(&b).await.unwrap();

        // a rotação de verdade tem outro id, na mesma época previsível
        let real = header_of_epoch(2, b"rotacao de verdade");
        remote.put(&real.0, &real.1).await.unwrap();
        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(report.foreign_epochs, vec![at(2, &real)]);
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &real)]));
        assert_eq!(
            b.engine.snapshot(&b.roots, 11).await.map(|_| ()),
            needs_new_key(2)
        );
    }

    #[tokio::test]
    async fn without_state_the_pending_epoch_lives_in_the_engine_and_acknowledging_works() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, false).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();

        b.engine.pull(&remote).await.unwrap();
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
        assert_eq!(snapshot_of_b(&b).await, needs_new_key(2));

        b.engine
            .acknowledge_foreign(&[at(2, &newer)])
            .await
            .unwrap();
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![]));
        snapshot_of_b(&b).await.unwrap();
    }

    #[tokio::test]
    async fn a_second_pull_does_not_download_a_foreign_manifest_again() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let probe = Probe::new(remote.clone());

        b.engine.pull(&probe).await.unwrap();
        assert!(probe.gets.lock().unwrap().contains(&newer.0));
        probe.gets.lock().unwrap().clear();

        b.engine.pull(&probe).await.unwrap();
        assert!(!probe.gets.lock().unwrap().contains(&newer.0));
        // continua pendente: o cache só poupa a banda, não esconde a rotação
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    /// O `.foreign` vale para um `Engine` novo (o Warden cria um por ciclo): pendente ou
    /// reconhecida, a época mais nova já anotada não é baixada de novo; um id novo continua
    /// sendo lido e volta a bloquear (P-56 (2)).
    #[tokio::test]
    async fn a_new_engine_does_not_download_again_a_foreign_manifest_noted_in_the_file() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let probe = Probe::new(remote.clone());
        b.engine.pull(&probe).await.unwrap();
        assert!(
            probe.gets.lock().unwrap().contains(&newer.0),
            "{:?}",
            probe.gets.lock().unwrap()
        );
        assert_eq!(b.local.has(&newer.0).await, Ok(false));
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));

        let next_engine = || {
            Engine::new(b.local.clone(), keys(), "b")
                .unwrap()
                .with_state(state_of(&tmp, "b"))
                .with_pull_start(StartAt::Zero)
        };

        // pendente gravada no `.foreign` por um `Engine` anterior
        let probe = Probe::new(remote.clone());
        let report = next_engine().pull(&probe).await.unwrap();
        assert!(
            !probe.gets.lock().unwrap().contains(&newer.0),
            "pendente baixada de novo: {:?}",
            probe.gets.lock().unwrap()
        );
        assert!(report.foreign_epochs.is_empty(), "{report:?}");
        assert_eq!(
            next_engine().foreign_epochs().await,
            Ok(vec![at(2, &newer)])
        );

        // reconhecida, também não é baixada de novo e fica fora de `foreign_epochs`
        b.engine
            .acknowledge_foreign(&[at(2, &newer)])
            .await
            .unwrap();
        assert_eq!(next_engine().foreign_epochs().await, Ok(vec![]));
        let probe = Probe::new(remote.clone());
        let report = next_engine().pull(&probe).await.unwrap();
        assert!(
            !probe.gets.lock().unwrap().contains(&newer.0),
            "reconhecida baixada de novo: {:?}",
            probe.gets.lock().unwrap()
        );
        assert!(report.foreign_epochs.is_empty(), "{report:?}");

        // id novo da mesma época continua sendo lido e volta a bloquear
        let later = header_of_epoch(2, b"depois");
        remote.put(&later.0, &later.1).await.unwrap();
        let probe = Probe::new(remote.clone());
        let report = next_engine().pull(&probe).await.unwrap();
        assert!(
            probe.gets.lock().unwrap().contains(&later.0),
            "id novo não foi lido: {:?}",
            probe.gets.lock().unwrap()
        );
        assert_eq!(report.foreign_epochs, vec![at(2, &later)]);
        assert_eq!(
            next_engine().foreign_epochs().await,
            Ok(vec![at(2, &later)])
        );
    }

    #[tokio::test]
    async fn the_pending_clears_by_itself_when_the_device_reaches_the_epoch() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        assert_eq!(b.engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));

        // depois de re-parear, o dispositivo tem as chaves da época 2 e o mesmo arquivo de estado
        let keys2 = EpochKeys::derive(&VaultKey::from_bytes([4u8; 32]), 2);
        let repaired = Engine::new(b.local.clone(), keys2, "b")
            .unwrap()
            .with_state(state_of(&tmp, "b"));
        assert_eq!(repaired.foreign_epochs().await, Ok(vec![]));
        assert!(!matches!(
            repaired.heads().await,
            Err(EngineError::NeedsNewKey { .. })
        ));

        // com a chave da época 2, um `pull` volta a baixar o manifest dela (não é pulado: o par
        // gravado tem época igual à da chave) e o classifica como forjado (não abre com ela)
        let probe = Probe::new(remote.clone());
        let report = repaired.pull(&probe).await.unwrap();
        assert!(
            probe.gets.lock().unwrap().contains(&newer.0),
            "manifest da própria época pulado: {:?}",
            probe.gets.lock().unwrap()
        );
        assert_eq!(report.forged, vec![newer.0]);
        assert_eq!(repaired.foreign_epochs().await, Ok(vec![]));
    }

    /// Depois de re-parear com a chave da época 2, a pendência `(2, id)` do `.foreign` não pode
    /// esconder o manifest real da época 2: o `pull` o baixa, aceita e grava (P-56 (2)).
    #[tokio::test]
    async fn after_re_pairing_the_pending_newer_epoch_is_downloaded_and_accepted() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let state = state_of(&tmp, "pc");
        let keys2 = EpochKeys::derive(&VaultKey::from_bytes([4u8; 32]), 2);
        let sealed = sample_manifest(2).seal(&keys2).unwrap();
        let sealed = (sealed.id, sealed.bytes);
        remote.put(&sealed.0, &sealed.1).await.unwrap();

        // chave velha anota a época 2 como pendência no `.foreign`
        let old = Engine::new(local.clone(), keys(), "pc")
            .unwrap()
            .with_state(state.clone());
        old.pull(&remote).await.unwrap();
        assert_eq!(old.foreign_epochs().await, Ok(vec![at(2, &sealed)]));
        assert!(!local.has(&sealed.0).await.unwrap());

        // re-pareado para a época 2: o manifest da própria época é baixado e aceito
        let probe = Probe::new(remote.clone());
        let fresh = Engine::new(local.clone(), keys2, "pc")
            .unwrap()
            .with_state(state)
            .with_pull_start(StartAt::Zero);
        let report = fresh.pull(&probe).await.unwrap();
        assert!(
            probe.gets.lock().unwrap().contains(&sealed.0),
            "{:?}",
            probe.gets.lock().unwrap()
        );
        assert_eq!(local.has(&sealed.0).await, Ok(true));
        assert_eq!(report.copied, 1);
        assert!(report.forged.is_empty() && report.foreign_epochs.is_empty());
        assert_eq!(fresh.foreign_epochs().await, Ok(vec![]));
        assert_eq!(fresh.heads().await.unwrap().tips[0].id, sealed.0);
    }

    #[tokio::test]
    async fn pull_is_busy_while_another_process_holds_the_state_and_writes_nothing() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", true));
        publish_base(&a, &remote).await;
        let held = crate::state::lock(&state_of(&tmp, "b")).unwrap();

        assert_eq!(
            b.engine.pull(&remote).await.map(|_| ()),
            Err(EngineError::Busy)
        );
        assert_eq!(count(&b.local, ObjectKind::Manifest).await, 0);
        drop(held);
        b.engine.pull(&remote).await.unwrap();
    }

    #[tokio::test]
    async fn past_the_pending_cap_the_rest_comes_back_in_the_next_pull() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (_a, b, _base) = synced(&tmp, &remote, true).await;
        let planted: Vec<_> = (0..300u32)
            .map(|n| header_of_epoch(2, format!("forjado {n}").as_bytes()))
            .collect();
        put_all(&remote, &planted).await;

        // nunca `CorruptState`, e o bloqueio continua
        b.engine.pull(&remote).await.unwrap();
        let first = b.engine.foreign_epochs().await.unwrap();
        assert_eq!(first.len(), 256);
        assert_eq!(snapshot_of_b(&b).await, needs_new_key(2));

        // reconhecidos os 256, os 44 que não couberam não podem ter ficado "vistos"
        b.engine.acknowledge_foreign(&first).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        let rest = b.engine.foreign_epochs().await.unwrap();
        assert_eq!(rest.len(), 44);
        assert!(rest.iter().all(|f| !first.contains(f)));
    }

    /// Ponta a ponta da rotação (ADR 0018): quem rotaciona publica a época nova; o dispositivo
    /// da chave velha a vê só como dica e bloqueia; o da chave nova segue e aplica.
    #[tokio::test]
    async fn a_rotation_reaches_the_old_key_as_a_block_and_the_new_key_as_the_vault() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b, base) = synced(&tmp, &remote, true).await;

        let new_key = VaultKey::from_bytes([4u8; 32]);
        let (_, rotated) = a.engine.begin_epoch(&new_key, &a.roots, 5).await.unwrap();
        let rotated = match rotated {
            Snapshot::Created { id, .. } => id,
            other => panic!("esperava Created, veio {other:?}"),
        };
        replicate(&a.local, &remote).await.unwrap();

        // chave velha: só uma dica não autenticada, que bloqueia e não grava nada
        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            report.foreign_epochs,
            vec![ForeignEpoch {
                epoch: 2,
                id: rotated
            }]
        );
        assert_eq!(b.local.has(&rotated).await, Ok(false));
        assert_eq!(snapshot_of_b(&b).await, needs_new_key(2));

        // chave nova: lê a época 2, e o histórico da 1 fica de fora (nunca é gravado)
        let c_local = disk(&tmp, "c-store");
        let c = Engine::new(c_local.clone(), EpochKeys::derive(&new_key, 2), "c").unwrap();
        let c_vault = tmp.path().join("c-pastas/vault");
        fs::create_dir_all(&c_vault).unwrap();
        let report = c.pull(&remote).await.unwrap();
        assert!(report
            .foreign_epochs
            .iter()
            .any(|f| f.id == base && f.epoch == 1));
        assert_eq!(c_local.has(&base).await, Ok(false));
        let roots = Roots {
            vault: Some(c_vault.clone()),
            ..Roots::default()
        };
        c.apply(None, &rotated, &roots).await.unwrap();
        assert_eq!(tree(&c_vault).get("x.md"), Some(&b"1".to_vec()));
    }

    #[tokio::test]
    async fn the_raw_replicate_still_copies_a_manifest_of_another_epoch() {
        let tmp = TempDir::new();
        let (remote, local) = (disk(&tmp, "remoto"), disk(&tmp, "local"));
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();

        let report = replicate(&remote, &local).await.unwrap();
        assert!(report.foreign_epochs.is_empty());
        assert_eq!(local.has(&newer.0).await, Ok(true));
    }

    #[tokio::test]
    async fn a_corrupt_blob_still_withholds_the_manifests_in_a_pull() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let bad = object(ObjectKind::Blob, b"ruim");
        remote.put(&bad.0, &bad.1).await.unwrap();
        corrupt_on_disk(&tmp, "remoto", &bad.0);

        let report = b.engine.pull(&remote).await.unwrap();
        assert_eq!(report.corrupt, vec![bad.0]);
        assert!(report.manifests_withheld);
        assert_eq!(b.local.has(&base).await, Ok(false));
    }

    /// Fuzz: corpos aleatórios sob cabeçalho válido, manifests legítimos com um bit trocado
    /// no corpo e truncados em qualquer ponto. Nenhum entra, nenhum causa pânico.
    #[tokio::test]
    async fn pull_never_copies_random_mutated_or_truncated_manifests() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
        }
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b = Device::new(&tmp, "b", false);
        let real = sample_manifest(1).seal(&keys()).unwrap();
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut bad: Vec<(ObjectId, Vec<u8>)> = Vec::new();

        for _ in 0..100 {
            let mut header = Header {
                format_version: FORMAT_VERSION as u16,
                alg: Alg::XChaCha20Poly1305,
                kind: ObjectKind::Manifest,
                key_epoch: 1,
                nonce: [0u8; NONCE_LEN],
            };
            header
                .nonce
                .iter_mut()
                .for_each(|byte| *byte = rng.next() as u8);
            let mut bytes = header.encode().to_vec();
            (0..(rng.next() % 200)).for_each(|_| bytes.push(rng.next() as u8));
            bad.push((ObjectId::of(ObjectKind::Manifest, &bytes), bytes));
        }
        for _ in 0..100 {
            let mut bytes = real.bytes.clone();
            let at = crate::HEADER_LEN + (rng.next() as usize) % (bytes.len() - crate::HEADER_LEN);
            bytes[at] ^= 1 << (rng.next() % 8);
            bad.push((ObjectId::of(ObjectKind::Manifest, &bytes), bytes));
        }
        for cut in crate::HEADER_LEN..real.bytes.len() {
            let bytes = real.bytes[..cut].to_vec();
            bad.push((ObjectId::of(ObjectKind::Manifest, &bytes), bytes));
        }
        bad.sort_by_key(|(id, _)| id.hash);
        bad.dedup_by_key(|(id, _)| id.hash);
        put_all(&remote, &bad).await;
        // o legítimo no meio do lixo é o único que entra
        remote.put(&real.id, &real.bytes).await.unwrap();

        let report = b.engine.pull(&remote).await.unwrap();
        let mut forged = report.forged.clone();
        forged.sort_by_key(|id| id.hash);
        let expected: Vec<ObjectId> = bad.iter().map(|(id, _)| *id).collect();
        assert_eq!(forged, expected);
        assert_eq!(report.copied, 1);
        assert_eq!(count(&b.local, ObjectKind::Manifest).await, 1);
        assert_eq!(b.local.has(&real.id).await, Ok(true));
    }

    // ---------- teto de objetos por rodada, pelo `Engine::pull` ----------

    #[tokio::test]
    async fn pull_stops_at_the_engines_object_limit_keeps_the_manifests_and_a_round_with_room_finishes(
    ) {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        assert_eq!(b.engine.pull_max_objects, MAX_PULL_OBJECTS);
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];

        b.engine = b.engine.with_pull_object_limit(1);
        let first = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            (
                first.copied,
                first.object_limit_reached,
                first.manifests_withheld,
                first.byte_limit_reached
            ),
            (1, true, true, false)
        );
        assert_eq!(b.local.has(&blob).await, Ok(true));
        assert_eq!(b.local.has(&base).await, Ok(false));

        b.engine = b.engine.with_pull_object_limit(MAX_PULL_OBJECTS);
        let second = b.engine.pull(&remote).await.unwrap();
        assert_eq!(
            (
                second.copied,
                second.already,
                second.object_limit_reached,
                second.manifests_withheld
            ),
            (1, 1, false, false)
        );
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn pull_at_the_object_limit_does_not_count_a_forged_manifest() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blob, forged.0, base],
        };
        b.engine = b.engine.with_pull_object_limit(2);
        let report = b.engine.pull(&from).await.unwrap();
        assert_eq!(report.forged, vec![forged.0]);
        assert_eq!(
            (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (2, false, false)
        );
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn the_classification_reads_stop_at_the_object_limit_and_the_next_round_continues() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // o blob corrompido retém os manifests: nada é gravado, só classificado
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let (n2, n3) = (
            header_of_epoch(2, b"rotacao-a"),
            header_of_epoch(3, b"rotacao-b"),
        );
        put_all(&remote, &[n2.clone(), n3.clone()]).await;
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blob, n2.0, n3.0, base],
        };

        // o orçamento de objetos da classificação lê um manifest por rodada (o do blob
        // corrompido é o orçamento da gravação, separado)
        b.engine = b.engine.with_pull_object_limit(1);
        let first = b.engine.pull(&from).await.unwrap();
        assert_eq!(first.corrupt, vec![blob]);
        assert!(first.manifests_withheld && first.object_limit_reached);
        assert!(!first.byte_limit_reached);
        assert_eq!(first.foreign_epochs, vec![at(2, &n2)]);

        let second = b.engine.pull(&from).await.unwrap();
        assert!(second.object_limit_reached && !second.byte_limit_reached);
        assert_eq!(second.foreign_epochs, vec![at(3, &n3)]);
        assert_eq!(
            b.engine.foreign_epochs().await,
            Ok(vec![at(2, &n2), at(3, &n3)])
        );
    }

    #[tokio::test]
    async fn pull_at_the_object_limit_does_not_count_a_foreign_manifest() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let newer = header_of_epoch(2, b"rotacao");
        remote.put(&newer.0, &newer.1).await.unwrap();
        let from = Ordered {
            inner: remote.clone(),
            // o manifest de outra época vem antes do próprio e não pode gastar o teto
            order: vec![blob, newer.0, base],
        };
        b.engine = b.engine.with_pull_object_limit(2);
        let report = b.engine.pull(&from).await.unwrap();
        assert_eq!(report.foreign_epochs, vec![at(2, &newer)]);
        assert_eq!(
            (
                report.copied,
                report.object_limit_reached,
                report.manifests_withheld
            ),
            (2, false, false),
            "{report:?}"
        );
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn the_classification_reads_stop_exactly_at_the_object_limit_without_flagging() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // o blob corrompido retém os manifests: a classificação lê base (próprio), n2 e n3
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "remoto", &blob);
        let (n2, n3) = (
            header_of_epoch(2, b"rotacao-a"),
            header_of_epoch(3, b"rotacao-b"),
        );
        remote.put(&n2.0, &n2.1).await.unwrap();
        remote.put(&n3.0, &n3.1).await.unwrap();
        let from = Ordered {
            inner: remote.clone(),
            order: vec![blob, base, n2.0, n3.0],
        };
        // três manifests pendentes e teto 3: lê os três e termina sem marcar limite (o do blob
        // corrompido, na gravação, é outro orçamento: 1 objeto gasto)
        b.engine = b.engine.with_pull_object_limit(3);
        let report = b.engine.pull(&from).await.unwrap();
        assert_eq!(report.corrupt, vec![blob]);
        assert!(report.manifests_withheld);
        assert!(
            !report.object_limit_reached && !report.byte_limit_reached,
            "{report:?}"
        );
        assert_eq!(report.foreign_epochs, vec![at(2, &n2), at(3, &n3)]);
    }

    #[tokio::test]
    async fn the_byte_limit_wins_when_both_limits_block_the_classification_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, mut b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        // um blob listado e não entregue retém os manifests sem gastar teto de gravação
        let ghost = ObjectId::of(ObjectKind::Blob, b"fantasma");
        let from = Ordered {
            inner: remote.clone(),
            order: vec![ghost, base],
        };

        // os dois tetos no zero impedem a leitura de classificação: prevalece o de bytes
        b.engine = b.engine.with_pull_limit(0).with_pull_object_limit(0);
        let first = b.engine.pull(&from).await.unwrap();
        assert_eq!(first.missing, vec![ghost]);
        assert!(first.manifests_withheld);
        assert_eq!(
            (first.byte_limit_reached, first.object_limit_reached),
            (true, false),
            "{first:?}"
        );
        // controle: só o teto de objetos impede
        b.engine = b
            .engine
            .with_pull_limit(MAX_PULL_BYTES)
            .with_pull_object_limit(0);
        let second = b.engine.pull(&from).await.unwrap();
        assert_eq!(
            (second.byte_limit_reached, second.object_limit_reached),
            (false, true),
            "{second:?}"
        );
    }

    // ---------- Engine::push (P-32.b) ----------

    #[tokio::test]
    async fn push_copies_what_the_remote_lacks_and_a_second_push_copies_nothing() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let a = Device::new(&tmp, "a", false);
        write(&a.vault, "x.md", b"1");
        write(&a.vault, "y.md", b"2");
        let base = a.snapshot(1).await;

        let first = a.engine.push(&remote).await.unwrap();
        assert_eq!(first.copied, 3); // 2 blobs e 1 manifest
        assert!(!first.manifests_withheld && first.forged.is_empty());
        assert_eq!(remote.has(&base).await, Ok(true));

        let second = a.engine.push(&remote).await.unwrap();
        assert_eq!((second.copied, second.already), (0, 3));
    }

    #[tokio::test]
    async fn push_never_deletes_what_only_the_remote_has() {
        let tmp = TempDir::new();
        let remote = Probe::new(disk(&tmp, "remoto"));
        let a = Device::new(&tmp, "a", false);
        let only_there = object(ObjectKind::Blob, b"so-no-remoto");
        remote.put(&only_there.0, &only_there.1).await.unwrap();
        write(&a.vault, "x.md", b"1");
        a.snapshot(1).await;

        a.engine.push(&remote).await.unwrap();
        assert_eq!(remote.has(&only_there.0).await, Ok(true));
        assert_eq!(*remote.deletes.lock().unwrap(), 0);
    }

    /// Mesma semântica do `replicate`: blob local corrompido retém os manifests, e `Ok` com
    /// `manifests_withheld` não é sucesso.
    #[tokio::test]
    async fn push_withholds_the_manifests_when_a_local_blob_is_corrupt() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let a = Device::new(&tmp, "a", false);
        write(&a.vault, "x.md", b"1");
        let base = a.snapshot(1).await;
        let blob = a.local.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "a-store", &blob);

        let report = a.engine.push(&remote).await.unwrap();
        assert_eq!(report.corrupt, vec![blob]);
        assert!(report.manifests_withheld);
        assert_eq!(remote.has(&base).await, Ok(false));
    }

    // ---------- teto de bytes por rodada, pelo `Engine::push` (P-45) ----------

    /// Mede `s` (blob) e `m` (manifest) de dois blobs iguais e confere cada borda do teto do
    /// `push` pelo engine: o que não cabe não é gravado (nem manifest enquanto um blob ficou de
    /// fora), e o relatório diz que a rodada está incompleta.
    #[tokio::test]
    async fn push_stops_at_the_engines_byte_limit_and_keeps_the_manifests() {
        let tmp = TempDir::new();
        let (s, m) = {
            let local = disk(&tmp, "cal-store");
            let vault = tmp.path().join("cal-vault");
            fs::create_dir_all(&vault).unwrap();
            write(&vault, "x.md", &[b'x'; 1000]);
            write(&vault, "y.md", &[b'y'; 1000]);
            let roots = Roots {
                vault: Some(vault),
                config: None,
                secret: None,
            };
            let engine = Engine::new(local.clone(), keys(), "a").unwrap();
            let Snapshot::Created { .. } = engine.snapshot(&roots, 1).await.unwrap() else {
                panic!("esperava Created");
            };
            let blobs = local.list(ObjectKind::Blob).await.unwrap();
            let manifests = local.list(ObjectKind::Manifest).await.unwrap();
            assert_eq!((blobs.len(), manifests.len()), (2, 1));
            let s = stored_len(&local, &blobs[0]).await;
            let m = stored_len(&local, &manifests[0]).await;
            assert!(
                m < s,
                "o manifest tem de caber no que sobra de um blob: {s} {m}"
            );
            assert_eq!(stored_len(&local, &blobs[1]).await, s);
            (s, m)
        };

        // (teto, (copiados, byte_limit_reached, manifests_withheld, blobs, manifests no destino))
        let cases = [
            (2 * s + m, (3, false, false, 2, 1)), // cabe tudo, no byte exato
            (2 * s + m - 1, (2, true, true, 2, 0)), // falta 1 byte para o manifest
            (2 * s, (2, true, true, 2, 0)),       // os blobs cabem; o manifest não
            (2 * s - 1, (1, true, true, 1, 0)),   // falta 1 byte para o 2º blob
            (s, (1, true, true, 1, 0)),
            (s - 1, (0, true, true, 0, 0)), // nem o 1º blob cabe
            (0, (0, true, true, 0, 0)),
        ];
        let mut wrong = Vec::new();
        for (n, (limit, expected)) in cases.into_iter().enumerate() {
            let local = disk(&tmp, &format!("store-{n}"));
            let remote = disk(&tmp, &format!("remoto-{n}"));
            let vault = tmp.path().join(format!("vault-{n}"));
            fs::create_dir_all(&vault).unwrap();
            // 1000 B: o blob guardado (≈1052 B) fica bem maior que o manifest (≈542 B), então
            // sobra espaço para o manifest nos casos de corte por blob (`2s-1`, `s`, `s-1`) e o
            // `manifests_withheld` é o que o impede (não a falta de orçamento)
            write(&vault, "x.md", &[b'x'; 1000]);
            write(&vault, "y.md", &[b'y'; 1000]);
            let roots = Roots {
                vault: Some(vault),
                config: None,
                secret: None,
            };
            let engine = Engine::new(local, keys(), "a")
                .unwrap()
                .with_push_limit(limit);
            let Snapshot::Created { .. } = engine.snapshot(&roots, 1).await.unwrap() else {
                panic!("esperava Created");
            };
            let report = engine.push(&remote).await.unwrap();
            let got = (
                report.copied,
                report.byte_limit_reached,
                report.manifests_withheld,
                count(&remote, ObjectKind::Blob).await,
                count(&remote, ObjectKind::Manifest).await,
            );
            if got != expected {
                wrong.push(format!("teto {limit}: veio {got:?}, esperado {expected:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn push_stops_before_the_first_blob_and_a_round_with_room_finishes() {
        let tmp = TempDir::new();
        let local = disk(&tmp, "a-store");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        write(&vault, "x.md", &[b'x'; 300]);
        let roots = Roots {
            vault: Some(vault),
            config: None,
            secret: None,
        };
        let mut engine = Engine::new(local.clone(), keys(), "a").unwrap();
        assert_eq!(engine.push_max_bytes, MAX_PUSH_BYTES);
        let Snapshot::Created { .. } = engine.snapshot(&roots, 1).await.unwrap() else {
            panic!("esperava Created");
        };
        let blob = local.list(ObjectKind::Blob).await.unwrap()[0];
        let manifest = local.list(ObjectKind::Manifest).await.unwrap()[0];
        let (s, m) = (
            stored_len(&local, &blob).await,
            stored_len(&local, &manifest).await,
        );
        assert!(s > 1, "{s}");
        let remote = disk(&tmp, "remoto");

        engine = engine.with_push_limit(s - 1); // nem o único blob cabe
        let first = engine.push(&remote).await.unwrap();
        assert_eq!(
            (
                first.copied,
                first.byte_limit_reached,
                first.manifests_withheld
            ),
            (0, true, true)
        );
        assert_eq!(remote.has(&blob).await, Ok(false));
        assert_eq!(remote.has(&manifest).await, Ok(false));

        engine = engine.with_push_limit(s + m); // os dois cabem, no byte exato
        let second = engine.push(&remote).await.unwrap();
        assert_eq!(
            (
                second.copied,
                second.byte_limit_reached,
                second.manifests_withheld
            ),
            (2, false, false)
        );
        assert_eq!(remote.has(&blob).await, Ok(true));
        assert_eq!(remote.has(&manifest).await, Ok(true));

        let third = engine.push(&remote).await.unwrap();
        assert_eq!(
            (third.copied, third.already, third.byte_limit_reached),
            (0, 2, false)
        );
    }

    /// O push não classifica época: com um blob local corrompido os manifests ficam retidos e
    /// **não** são lidos só para "classificar" (o `classify_foreign` do pull não roda aqui), e
    /// `byte_limit_reached` fica falso porque o teto de bytes não foi atingido.
    #[tokio::test]
    async fn push_with_a_corrupt_local_blob_does_not_read_the_manifests_to_classify_them() {
        let tmp = TempDir::new();
        let probe = Probe::new(disk(&tmp, "a-store"));
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        write(&vault, "x.md", b"conteudo");
        let roots = Roots {
            vault: Some(vault),
            config: None,
            secret: None,
        };
        let engine = Engine::new(probe.clone(), keys(), "a").unwrap();
        let Snapshot::Created { id: manifest, .. } = engine.snapshot(&roots, 1).await.unwrap()
        else {
            panic!("esperava Created");
        };
        let blob = probe.list(ObjectKind::Blob).await.unwrap()[0];
        corrupt_on_disk(&tmp, "a-store", &blob);
        probe.gets.lock().unwrap().clear();
        let remote = disk(&tmp, "remoto");

        let report = engine.push(&remote).await.unwrap();
        assert_eq!(report.corrupt, vec![blob]);
        assert!(report.manifests_withheld);
        assert!(!report.byte_limit_reached);
        let gets = probe.gets.lock().unwrap().clone();
        assert!(gets.contains(&blob), "premissa: o blob foi lido: {gets:?}");
        assert!(
            gets.iter().all(|id| id.kind != ObjectKind::Manifest),
            "o push leu manifest só para classificar: {gets:?}"
        );
        assert_eq!(remote.has(&manifest).await, Ok(false));
    }

    /// Auditoria do P-32: um manifest cifrado com a chave certa (tag válida) mas cujo conteúdo o
    /// `Manifest::open` recusa também não pode entrar. O filtro tem de ser o mesmo critério do
    /// `classify_manifest`; um filtro que só conferisse a tag deixaria isto virar `rejected`.
    #[tokio::test]
    async fn pull_refuses_authentic_ciphertext_whose_manifest_content_is_invalid() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let b = Device::new(&tmp, "b", false);
        let json = String::from_utf8(sample_manifest(1).to_vec().unwrap()).unwrap();
        let bodies = [
            json.replace("\"key_epoch\":1", "\"key_epoch\":5"),
            json.replace("\"device\":\"x\"", "\"device\":\"\""),
            json.replacen('}', ",\"extra\":1}", 1),
        ];
        let mut planted = Vec::new();
        for body in &bodies {
            assert_ne!(body, &json, "a troca não aconteceu");
            let sealed = crate::crypto::seal(&keys(), ObjectKind::Manifest, body.as_bytes());
            let sealed = sealed.unwrap();
            remote.put(&sealed.id, &sealed.bytes).await.unwrap();
            planted.push(sealed.id);
        }

        let report = b.engine.pull(&remote).await.unwrap();
        let mut forged = report.forged.clone();
        forged.sort_by_key(|id| id.hash);
        planted.sort_by_key(|id| id.hash);
        assert_eq!(forged, planted);
        assert_eq!(report.copied, 0);
        // invariante: depois de um pull, o armazenamento local não tem nada ilegível
        assert!(b.engine.heads().await.unwrap().rejected.is_empty());
    }

    /// Dois dispositivos divergem, trocam objetos por um remoto que tem manifests forjados e
    /// convergem: nenhum dos dois fica travado.
    #[tokio::test]
    async fn two_devices_converge_through_a_remote_that_holds_forged_manifests() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let base = publish_base(&a, &remote).await;
        b.engine.pull(&remote).await.unwrap();
        b.engine.apply(None, &base, &b.roots).await.unwrap();

        for planted in [forged_manifest(), foreign_manifest()] {
            remote.put(&planted.0, &planted.1).await.unwrap();
        }
        write(&a.vault, "so-a.md", b"a");
        a.snapshot(10).await;
        write(&b.vault, "so-b.md", b"b");
        b.snapshot(20).await;
        replicate(&a.local, &remote).await.unwrap();
        replicate(&b.local, &remote).await.unwrap();
        a.engine.pull(&remote).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        assert_eq!(a.tips().await.len(), 2);
        assert_eq!(b.tips().await.len(), 2);

        merge_locally(&a, 30).await;
        merge_locally(&b, 31).await;
        replicate(&a.local, &remote).await.unwrap();
        replicate(&b.local, &remote).await.unwrap();
        a.engine.pull(&remote).await.unwrap();
        b.engine.pull(&remote).await.unwrap();
        let (tips_a, tips_b) = (a.tips().await, b.tips().await);
        assert_eq!(tips_a.len(), 1, "{tips_a:?}");
        assert_eq!(tips_a, tips_b);
    }

    // ---------- a rodada que aborta também anota o que leu (P-56 item 1) ----------

    #[tokio::test]
    async fn a_request_quota_smaller_than_the_old_history_does_not_starve_a_new_engine_per_cycle() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let old: Vec<_> = (1..=3u8).map(old_manifest).collect();
        put_all(&remote, &old).await;
        let order = vec![blob, old[0].0, old[1].0, old[2].0, base];
        let mut source = Refuser::new(remote, order, None);

        // três pedidos por rodada
        source.quota = Some(3);
        let first = fresh_engine(&tmp, &local, 1).pull(&source).await;
        assert!(first.is_err(), "{first:?}");
        assert_eq!(local.has(&base).await, Ok(false));

        source.quota = Some(source.gets().len() + 3);
        let second = fresh_engine(&tmp, &local, 1).pull(&source).await;
        assert_eq!(local.has(&base).await, Ok(true), "{second:?}");
        assert!(second.is_ok(), "{second:?}");
    }

    #[tokio::test]
    async fn a_refused_round_returns_the_refusal_and_keeps_the_old_ones_it_read() {
        // os dois casos são medidos antes de conferir, para uma falha no `429` não esconder o `403`
        let (mut got, mut expected) = (Vec::new(), Vec::new());
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::PermissionDenied] {
            let tmp = TempDir::new();
            let remote = disk(&tmp, "remoto");
            let local = disk(&tmp, "pc-store");
            let old: Vec<_> = (1..=3u8).map(old_manifest).collect();
            put_all(&remote, &old).await;
            let order = vec![old[0].0, old[1].0, old[2].0];
            let refusal = StoreError::Unavailable(kind);
            let source = Refuser::new(remote, order, Some((old[2].0, refusal.clone())));

            let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

            got.push((result.map(|_| ()), seen_epochs(&tmp)));
            expected.push((Err(EngineError::Store(refusal)), Some(vec![0, 0])));
        }
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn two_refused_rounds_add_up_in_the_seen_file() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let old: Vec<_> = (1..=3u8).map(old_manifest).collect();
        put_all(&remote, &old).await;
        let order = vec![blob, old[0].0, old[1].0, old[2].0, base];
        let mut source = Refuser::new(remote, order, None);

        // dois pedidos por rodada: o blob e um antigo; depois os outros dois antigos
        source.quota = Some(2);
        let first = fresh_engine(&tmp, &local, 1).pull(&source).await;
        source.quota = Some(source.gets().len() + 2);
        let second = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert!(first.is_err() && second.is_err(), "{first:?} {second:?}");
        assert_eq!(seen_epochs(&tmp), Some(vec![0, 0, 0]));
    }

    /// Com um blob faltando os manifests ficam retidos, e quem os lê é o `classify_foreign`.
    #[tokio::test]
    async fn a_refusal_while_only_classifying_keeps_the_old_ones_it_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let gone = object(ObjectKind::Blob, b"listado e nao entregue").0;
        let old: Vec<_> = (1..=2u8).map(old_manifest).collect();
        put_all(&remote, &old).await;
        // o bom vem antes: ele é pedido e não é gravado, o que prova a fase de classificação
        let order = vec![gone, base, old[0].0, old[1].0];
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let source = Refuser::new(remote, order.clone(), Some((old[1].0, refusal)));

        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(source.gets(), order);
        assert_eq!(local.has(&base).await, Ok(false));
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));
    }

    #[tokio::test]
    async fn a_failed_write_keeps_the_old_ones_read_before_it() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;
        // uma pasta onde o manifest bom seria gravado: o `put` falha
        fs::create_dir(tmp.path().join("pc-store").join(base.to_string())).unwrap();
        let source = Refuser::new(remote, vec![old.0, base], None);

        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert!(
            matches!(result, Err(EngineError::Store(StoreError::Unavailable(_)))),
            "{result:?}"
        );
        assert_eq!(source.gets(), vec![old.0, base]);
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));
    }

    /// A época mais nova que a rodada leu antes de abortar vira pendência como numa rodada `Ok`
    /// (P-56 (7)). Se a recusa vem antes da leitura dela, nada é anotado.
    #[tokio::test]
    async fn a_refused_round_holds_the_newer_epoch_it_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"novo");
        let old = old_manifest(1);
        put_all(&remote, &[newer.clone(), old.clone()]).await;
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let source = Refuser::new(remote, vec![newer.0, old.0], Some((old.0, refusal.clone())));

        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert_eq!(result.map(|_| ()), Err(EngineError::Store(refusal)));
        assert_eq!(source.gets(), vec![newer.0, old.0]);
        assert_eq!(seen_epochs(&tmp), None);
        // outro `Engine` a lê do arquivo e recusa operar sem a chave nova
        let next = fresh_engine(&tmp, &local, 1);
        assert_eq!(next.foreign_epochs().await, Ok(vec![at(2, &newer)]));
        assert!(matches!(
            next.heads().await,
            Err(EngineError::NeedsNewKey { have: 1, found: 2 })
        ));
    }

    /// Com um blob faltando os manifests ficam retidos, e quem os lê é o `classify_foreign`.
    #[tokio::test]
    async fn a_refusal_while_only_classifying_holds_the_newer_epoch_it_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let gone = object(ObjectKind::Blob, b"listado e nao entregue").0;
        let a = Device::new(&tmp, "a", false);
        let base = publish_base(&a, &remote).await;
        let newer = header_of_epoch(2, b"novo");
        let old = old_manifest(1);
        put_all(&remote, &[newer.clone(), old.clone()]).await;
        // o bom vem antes: ele é pedido e não é gravado, o que prova a fase de classificação
        let order = vec![gone, base, newer.0, old.0];
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let source = Refuser::new(remote, order.clone(), Some((old.0, refusal)));

        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(source.gets(), order);
        assert_eq!(local.has(&base).await, Ok(false));
        assert_eq!(
            fresh_engine(&tmp, &local, 1).foreign_epochs().await,
            Ok(vec![at(2, &newer)])
        );
    }

    /// Sem conseguir LER a pendência, o mesmo `Engine` não pode passar a pular a época nova.
    #[tokio::test]
    async fn an_engine_that_could_not_record_the_newer_epoch_reads_it_again() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"novo");
        let old = old_manifest(1);
        put_all(&remote, &[newer.clone(), old.clone()]).await;
        let foreign = tmp.path().join("pc-estado.json.foreign");
        fs::write(&foreign, b"nao e json").unwrap();
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let mut source = Refuser::new(remote, vec![newer.0, old.0], Some((old.0, refusal)));
        let engine = fresh_engine(&tmp, &local, 1);
        assert_eq!(
            engine.foreign_epochs().await,
            Err(EngineError::CorruptState)
        );
        assert!(engine.pull(&source).await.is_err());
        assert_eq!(source.gets(), vec![newer.0, old.0]);

        fs::remove_file(&foreign).unwrap();
        source.fail = None;
        engine.pull(&source).await.unwrap();

        assert_eq!(engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    /// O mesmo quando a leitura funciona e só a GRAVAÇÃO falha (pasta sem escrita).
    #[cfg(unix)]
    #[tokio::test]
    async fn an_engine_that_could_not_write_the_newer_epoch_reads_it_again() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"novo");
        let old = old_manifest(1);
        put_all(&remote, &[newer.clone(), old.clone()]).await;
        let dir = tmp.path().join("estado");
        fs::create_dir_all(&dir).unwrap();
        let state = dir.join("pc-estado.json");
        // a trava do estado precisa existir antes de a pasta perder a escrita
        fs::File::create(crate::state::lock_path(&state)).unwrap();
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let mut source = Refuser::new(remote, vec![newer.0, old.0], Some((old.0, refusal.clone())));
        let engine = fresh_engine(&tmp, &local, 1).with_state(state);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();

        let result = engine.pull(&source).await;
        let unwritten = engine.foreign_epochs().await;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(result.map(|_| ()), Err(EngineError::Store(refusal)));
        assert_eq!(source.gets(), vec![newer.0, old.0]);
        assert_eq!(unwritten, Ok(vec![]));
        source.fail = None;
        engine.pull(&source).await.unwrap();
        assert_eq!(engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));
    }

    /// Sem `with_state`, o que a rodada abortada leu fica na memória do `Engine`: a pendência
    /// bloqueia, e nada daquilo é pedido de novo.
    #[tokio::test]
    async fn an_engine_without_state_remembers_what_an_aborted_round_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"novo");
        let old: Vec<_> = (1..=2u8).map(old_manifest).collect();
        put_all(&remote, &[newer.clone(), old[0].clone(), old[1].clone()]).await;
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let order = vec![newer.0, old[0].0, old[1].0];
        let mut source = Refuser::new(remote, order, Some((old[1].0, refusal)));
        let keys = EpochKeys::derive(&VaultKey::from_bytes([3u8; 32]), 1);
        let engine = Engine::new(local.clone(), keys, "pc")
            .unwrap()
            .with_pull_start(StartAt::Zero);

        assert!(engine.pull(&source).await.is_err());
        assert_eq!(engine.foreign_epochs().await, Ok(vec![at(2, &newer)]));

        source.fail = None;
        engine.pull(&source).await.unwrap();
        assert_eq!(source.gets(), vec![newer.0, old[0].0, old[1].0, old[1].0]);
    }

    /// Como numa rodada `Ok`, a pendência de época até a da chave sai (o aparelho já tem a chave).
    #[tokio::test]
    async fn a_refused_round_drops_the_pendency_the_key_already_covers() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let newer = header_of_epoch(2, b"novo");
        let old = old_manifest(1);
        put_all(&remote, &[newer.clone(), old.clone()]).await;
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let mut source = Refuser::new(remote, vec![newer.0, old.0], Some((old.0, refusal)));
        assert!(fresh_engine(&tmp, &local, 1).pull(&source).await.is_err());
        assert_eq!(
            fresh_engine(&tmp, &local, 1).foreign_epochs().await,
            Ok(vec![at(2, &newer)])
        );

        // o aparelho ganhou a chave 2 e a rodada seguinte aborta antes de ler o que quer que seja
        source.fail = Some((newer.0, StoreError::Unavailable(io::ErrorKind::WouldBlock)));
        assert!(fresh_engine(&tmp, &local, 2).pull(&source).await.is_err());

        assert_eq!(
            fresh_engine(&tmp, &local, 1).foreign_epochs().await,
            Ok(vec![])
        );
    }

    /// O erro da rodada não é trocado pelo da pendência, e o cache é anotado mesmo assim.
    #[tokio::test]
    async fn a_refused_round_returns_the_refusal_even_when_the_pendency_cannot_be_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old: Vec<_> = (1..=2u8).map(old_manifest).collect();
        put_all(&remote, &old).await;
        fs::write(tmp.path().join("pc-estado.json.foreign"), b"nao e json").unwrap();
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let order = vec![old[0].0, old[1].0];
        let source = Refuser::new(remote, order, Some((old[1].0, refusal.clone())));
        let engine = fresh_engine(&tmp, &local, 1);
        assert_eq!(
            engine.foreign_epochs().await,
            Err(EngineError::CorruptState)
        );

        let result = engine.pull(&source).await;

        assert_eq!(result.map(|_| ()), Err(EngineError::Store(refusal)));
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));
    }

    /// Rodada `Ok` com o `.foreign` corrompido (falha de leitura em `note_foreign`): o erro sai
    /// no fim, mas o que ela leu de época antiga ainda vai para o `.seen` antes disso (P-56 (1)).
    /// A falha de gravação em `note_foreign` segue o mesmo ramo do `foreign?`.
    #[tokio::test]
    async fn a_round_that_cannot_save_the_foreign_file_still_records_the_old_ones_it_read() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let old = old_manifest(1);
        put_all(&remote, std::slice::from_ref(&old)).await;
        let foreign = tmp.path().join("pc-estado.json.foreign");
        fs::write(&foreign, b"nao e json").unwrap();
        // premissa: o `.foreign` existe e está corrompido
        assert_eq!(fs::read(&foreign).unwrap(), b"nao e json");

        let source = Refuser::new(remote.clone(), vec![old.0], None);
        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert_eq!(result.map(|_| ()), Err(EngineError::CorruptState));
        assert_eq!(source.gets(), vec![old.0]);
        assert_eq!(seen_epochs(&tmp), Some(vec![0]));

        // o cache persistiu: outro `Engine` não baixa o antigo de novo
        let source = Refuser::new(remote, vec![old.0], None);
        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;
        assert_eq!(result.map(|_| ()), Err(EngineError::CorruptState));
        assert!(source.gets().is_empty(), "{:?}", source.gets());
    }

    /// O `.foreign` corrompido não impede a rodada `Ok` de copiar: o erro sai no fim, do
    /// `note_foreign` (a leitura do início, que só alimenta o pulo, falha e segue).
    #[tokio::test]
    async fn a_round_that_copies_with_a_corrupt_foreign_file_fails_closed_at_the_end() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", true));
        let base = publish_base(&a, &remote).await;
        fs::write(tmp.path().join("b-estado.json.foreign"), b"lixo").unwrap();
        let probe = Probe::new(remote.clone());

        let result = b.engine.pull(&probe).await;

        assert_eq!(result.map(|_| ()), Err(EngineError::CorruptState));
        assert!(b.local.has(&base).await.unwrap());
        // a origem foi lida antes do erro que o `note_foreign` do fim devolveu
        assert!(probe.gets.lock().unwrap().contains(&base));
    }

    #[tokio::test]
    async fn a_round_refused_before_any_manifest_writes_no_seen_file() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let local = disk(&tmp, "pc-store");
        let blob = object(ObjectKind::Blob, b"um blob");
        let old = old_manifest(1);
        put_all(&remote, &[blob.clone(), old.clone()]).await;
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let source = Refuser::new(remote, vec![blob.0, old.0], Some((blob.0, refusal)));

        let result = fresh_engine(&tmp, &local, 1).pull(&source).await;

        assert!(result.is_err(), "{result:?}");
        assert!(!seen_file(&tmp).exists());
        assert!(!tmp.path().join("pc-estado.json.foreign").exists());
    }

    // ---------- o mesmo `Engine` não baixa de novo o que já rejeitou (P-56 item 3) ----------

    /// Origem com o manifest bom de `a` e cinco objetos de lixo iguais em tamanho; o teto do
    /// `Engine` de `b` cabe dois deles. Devolve (origem, blob bom, lixo, manifest bom, teto).
    async fn hub_with_junk(
        tmp: &TempDir,
        a: &Device,
        kind: ObjectKind,
        build: fn(ObjectKind, &[u8]) -> (ObjectId, Vec<u8>),
    ) -> (Backend, ObjectId, Vec<ObjectId>, ObjectId, u64) {
        let remote = disk(tmp, "remoto");
        let base = publish_base(a, &remote).await;
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let junk: Vec<_> = (1..=5u8).map(|n| build(kind, &[n; 2000])).collect();
        put_all(&remote, &junk).await;
        let limit = 2 * len_of(&junk[0]);
        let ids = junk.iter().map(|(id, _)| *id).collect();
        (remote, blob, ids, base, limit)
    }

    /// Três rodadas no mesmo `Engine`; devolve os relatórios.
    async fn three_rounds(
        b: Device,
        source: &Refuser,
        limit: u64,
    ) -> (Vec<crate::replicate::ReplicateReport>, Backend) {
        let engine = b.engine.with_pull_limit(limit);
        let mut reports = Vec::new();
        for _ in 0..3 {
            reports.push(engine.pull(source).await.unwrap());
        }
        (reports, b.local)
    }

    #[tokio::test]
    async fn forged_manifests_over_the_limit_do_not_starve_the_same_engine() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let (remote, blob, junk, base, limit) =
            hub_with_junk(&tmp, &a, ObjectKind::Manifest, object).await;
        let mut order = vec![blob];
        order.extend(&junk);
        order.push(base);
        let source = Refuser::new(remote, order.clone(), None);

        let (reports, local) = three_rounds(b, &source, limit).await;

        assert_eq!(local.has(&base).await, Ok(true), "{reports:?}");
        // cada um foi pedido uma vez só, inclusive o que encerrou a rodada
        assert_eq!(source.gets(), order, "{reports:?}");
        // e o pulado continua listado
        assert_eq!(reports[1].forged, junk, "{reports:?}");
        assert_eq!(reports[2].forged, junk, "{reports:?}");
        assert!(!reports[2].byte_limit_reached, "{reports:?}");
    }

    #[tokio::test]
    async fn malformed_manifests_over_the_limit_do_not_starve_the_same_engine() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let (remote, blob, bad, base, limit) =
            hub_with_junk(&tmp, &a, ObjectKind::Manifest, junk).await;
        let mut order = vec![blob];
        order.extend(&bad);
        order.push(base);
        let source = Refuser::new(remote, order.clone(), None);

        let (reports, local) = three_rounds(b, &source, limit).await;

        assert_eq!(local.has(&base).await, Ok(true), "{reports:?}");
        assert_eq!(source.gets(), order, "{reports:?}");
        assert_eq!(reports[1].malformed, bad, "{reports:?}");
        assert_eq!(reports[2].malformed, bad, "{reports:?}");
    }

    #[tokio::test]
    async fn malformed_blobs_over_the_limit_do_not_starve_the_same_engine() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let (remote, blob, bad, base, limit) =
            hub_with_junk(&tmp, &a, ObjectKind::Blob, junk).await;
        let mut order = bad.clone();
        order.push(blob);
        order.push(base);
        let source = Refuser::new(remote, order, None);

        let (reports, local) = three_rounds(b, &source, limit).await;

        assert_eq!(local.has(&blob).await, Ok(true), "{reports:?}");
        assert_eq!(local.has(&base).await, Ok(true), "{reports:?}");
        assert!(!reports[2].manifests_withheld, "{reports:?}");
        assert_eq!(reports[2].malformed, bad, "{reports:?}");
        for id in &bad {
            let asked = source.gets().iter().filter(|got| *got == id).count();
            assert_eq!(asked, 1, "{id} {reports:?}");
        }
    }

    #[tokio::test]
    async fn a_round_that_aborts_keeps_what_it_had_already_rejected() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let remote = disk(&tmp, "remoto");
        let base = publish_base(&a, &remote).await;
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();
        let blob = remote.list(ObjectKind::Blob).await.unwrap()[0];
        let order = vec![blob, forged.0, base];
        let refusal = StoreError::Unavailable(io::ErrorKind::WouldBlock);
        let mut source = Refuser::new(remote, order.clone(), Some((base, refusal)));
        assert!(b.engine.pull(&source).await.is_err());
        assert_eq!(source.gets(), order);

        source.fail = None;
        let report = b.engine.pull(&source).await.unwrap();

        assert_eq!(report.forged, vec![forged.0], "{report:?}");
        assert_eq!(source.gets()[order.len()..], [base], "{report:?}");
        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    #[tokio::test]
    async fn a_good_manifest_cut_by_the_limit_is_read_again() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let (remote, blob, junk, base, _) =
            hub_with_junk(&tmp, &a, ObjectKind::Manifest, object).await;
        let order = vec![blob, junk[0], base];
        // cabem o blob e o forjado, não o manifest bom
        let spent = remote.get(&blob).await.unwrap().unwrap().len()
            + remote.get(&junk[0]).await.unwrap().unwrap().len();
        let source = Refuser::new(remote, order.clone(), None);
        let engine = b.engine.with_pull_limit(spent as u64 + 1);

        let first = engine.pull(&source).await.unwrap();
        assert_eq!(b.local.has(&base).await, Ok(false), "{first:?}");
        assert!(first.byte_limit_reached, "{first:?}");
        let second = engine.pull(&source).await.unwrap();

        assert_eq!(b.local.has(&base).await, Ok(true), "{second:?}");
    }

    #[tokio::test]
    async fn a_corrupt_object_is_read_again_because_the_source_may_have_fixed_it() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let remote = disk(&tmp, "remoto");
        let base = publish_base(&a, &remote).await;
        let good = remote.get(&base).await.unwrap().unwrap();
        corrupt_on_disk(&tmp, "remoto", &base);
        let first = b.engine.pull(&remote).await.unwrap();
        assert_eq!(first.corrupt, vec![base], "{first:?}");

        fs::write(tmp.path().join("remoto").join(base.to_string()), good).unwrap();
        b.engine.pull(&remote).await.unwrap();

        assert_eq!(b.local.has(&base).await, Ok(true));
    }

    /// O id é o hash dos bytes, sem o tipo: os bytes do manifest bom listados também como blob
    /// são lixo como blob e continuam bons como manifest.
    #[tokio::test]
    async fn the_bytes_of_a_good_manifest_listed_as_a_blob_do_not_hide_the_manifest() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let remote = disk(&tmp, "remoto");
        let base = publish_base(&a, &remote).await;
        let as_blob = ObjectId {
            kind: ObjectKind::Blob,
            hash: base.hash,
        };
        let bytes = remote.get(&base).await.unwrap().unwrap();
        remote.put(&as_blob, &bytes).await.unwrap();

        let report = b.engine.pull(&remote).await.unwrap();

        assert_eq!(report.malformed, vec![as_blob], "{report:?}");
        assert_eq!(b.local.has(&base).await, Ok(true), "{report:?}");
    }

    #[tokio::test]
    async fn what_does_not_fit_in_the_rejected_cache_is_read_and_listed_again() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let remote = disk(&tmp, "remoto");
        publish_base(&a, &remote).await;
        let forged = [
            object(ObjectKind::Manifest, b"forjado um"),
            object(ObjectKind::Manifest, b"forjado dois"),
        ];
        put_all(&remote, &forged).await;
        let ids = vec![forged[0].0, forged[1].0];
        let source = Refuser::new(remote, ids.clone(), None);
        let engine = b.engine.with_rejected_cap(1);

        engine.pull(&source).await.unwrap();
        let report = engine.pull(&source).await.unwrap();

        assert_eq!(report.forged, ids, "{report:?}");
        assert_eq!(source.gets(), [ids[0], ids[1], ids[1]], "{report:?}");
    }

    #[tokio::test]
    async fn a_new_engine_reads_the_rejected_again() {
        let tmp = TempDir::new();
        let (a, b) = (Device::new(&tmp, "a", false), Device::new(&tmp, "b", false));
        let remote = disk(&tmp, "remoto");
        publish_base(&a, &remote).await;
        let forged = forged_manifest();
        remote.put(&forged.0, &forged.1).await.unwrap();
        b.engine.pull(&remote).await.unwrap();

        let source = Refuser::new(remote, vec![forged.0], None);
        let other = Engine::new(b.local.clone(), keys(), "b").unwrap();
        let report = other.pull(&source).await.unwrap();

        assert_eq!(source.gets(), vec![forged.0], "{report:?}");
    }

    /// O `Engine` que o `begin_epoch` devolve nasce com o cache vazio e o usa: o forjado da
    /// época velha volta como de outra época, e o da nova é baixado uma vez só.
    #[tokio::test]
    async fn the_engine_of_a_new_epoch_starts_with_an_empty_rejected_cache_and_uses_it() {
        let tmp = TempDir::new();
        let remote = disk(&tmp, "remoto");
        let a = Device::new(&tmp, "a", true);
        publish_base(&a, &remote).await;
        let old = forged_manifest();
        remote.put(&old.0, &old.1).await.unwrap();
        let report = a.engine.pull(&remote).await.unwrap();
        assert_eq!(report.forged, vec![old.0], "{report:?}");

        let new_key = VaultKey::from_bytes([4u8; 32]);
        let (next, _) = a.engine.begin_epoch(&new_key, &a.roots, 5).await.unwrap();
        let new = header_of_epoch(2, b"forjado da epoca nova");
        remote.put(&new.0, &new.1).await.unwrap();
        let source = Refuser::new(remote, vec![old.0, new.0], None);
        let first = next.pull(&source).await.unwrap();
        let second = next.pull(&source).await.unwrap();

        assert_eq!(first.forged, vec![new.0], "{first:?}");
        assert_eq!(first.foreign_epochs, vec![at(1, &old)], "{first:?}");
        assert_eq!(second.forged, vec![new.0], "{second:?}");
        assert_eq!(source.gets(), [old.0, new.0]);
    }

    #[tokio::test]
    async fn push_reads_a_malformed_local_object_every_time() {
        let tmp = TempDir::new();
        let inner = disk(&tmp, "pc-store");
        let bad = junk(ObjectKind::Blob, b"lixo local");
        inner.put(&bad.0, &bad.1).await.unwrap();
        let local = Probe::new(inner);
        let engine = Engine::new(local.clone(), keys(), "pc").unwrap();
        let remote = disk(&tmp, "remoto");

        for _ in 0..2 {
            let report = engine.push(&remote).await.unwrap();
            assert_eq!(report.malformed, vec![bad.0]);
        }

        assert_eq!(local.gets.lock().unwrap().clone(), vec![bad.0, bad.0]);
    }
}
